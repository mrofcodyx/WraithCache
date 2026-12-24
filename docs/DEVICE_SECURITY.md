# Control-device access model

The ring-0 driver can expose a named control interface (`\Device\WincacheKm` +
`\DosDevices\WincacheKm`) used by `kmprobe.exe` and `devlist.exe`. This file
documents who can talk to it, what was hardened after review, and what is still
open by design.

## When the device exists

`DevOn` in `HKLM\SYSTEM\CurrentControlSet\Services\wincache_km\Parameters` (REG_DWORD)
is a debug/scoreboard switch. Default (value absent, or the `wcboot` bootstrap path
where no `Parameters` key exists) is **no device and no symlink**. `KmDevSync()` in the
driver worker creates/destroys the device on the 250 ms policy tick, so the state
follows the registry live.

## Hardening (was: IoCreateDevice + FILE_ANY_ACCESS, no caller check)

1. **Device creation** - `KmDevSync()` now calls `IoCreateDeviceSecure`
   (`WdmlibIoCreateDeviceSecure`, `wdmsec.lib`) instead of `IoCreateDevice`:

   ```c
   #define KM_DEV_SDDL L"D:P(A;;GA;;;SY)(A;;GA;;;BA)"   /* LocalSystem + Administrators */
   IoCreateDeviceSecure(g_driver, 0, &devName, FILE_DEVICE_UNKNOWN,
                        FILE_DEVICE_SECURE_OPEN, FALSE, &sddl, &g_kmDevClassGuid, &dev);
   ```

   The SDDL is a protected DACL with generic-all for `SY` (LocalSystem) and `BA`
   (Builtin Administrators) only. `FILE_DEVICE_SECURE_OPEN` makes the same DACL apply
   to opens through the `\GLOBAL??\WincacheKm` symlink. The class GUID is a local
   constant and is never published as a device interface.

2. **IOCTL access field** - all nine control codes changed from `FILE_ANY_ACCESS` to
   `FILE_WRITE_DATA`. The I/O manager then refuses `IRP_MJ_DEVICE_CONTROL` on a handle
   that was not opened for write, in addition to the DACL. Numeric values moved from
   `0x222004..0x222024` to **`0x22A004..0x22A024`**; `km/kmprobe.c` carries the new
   literals. (`wcchan.exe` does not use these codes - its channel commands are the
   separate `cmd` 0..3 values of the dxgkrnl-vtable path.)

3. **Dispatcher gate** - `KmDispatch()` calls `KmCallerIsPrivileged()` for
   `IRP_MJ_CREATE` and `IRP_MJ_DEVICE_CONTROL` and completes the IRP with
   `STATUS_ACCESS_DENIED` when it fails. The helper takes the current primary token
   (`PsReferencePrimaryToken`), queries `TokenUser` and `TokenGroups`
   (`SeQueryInformationToken`) and accepts only:

   - user SID `S-1-5-18` (LocalSystem), or
   - a token that carries the `S-1-5-32-544` (Administrators) group - i.e. an
     elevated admin. A standard user token fails.

   This is a second gate: even a handle duplicated or inherited from a privileged
   process is not enough for a standard user to issue an IOCTL. `IRP_MJ_CLOSE` is
   not gated.

   Both functions run on the caller's thread at `PASSIVE_LEVEL`, which is where
   `SeQueryInformationToken` is callable; queries are not made from the worker thread
   or from `DriverEntry`.

## Residual surface (not changed)

- **The system-call channel (`DevOn=0`) has no caller-token check.** `KmCommHook()`
  is installed on the vtable of the dxgkrnl composition surface object identified by
  `CommPid`/`CommHandle` in the service policy key. Any caller that reaches that
  vtable slot and puts the magic value (`0x4D4D4F434B435257`) in the expected stack
  argument gets commands 0..3 (`STATUS`, policy reload, `KmReadRemote`,
  `KmHandleOpen`). The gate there is the policy key (admin-only in
  `HKLM\SYSTEM\CurrentControlSet\Services\wincache_km\Parameters`) and possession of
  the surface object handle. The device interface and the channel are separate
  surfaces; hardening the device does not change the channel.
- **Policy is writable by Administrators.** `HKLM\...\Services\wincache_km\Parameters`
  (and `wincache_rk`) has no special ACL, so any elevated process can repoint
  `HidePaths`, `CommPid`, `DevOn`, `InjectDll`, etc. That is the same privilege level
  the driver trusts through the dispatcher gate.
- **No IRP queue / cancellation handling.** The dispatch is synchronous,
  `METHOD_BUFFERED`, with per-code length checks and a fixed 1024-byte read buffer
  (`IOCTL_KM_READ`); it is a debug surface for a lab VM, not a service interface.
- **Device type is `FILE_DEVICE_UNKNOWN`,** used only while `DevOn=1`. With `DevOn`
  absent the object-manager namespace contains no `WincacheKm` at all
  (`devlist.exe` and `devlist.exe try` are empty / `err=2`).

## Verification status

| item | status |
|---|---|
| compiles with MSVC 14.52.37025 + WDK 10.0.26100.0 (`km/build_km.ps1`) | yes - `/GS` default, `wdmsec.lib` linked |
| SDDL string present in `wincache_km.sys` | yes (UTF-16 string found in the image) |
| elevation gate returns `ACCESS_DENIED` for a standard user in a VM | **not run yet** - needs the lab VM (see below) |
| elevated `kmprobe.exe` opens `\\.\WincacheKm` with the new `0x22A0xx` codes and `DevOn=1` | **not run yet** - needs the lab VM |

VM re-test (Windows 11 26300, `DevOn=1`, test-signed `wincache_km.sys`):

```text
elevated  : kmprobe.exe --dump         -> IOCTL rows must still answer (KM_STATUS ...)
standard  : python -c "import ctypes; ..." / any CreateFile("\\.\WincacheKm", GENERIC_WRITE)
            -> ERROR_ACCESS_DENIED (5) at open, or STATUS_ACCESS_DENIED on the IOCTL
            (kmprobe run from an unelevated token -> IOCTL_OPEN_FAIL=5)
not admin : devlist.exe try            -> err=5 instead of 0
```

Until those rows are recorded, treat the device-path changes as **build-verified
only**. The pre-hardening behaviour is described in `docs/SCOREBOARD.md` item 1.
