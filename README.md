# WraithCache (WCRK)

![banner](assets/banner.png)

**EN** | [PT-BR](README.pt-BR.md)

A Windows x64 rootkit, in two pieces: a userland part (service + injected DLL with
Detours hooks) and a ring-0 WDM driver. Both read their config from the registry, so
you can flip hiding on and off while the thing is running.

I wrote this while learning kernel internals on my own VM. It hides processes, files,
registry keys, network connections and (on the kernel side) the driver itself. It also
does the usual offensive extras: kernel memory read, handle elevation, token steal,
PPL protection, APC DLL injection, WFP block filters, and a ring3<->ring0 channel that
doesn't need a device object.

![PoC on Windows 11 x64 build 26300](assets/poc.gif)

The run above is a real VirtualBox guest (Windows 11 build 26300, `testsigning` off,
Microsoft's vulnerable-driver blocklist on). Full transcript and the scripts are in
[docs/POC.md](docs/POC.md) and [poc/](poc/). Short version:

1. `DseLoaderP.exe` turns DSE off with its embedded BYOVD, starts the test-signed driver and turns DSE back on.
2. `State=1` hides a running process, a directory, the service key and the driver itself.
3. `wcchan serve` reads lsass memory and gets a full-access handle to it, no handle opened first, no device involved.
4. `State=0` brings everything back live, no reboot, no reload.

## What's in the tree

- `src/` - userland: service, injected DLL, hooks, policy, Deployer/Uninstall/rktest
- `km/` - driver `wincache_km.c`, bootstrap `wcboot.c`, tools (`kmprobe`, `wcchan`, `devlist`, `t_drvobj`, dummy, test DLL) and their build scripts
- `km/dseloader/` - the DSE bypass loaders (`DseLoader.exe` with ufudev64, `DseLoaderP.exe` with PSKD64)
- `scripts/` - `vsenv.ps1`: MSVC / Windows SDK / WDK discovery shared by every build script
- `poc/` - the scripts from the PoC (load, hide, channel, A/B, blind + self-protect, ETW-TI)
- `docs/` - build instructions, device security model, verification checklist, PoC, BYOVD notes, scoreboard, VM test log, red-team playbook
- `dist/` - prebuilt userland binaries

## Building it

No toolchain paths are hardcoded: the scripts locate Visual Studio (via `vswhere`),
the MSVC x64 toolset and the Windows SDK/WDK at run time (`scripts/vsenv.ps1`).
Requirements, env overrides (`WC_VS_PATH`, `WC_MSVC_TOOLSET`, `WC_KITS_ROOT`,
`WC_SDK_VERSION`), outputs and the tested toolchain (VS 18 / MSVC 14.52.37025 / SDK
10.0.26100.0) are in [docs/BUILD.md](docs/BUILD.md).

Userland, admin prompt, repo root:

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
.\build\Deployer.exe
.\build\rktest.exe
.\build\Uninstall.exe
```

Kernel side, on a throwaway VM (driver is test-signed):

```powershell
km\build_km.ps1                       # wincache_km.sys
km\mk_cert.ps1                        # local test cert, then signtool sign /fd sha256
km\dseloader\build_dseloaderp.ps1     # DseLoaderP.exe (PSKD64 is inside)
km\build_probe.ps1 ; km\build_chan.ps1
powershell -File poc\poc_setup.ps1    # service + policy, State=0
km\dseloader\DseLoaderP.exe --svc wincache_km
```

## Policy

Userland reads `HKLM\SYSTEM\CurrentControlSet\Services\wincache_rk\Parameters` every
3 seconds in each injected process. `State` (1/0) is the master switch, `DenyAccess`
makes protected opens fail with `ACCESS_DENIED`, and `HidePaths`, `HideImages`,
`HideRegKeys`, `HideRegValues`, `TrustedImages`, `C2Ips` are MULTI_SZ lists. The
driver reads the same names from its own service key every 250 ms, plus the kernel
toggles (`DkomOn`, `CidOn`, `ObOn`, `StripOn`, `StripMask`, `DevOn`, `WfpOn`, ...).
The full table is at the top of `km/wincache_km.c`.

```powershell
.\build\Deployer.exe --c2ip 127.0.0.1 --extra-path C:\ProgramData\WcTestDir --state 1
.\build\Deployer.exe --config-only --state 0 --c2ip 127.0.0.1
```

## Kernel side, quickly

`wincache_km.c` does without hooks what the DLL does with them: DKOM unlink from
`ActiveProcessLinks`, the PID/TID slot in `PspCidTable` swapped to a decoy object,
`ObRegisterCallbacks` on process handles, `CmRegisterCallbackEx` for registry
enumeration, a minifilter at altitude 370080 for files, and an unlink from
`PsLoadedModuleList` so the driver doesn't show up.

The policy block also drives the extra features. `BlockProcs`/`BlockImages` deny
process creation and kernel image load. `ProtectImages` with `ProtectLevel`/`ProtectSig`/
`ProtectSec` flips the process to PPL. `StealImages` swaps the primary token for the
System token (0x248 on 26100+). `InjectDll` + `InjectTid`/`InjectImages` queues an APC
that calls `LdrLoadDll`. `IOCTL_KM_READ` reads another process's memory from kernel
mode (works on PPL too) and `IOCTL_KM_HANDLE` opens a process with
`ObOpenObjectByPointer` and hands the handle back to you.

`BlindOn` zeroes the kernel's notify mask (`PspNotifyEnableMask`): every process,
thread and image callback an EDR registered stops being called, while the entries stay
in the arrays. The address has no export, so it is resolved at load by scanning the
code around the `PsSet*NotifyRoutine` exports for the `mov eax,[rip+X]; test al,imm8`
pair. With it on, `BlockProcs` stops denying (nothing receives the creation) and the
block comes back the moment it goes off. `SelfProtect` clears
`DriverObject->DriverUnload` and has the registry callback deny delete/set-information
on the service key, so `sc stop` answers 1052 and `reg delete` gets access denied.
Setting `State=0` puts the unload routine back and the driver stops normally. `EtwTiOn` goes after the ETW Threat-Intelligence provider: the
driver locates `EtwThreatIntProvRegHandle` in ntoskrnl data (no export, no symbol: it
scans the data sections for an `ETW_REG_ENTRY` whose GUID entry holds the TI provider
GUID, every pointer checked with `MmIsAddressValid`), then nulls the global. The kernel
TI events are written through `EtwWrite(<handle>, ...)` and both write paths bail out on
a NULL handle, so they stop at the source while the provider stays registered.

The syscall channel is the fun bit: instead of creating a device, it hooks a dxgkrnl
composition object vtable and uses those calls to pass commands (`CommPid`/`CommHandle`
in the registry). `wcchan serve -read <pid> [addr] [size]` and `-hget <pid>` go over
it. `wcboot.c` is a bootstrap that loads the payload with `MmLoadSystemImageEx` and a
driver object built in pool memory, so there's no service key and no `\Driver\...`
entry at all.

`km/kmprobe.c` is the checking tool: one line per check, `--dump`, `--pid`, `--ppl`,
`--hprobe`, `--tok`, `--read`, `--elev`, `--hget`, `--priv`. Everything is listed in
[docs/SCOREBOARD.md](docs/SCOREBOARD.md) and the lab log is in
[docs/RING0_VM_TEST.md](docs/RING0_VM_TEST.md). The DSE loader details and the BYOVD
hunt are in [docs/BYOVD_ALTERNATIVES.md](docs/BYOVD_ALTERNATIVES.md), and
[docs/REDTEAM_PLAYBOOK.md](docs/REDTEAM_PLAYBOOK.md) is how the pieces chain together
in a engagement.

`DevOn=1` exposes a named debug device (`\Device\WincacheKm`) for `kmprobe`; default
is no device. Its access model is in [docs/DEVICE_SECURITY.md](docs/DEVICE_SECURITY.md):
created with `IoCreateDeviceSecure` and the SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)`,
IOCTLs require `FILE_WRITE_DATA` (`0x22A004..0x22A024`), and the dispatcher denies
anyone whose token is not LocalSystem or an elevated Administrators token.

## Where it stands

Scope: this is a personal study of Windows internals (DKOM, callbacks, minifilters,
ETW-TI, object-manager internals), published as lab material and a baseline for
defensive research - not a supported product and not something to run on a machine
you care about.

| part | tested on | what was measured |
|---|---|---|
| userland (`src/`) | Windows 10 Pro 19045 x64 | `rktest` prints `RESULT=1`: process, service, directory and registry hidden, opens fail, C2 connection filtered, protected pid can't be killed, AMSI hooked; `State=0` restores everything |
| driver (`km/wincache_km.c`) | Windows 11 x64 build **26300** (26300.10251), VM, `testsigning` on, service and `wcboot` paths | the rows in `docs/SCOREBOARD.md`; 26100/26200 use the same offsets (not run by the author), older builds are a guess from the offset table in the source |

Not verified: HVCI/VBS (expected to block the driver write paths), Windows 10 for the
kernel side. No soak: the longest clean run with unlink + `BlindOn` + `SelfProtect` was
two minutes; in the 2026-12-24 independent round (State=1 hiding three dummies, local
`kd -kl` attached) the guest bugchecked `0x109` CRITICAL_STRUCTURE_CORRUPTION about
9.5 minutes in - arg3 pointed at the `_EPROCESS` of the hidden dummy (KPP vs local
debugger attribution open, see `docs/RING0_VM_TEST.md`). Kernel patches are version-
and patch-level-dependent; a different build is a new target.

Evidence: scoreboard rows are project tools (`kmprobe`, `devlist`, `t_drvobj`,
`wcchan`) = level A. [docs/VERIFICATION.md](docs/VERIFICATION.md) lists the same
claims against built-in OS tools (level B) and third-party ones (level C: Process
Explorer, Sysmon, `kd`/WinDbg) and records the 2026-12-24 round: process/dir/registry
hiding confirmed by `tasklist`, CIM, .NET, Process Explorer and `kd`; driver absent
from `lm`; `BlindOn` silenced Sysmon Event ID 1; device auth confirmed (err 5 for a
standard user). Still open: MemProcFS/Volatility, WinObj, WPA, Fibratus.

The control-device hardening (`IoCreateDeviceSecure` + SDDL, `FILE_WRITE_DATA`
IOCTLs, dispatcher gate) was re-run on the rebuilt driver on the same 26300.10251 VM
(2026-12-24): elevated `kmprobe` answers `KM_STATUS ... dev=1`, a standard user gets
`IOCTL_OPEN_FAIL=5` / `devlist try FAIL err=5`, `DevOn=0` returns to `err=2` - table in
[docs/RING0_VM_TEST.md](docs/RING0_VM_TEST.md).

This is lab stuff. It patches kernel structures; run it in a VM you can throw away.
