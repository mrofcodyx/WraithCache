# Independent verification checklist

`docs/SCOREBOARD.md` and `docs/RING0_VM_TEST.md` were produced by tools that live in
this repository (`kmprobe`, `devlist`, `t_drvobj`, `wcchan`). They call ordinary
user-mode APIs, but they are still project code and share its assumptions, so they
cannot rule out a bug that hides in both the driver and the probe.

This file separates the evidence levels: level **A** = project tool, level **B** =
built-in OS tool, level **C** = third-party/independent mechanism. The first
independent round was run on 2026-12-24 in UMBRA-LAB (Windows 11 x64 build
26300.10251, `testsigning` No, driver loaded through `DseLoaderP.exe --svc
wincache_km`, `State=1` hiding a running `wincache_dummy.exe`); readings are in
`docs/RING0_VM_TEST.md` under "2026-12-24 independent round". What could not be run
is listed at the end.

## Evidence levels

| level | meaning | examples in this repo |
|---|---|---|
| A - project tool | transcript from `kmprobe` / `devlist` / `t_drvobj` / `wcchan` | all rows in `docs/SCOREBOARD.md` |
| B - built-in OS tool | command the OS ships, run by hand | `sc query`, `reg query`, `tasklist`, Task Manager, `whoami /priv` |
| C - independent third-party tool | a tool the project does not own | Process Explorer/Hacker, WinObj, `fltMC`, WinDbg/`kd` (`!process`, `lm`), MemProcFS, Volatility, WPA/ETW, Autoruns, Fibratus/Sysmon |

## How to read the scoreboard

- Level **A** rows are reproducible claims with their transcript attached; they show
  the tool and the driver agree on the same observable, nothing more.
- Level **B** checks are cheap and already used in the PoC scripts (`sc`, `reg`,
  `tasklist`); they still go through OS code paths the driver may hook or filter, so
  they are better than A but not clean.
- Level **C** tools maintain their own kernel access (minifilter/driver, direct
  memory reads, offline dumps). Those are the ones that can disagree with the
  driver's view.

## Claims and how to confirm them outside the project

| claim (source) | confirmed with (project tool) | independent check | status (2026-12-24) |
|---|---|---|---|
| hidden process missing from enumeration (`PROC_DUMMY_VISIBLE=0`, `NT_PROC_DUMMY_VISIBLE=0`) | `kmprobe` `CreateToolhelp32Snapshot` + `NtQuerySystemInformation` | Process Explorer / Process Hacker, MemProcFS on a live/crash dump, `kd` `!process 0 0` (walks `PsActiveProcessHead` directly) | **B/C done, partial**: `tasklist` 0 hits, `Get-CimInstance Win32_Process` 0, `[Diagnostics.Process]::GetProcesses()` 0 (State=0 control: 3/3/3); Process Explorer (Sysinternals) status bar `Processes: 150` at State=1 vs `153` at State=0; live `kd -kl !process 0 0` printed 90 processes until the guest bugchecked, none wincache; MEMORY.DMP postmortem: `!process 0 0 wincache_dummy` finds nothing while `dt _EPROCESS` of that object (arg3 of the 0x109) shows `Image: wincache_dummy.exe`, `UniqueProcessId 0x1a74`. MemProcFS not run |
| hidden process cannot be opened | `kmprobe --hprobe` | WinObj / Process Hacker handle view from a different account, Sysinternals `handle` | **not run** (only level-A re-checked) |
| driver absent from `\Driver` and from `SystemModuleInformation` | `t_drvobj`, `kmprobe` | WinObj (`\Driver`), Process Hacker modules, WinDbg `lm` | **C done**: live `kd -kl`: `lm m wincache*` empty, `lm m wc*` only `wcifs`; same in the crash dump while the driver was loaded and hiding |
| hidden file/dir not listed and open denied | `kmprobe` (`FILE_*` rows) | `dir`, Explorer, `fltmc instances`, Process Monitor | **B done + caveat**: `Test-Path` False, `Get-ChildItem` fails, `[IO.File]::ReadAllText` fails; State=0 control OK. `fltmc filters`/`instances` **do list** `wincache_km` at altitude 370080 (5 instances, same at State=0/1) - the minifilter is visible, a detection vector. Explorer/ProcMon not run |
| hidden registry key/value not enumerated | `kmprobe` | `reg query`, Regedit, Process Monitor | **B done**: `Get-ChildItem HKLM:\SYSTEM\CurrentControlSet\Services` -> no wincache match (and .NET throws "No more data available" mid-enum), `reg query ...\Parameters` rc=1; State=0 control: key found, rc=0 |
| kernel memory read of a PPL process | `kmprobe --read`, `wcchan` | `kd` `dq` at the same address, or MemProcFS on a dump | **not run** (only level-A re-checked: `--read`/`--hget`/`wcchan` return `MZ..` from lsass) |
| PPL/protection bytes written (`prot=0x61 sig=62 sec=12`) | `kmprobe --ppl` | Process Explorer protection column, `kd` `dt _EPROCESS` | **not run** (level-A re-checked: `PPL pid=1912 ok=1 prot=0x61 sig=98 sec=12`) |
| token steal to SYSTEM (`whoami` = `nt authority\system`) | `kmprobe --tok`, child `whoami` | `whoami /all` from the target, Process Hacker token tab, `kd` `!token` | **not run** (level-A re-checked: `tok=1`, `TOK_TOKEN_FAIL=5`) |
| `BlindOn` silences EDR callbacks | `kmprobe` (`blind=1`) | register a test callback from an out-of-tree module/EDR, or watch Sysmon/EDR events stop while `BlockProcs` stops denying | **C done (Sysmon)**: Sysmon (own driver + notify callback) logged Event ID 1 for `wincache_dummy.exe` with `BlindOn=0` (2 events); a start with `BlindOn=1` (`hidden=2`) produced **no** new Event 1 (count stayed 2); after `BlindOn=0` starts logged again. `blkP` stayed 0 while blind and became 1 after BlindOn=0 |
| `SelfProtect` blocks stop/delete | `sc stop`, `reg delete` | Process Hacker service delete, `kd` `DriverObject->DriverUnload` is NULL, `fltmc` unload | **partial (B)**: `sc stop` 1052, `reg delete` denied at State=1; `sc stop`/`sc delete` OK at State=0; kd `!drvobj` not captured |
| ETW-TI provider disabled (`etwHandle=0`) | `kmprobe` (`etw*` rows) | WPA/`tracerpt` capture while producing a TI event and check events disappear during `EtwTiOn=1` | **not run** (level-A re-checked: `etw=1 etwEn=1 etwHandle=0x0`, restore to `etwHandle=etwEntry`) |
| control device reachable only by admin | `kmprobe` (elevated) | unelevated `kmprobe`/`devlist try` must return error 5 (see `docs/DEVICE_SECURITY.md`) | **B done**: standard user (`wcstd`) `IOCTL_OPEN_FAIL=5`, `AUX_OPEN_FAIL=5`, `CID_OPEN_FAIL=5`, `devlist try FAIL (err=5)`; elevated `OK (err=0)`; `DevOn=0` -> `err=2` |

## What the round could not cover

- **MemProcFS / Volatility**: no live acquisition path from VirtualBox; a dump exists
  (the guest bugchecked 0x109 during the kd session, `C:\Windows\MEMORY.DMP`), so a
  Volatility/MemProcFS pass on that dump is still open.
- **WinObj / Process Hacker / ProcMon / WPA**: GUI-only or not installed in the guest;
  the built-in and CLI tools above covered the same claims at level B/C.
- **Fibratus** is installed in the guest (`C:\Program Files\Fibratus\Bin`) and is the
  natural next third-party check for the callback/ETW rows.
- **The 0x109**: the guest bugchecked `CRITICAL_STRUCTURE_CORRUPTION` ~9.5 min into
  the `State=1` + local-kd run; arg3 = `_EPROCESS` of the hidden `wincache_dummy.exe`
  (pid 0x1a74). Attribution is open (PatchGuard vs the local debugger session);
  recorded in `docs/RING0_VM_TEST.md`. `kb` was empty (KeBugCheckEx frame only).

## Build matrix to record per test

Every VM row should carry: Windows build (`winver`), `testsigning` state, HVCI/VBS
(`msinfo32`), driver hash, and whether the driver was loaded through the service path
or `wcboot`. The log in `docs/RING0_VM_TEST.md` does this for 26300.10251; older
builds remain untested (see the offset table at the top of `km/wincache_km.c` and the
"Where it stands" section of the README).
