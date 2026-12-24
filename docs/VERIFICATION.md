# Independent verification checklist

`docs/SCOREBOARD.md` and `docs/RING0_VM_TEST.md` were produced by tools that live in
this repository (`kmprobe`, `devlist`, `t_drvobj`, `wcchan`). They call ordinary
user-mode APIs, but they are still project code and share its assumptions, so they
cannot rule out a bug that hides in both the driver and the probe.

This file separates the two evidence levels and lists what a researcher should
confirm with tools the project did not write. None of the rows in the
**independent** column have been run by the author yet; they are the next step, not
a result.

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

| claim (source) | confirmed with (project tool) | independent check to run | status |
|---|---|---|---|
| hidden process missing from enumeration (`PROC_DUMMY_VISIBLE=0`, `NT_PROC_DUMMY_VISIBLE=0`) | `kmprobe` `CreateToolhelp32Snapshot` + `NtQuerySystemInformation` | Process Explorer / Process Hacker (also `System Information` view), MemProcFS `-forensic` on a live/crash dump, `kd` `!process 0 0` attached over COM/pipe (the debugger walks `PsActiveProcessHead` directly) | not run |
| hidden process cannot be opened | `kmprobe --hprobe` | WinObj / Process Hacker handle view from a different account, Sysinternals `handle` | not run |
| driver absent from `\Driver` and from `SystemModuleInformation` | `t_drvobj`, `kmprobe` | WinObj (`\Driver`), Process Hacker modules, WinDbg `lm` on the VM (KD is not filtered by the driver's list edits if you attach over COM/pipe; confirm `PsLoadedModuleList` is really unlinked) | not run |
| hidden file/dir not listed and open denied | `kmprobe` (`FILE_*` rows) | `dir`, Explorer, `fltmc instances` (minifilter at 370080 visible), Process Monitor | not run |
| hidden registry key/value not enumerated | `kmprobe` | `reg query`, Regedit, Process Monitor `RegQueryValue` | not run |
| kernel memory read of a PPL process | `kmprobe --read`, `wcchan` | compare with a `kd` `dq` read at the same address in the VM, or MemProcFS on a dump | not run |
| PPL/protection bytes written (`prot=0x61 sig=62 sec=12`) | `kmprobe --ppl` | Process Explorer (protection column), `kd` `dt _EPROCESS ...` | not run |
| token steal to SYSTEM (`whoami` = `nt authority\system`) | `kmprobe --tok`, child `whoami` | `whoami /all` from the target, Process Hacker token tab, `kd` `!token` | not run |
| `BlindOn` silences EDR callbacks | `kmprobe` (`blind=1`) | register a test callback from an out-of-tree module/EDR, or watch Sysmon/EDR events stop while `BlockProcs` stops denying; verify with a third-party driver | not run |
| `SelfProtect` blocks stop/delete | `sc stop`, `reg delete` | Process Hacker service delete, `kd` inspect `DriverObject->DriverUnload` is NULL, `fltmc` unload of the minifilter | not run |
| ETW-TI provider disabled (`etwEn=0`) | `kmprobe` (`etw*` rows) | WPA/`tracerpt` capture while producing a TI event (e.g. `VirtualAlloc` in a second process) and check events disappear during `EtwTiOn=1` | not run |
| control device reachable only by admin | `kmprobe` (elevated) | unelevated `kmprobe`/`devlist try` must return error 5 (see `docs/DEVICE_SECURITY.md`) | not run |

## Build matrix to record per test

Every VM row should carry: Windows build (`winver`), `testsigning` state, HVCI/VBS
(`msinfo32`), driver hash, and whether the driver was loaded through the service path
or `wcboot`. The log in `docs/RING0_VM_TEST.md` does this for 26300.10251; older
builds remain untested (see the offset table at the top of `km/wincache_km.c` and the
"Where it stands" section of the README).
