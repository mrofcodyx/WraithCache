# Building WraithCache

All build scripts discover the toolchain at run time through `scripts/vsenv.ps1`;
there are no machine-specific paths in the scripts. It queries `vswhere.exe` for the
Visual Studio installation, picks the newest x64 MSVC toolset, reads the Windows Kits
root from `HKLM\SOFTWARE\Microsoft\Windows Kits\Installed Roots`, and selects the
newest SDK version that actually contains the headers/libs needed (the kernel build
requires the WDK's `Include\<ver>\km` and `Lib\<ver>\km\x64`, so it fails early with a
clear message when the WDK is missing).

## Prerequisites

| component | needed for | notes |
|---|---|---|
| Windows 10/11 x64, PowerShell 5.1 | everything | the scripts are plain `.ps1` |
| Visual Studio 2019/2022/2026 with the **Desktop development with C++** workload (MSVC x64 toolset, `Hostx64\x64\cl.exe`) | everything | discovered via `vswhere.exe` |
| Windows SDK 10 | everything | `um`, `ucrt`, `shared` headers + x64 libs |
| Windows Driver Kit (WDK) 10 matching the SDK | `km/build_km.ps1` only | adds `Include\<ver>\km`, `Include\<ver>\km\crt`, `Lib\<ver>\km\x64`; installed from the Visual Studio Installer ("Windows Driver Kit") or the WDK standalone installer |
| `rc.exe`, `link.exe` | `km/dseloader/build_dseloaderp.ps1`, all | come with the SDK / MSVC |

Toolchain the repository was last built with (Windows 11 x64 host):

- Visual Studio 18 Community, MSVC toolset **14.52.37025**
- Windows SDK + WDK **10.0.26100.0**
- Windows PowerShell 5.1

Newer SDK/WDK builds and newer MSVC toolsets are expected to work (the driver has
version-dependent offset tables, but those are runtime offsets, not compile-time).

## How the toolchain is located

`scripts/vsenv.ps1` exposes `Initialize-MsvcEnv` (userland) and
`Initialize-MsvcEnv -Kernel` (adds the WDK `km` headers/libs). It sets `PATH`,
`INCLUDE` and `LIB` for the current PowerShell process and returns the resolved
paths.

Overrides, when auto-discovery picks the wrong thing (e.g. several Visual Studio
editions, a side-by-side SDK, or `vswhere.exe` absent):

| variable | meaning | example |
|---|---|---|
| `WC_VS_PATH` | Visual Studio install directory | `C:\Program Files\Microsoft Visual Studio\18\Community` |
| `WC_MSVC_TOOLSET` | MSVC toolset directory (must contain `bin\Hostx64\x64\cl.exe`) | `C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC\14.52.37025` |
| `WC_KITS_ROOT` | Windows Kits 10 root | `C:\Program Files (x86)\Windows Kits\10` |
| `WC_SDK_VERSION` | SDK/WDK version directory under `Include\` | `10.0.26100.0` |

```powershell
$env:WC_SDK_VERSION = "10.0.26100.0"
km\build_km.ps1
```

If a component is missing the script stops with a message naming what is needed
(for example "No SDK version under ... has the WDK kernel files ...").

## Targets

Run from an elevated prompt; any working directory works (each script `Set-Location`s
to its own folder), except `build.ps1` which is meant to be run from the repo root.

| script | output | notes |
|---|---|---|
| `build.ps1` | `build\wincache_Dll.dll`, `wincache_Service.exe`, `Deployer.exe`, `Uninstall.exe`, `rktest.exe`, `amsitest.exe`, `UnloadTool.exe`, `wincache_dummy.exe`, `childprobe.exe`, `loadhold.exe`, `childparent.exe`, `netprobe.exe` + generated `build\Raw.h` | embeds the DLL and service into `Deployer.exe`; `build\` is git-ignored |
| `km\build_km.ps1` | `km\wincache_km.sys` | kernel build (`-Kernel` env, WDK required). Stack cookies (`/GS`) are **enabled** (compiler default); `BufferOverflowK.lib` is linked for the kernel security-cookie support |
| `km\mk_cert.ps1` | `km\wc_test.pfx`, `km\wc_test.cer` | self-signed code-signing cert; parameters `-OutDir`, `-Password`, `-Subject` |
| `km\build_probe.ps1` | `km\kmprobe.exe`, `km\wincache_dummy.exe` | |
| `km\build_chan.ps1` | `km\wcchan.exe` | |
| `km\build_devlist.ps1` | `km\devlist.exe` | |
| `km\build_dll.ps1` | `km\wctestdll.dll` | test DLL for the APC injection path |
| `km\dseloader\build_dseloader.ps1` | `km\dseloader\DseLoader.exe` | embeds ufudev64 (`Driver/ufudev.hpp`) |
| `km\dseloader\build_dseloaderp.ps1` | `km\dseloader\DseLoaderP.exe` | embeds `pskd64.sys` via `pskd64.rc` (`rc.exe` + `cl.exe`) |

Driver signing (test signing only, throwaway VM):

```powershell
km\mk_cert.ps1
signtool sign /fd sha256 /f km\wc_test.pfx /p wcdev123 km\wincache_km.sys
```

`km\build_km.ps1` links with `/INTEGRITYCHECK`, so the image must be signed before it
loads on a machine where test signing is on. `km\t_drvobj.c` has no build script of its
own; build it like `devlist.c`:

```powershell
. .\scripts\vsenv.ps1 ; Initialize-MsvcEnv | Out-Null
cl /nologo /O2 /W3 km\t_drvobj.c /Fe:km\t_drvobj.exe /link /SUBSYSTEM:CONSOLE advapi32.lib ntdll.lib
```

## What is not in the build

- `wincache_km.sys` is not distributed prebuilt; `dist/` holds only the prebuilt
  userland binaries (same sizes as a fresh `build.ps1` run; bytes differ only in the
  PE timestamp).
- The DSE loaders carry their own vulnerable driver (`ufudev64` / `PSKD64`), embedded
  at compile time; no external driver file is needed at run time.
- `poc\poc_setup.ps1` still points at the author's lab path (`C:\UmbraLab\km`); adjust
  it to your VM if you replay the PoC.
