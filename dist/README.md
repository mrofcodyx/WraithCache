# WraithCache (WCRK) - prebuilt ring-3 binaries

Windows x64 userland part of WraithCache: service + injected DLL + Deployer.

| file | what it is |
|---|---|
| `Deployer.exe` | installs and starts the `wincache_rk` service (LocalSystem, auto-start) and writes the policy under `HKLM\SYSTEM\CurrentControlSet\Services\wincache_rk\Parameters` |
| `wincache_Service.exe` | the service binary |
| `wincache_Dll.dll` | the injected DLL (Detours NTAPI hooks) |
| `rktest.exe` | self-test: `RESULT=1` when everything hides |
| `Uninstall.exe` | stops the service and removes every artifact |

Run as Administrator from this folder:

```powershell
.\Deployer.exe
.\rktest.exe          # optional self-test
.\Uninstall.exe       # full removal
```

The full project - ring-0 driver, DSE bypass loaders, tools, PoC with screenshots and
all docs - is in the repository root (`README.md`, `docs/POC.md`).
