# WraithCache (WCRK) - binários ring 3 pré-compilados

Parte userland do WraithCache para Windows x64: serviço + DLL injetada + Deployer.

| arquivo | o que é |
|---|---|
| `Deployer.exe` | instala e inicia o serviço `wincache_rk` (LocalSystem, auto-start) e grava a política em `HKLM\SYSTEM\CurrentControlSet\Services\wincache_rk\Parameters` |
| `wincache_Service.exe` | o binário do serviço |
| `wincache_Dll.dll` | a DLL injetada (hooks NTAPI com Detours) |
| `rktest.exe` | auto-teste: `RESULT=1` quando tudo está oculto |
| `Uninstall.exe` | para o serviço e remove todos os artefatos |

Como Administrador, nesta pasta:

```powershell
.\Deployer.exe
.\rktest.exe          # auto-teste (opcional)
.\Uninstall.exe       # remove tudo
```

O projeto completo - driver ring 0, loaders de bypass do DSE, ferramentas, PoC com
prints e toda a documentação - está na raiz do repositório (`README.md`, `docs/POC.md`).
