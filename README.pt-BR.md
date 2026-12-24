# WraithCache (WCRK)

![banner](assets/banner.png)

[EN](README.md) | **PT-BR**

Rootkit para Windows x64 em duas camadas: ring 3 (serviço + DLL injetada com hooks
Detours) e um driver WDM de kernel. Toda a configuração vive no registro, então dá
para ligar e desligar a ocultação com o troço rodando.

Fiz isso estudando internals de kernel na minha própria VM. Esconde processo, arquivo,
chave de registro, conexão e o próprio driver. No lado do kernel tem as coisas que
eu queria aprender: leitura de memória de qualquer processo (PPL incluso), abrir
handle pelo kernel, roubar token, marcar processo como PPL, injetar DLL por APC,
filtro WFP e um canal ring3<->ring0 que não usa device object.

![PoC no Windows 11 x64 build 26300](assets/poc.gif)

Esse GIF é da VM mesmo (VirtualBox, Windows 11 build 26300, `testsigning` off,
blocklist de driver vulnerável ligada). O texto completo e os scripts ficam em
[docs/POC.md](docs/POC.md) e [poc/](poc/).

## Como usar

Nenhum script carrega caminho fixo de toolchain: `scripts/vsenv.ps1` localiza Visual
Studio (via `vswhere`), o toolset MSVC x64 e o Windows SDK/WDK na hora. Requisitos,
overrides (`WC_VS_PATH`, `WC_MSVC_TOOLSET`, `WC_KITS_ROOT`, `WC_SDK_VERSION`), saídas
e a toolchain testada (VS 18 / MSVC 14.52.37025 / SDK 10.0.26100.0) estão em
[docs/BUILD.md](docs/BUILD.md).

Lado userland (admin, na raiz):

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
.\build\Deployer.exe
.\build\rktest.exe
.\build\Uninstall.exe
```

Lado kernel (VM descartável, driver test-signed):

```powershell
km\build_km.ps1                       # gera wincache_km.sys
km\mk_cert.ps1                        # cert de teste, depois signtool sign /fd sha256
km\dseloader\build_dseloaderp.ps1     # DseLoaderP.exe com PSKD64 embutido
km\build_probe.ps1 ; km\build_chan.ps1
powershell -File poc\poc_setup.ps1    # serviço + política, State=0
km\dseloader\DseLoaderP.exe --svc wincache_km
```

O `poc_setup.ps1` usa os caminhos da minha VM (`C:\UmbraLab\km`), então ajuste antes
de rodar em outro lugar.

## Política

No ring 3, `HKLM\SYSTEM\CurrentControlSet\Services\wincache_rk\Parameters`, relido a
cada 3 s em cada processo injetado. `State` é o interruptor (1/0), `DenyAccess` faz o
open protegido voltar `ACCESS_DENIED`, e o resto são MULTI_SZ: `HidePaths`,
`HideImages`, `HideRegKeys`, `HideRegValues`, `TrustedImages`, `C2Ips`.

O driver lê os mesmos nomes da chave dele (`...\Services\wincache_km\Parameters`) a
cada 250 ms, mais os toggles do kernel: `DkomOn`, `CidOn`, `ObOn`, `StripOn`,
`StripMask`, `DevOn`, `WfpOn`, `WfpPort`, `WfpApps`, `BlockProcs`, `BlockImages`,
`ProtectImages`, `ProtectLevel`, `ProtectSig`, `ProtectSec`, `StealImages`, `StealPid`,
`InjectDll`, `InjectTid`, `InjectImages`, `ElevatePid`, `ElevateHandle`, `ElevateMask`,
`PrivPid`, `PrivBits`, `CommPid`, `CommHandle`. Está tudo documentado no topo do
`km/wincache_km.c`.

```powershell
.\build\Deployer.exe --c2ip 127.0.0.1 --extra-path C:\ProgramData\WcTestDir --state 1
.\build\Deployer.exe --config-only --state 0 --c2ip 127.0.0.1
```

## O que tem no driver

`km/wincache_km.c` faz sem hook o que a DLL faz com hook: desencadeia o processo da
`ActiveProcessLinks` (DKOM), troca o slot de PID/TID na `PspCidTable` por um objeto
isca, usa `ObRegisterCallbacks` nos handles de processo, `CmRegisterCallbackEx` no
registro, minifilter em altitude 370080 para arquivo e se desencadeia da
`PsLoadedModuleList` para não aparecer na lista de módulos.

O canal de syscall é a parte que eu mais gostei: em vez de criar um device, ele
sequestra a vtable de um objeto de composição do dxgkrnl e passa os comandos por ali
(`CommPid`/`CommHandle` no registro). `wcchan serve -read <pid> [addr] [size]` e
`-hget <pid>` usam esse caminho. O `wcboot.c` é um bootstrap que carrega o payload com
`MmLoadSystemImageEx` e monta o DRIVER_OBJECT no pool, sem chave de serviço e sem
`\Driver\<nome>`.

Duas chaves a mais no bloco de política: `BlindOn` zera o `PspNotifyEnableMask`, e com
isso todo callback de processo/thread/imagem registrado continua na lista mas deixa de
ser chamado (com ele ligado o `BlockProcs` para de negar, porque ninguém recebe a
criação; desligando volta na hora). O endereço não é exportado, então o driver acha no
load varrendo o código em volta dos exports `PsSet*NotifyRoutine` pelo par
`mov eax,[rip+X]; test al,imm8`. `SelfProtect` anula o `DriverObject->DriverUnload` e
manda o callback de registro negar delete/set-information na chave do serviço: `sc stop`
responde 1052 e `reg delete` leva acesso negado. Com `State=0` o unload volta e o
driver para normal. `EtwTiOn` ataca o provedor ETW Threat-Intelligence: o
driver acha o `EtwThreatIntProvRegHandle` em `.data` (sem export e sem simbolo, varrendo
as secoes de dados atras de um `ETW_REG_ENTRY` cujo GUID entry carrega o GUID do
provedor, cada ponteiro validado com `MmIsAddressValid`) e zera o global. Os eventos de
TI sao escritos via `EtwWrite(<handle>, ...)` e os dois caminhos desistem com handle
NULL, entao param na origem mesmo com o provedor ainda registrado.

Para conferir tem o `kmprobe` (`--dump`, `--pid`, `--ppl`, `--hprobe`, `--tok`,
`--read`, `--elev`, `--hget`, `--priv`) e o `devlist`, que lista `\Device` e `\GLOBAL??`.
Os números medidos ficam em [docs/SCOREBOARD.md](docs/SCOREBOARD.md) e o diário de
bancada (com as coisas que deram errado) está em
[docs/RING0_VM_TEST.md](docs/RING0_VM_TEST.md). O loader de DSE e a caça aos BYOVD
estão em [docs/BYOVD_ALTERNATIVES.md](docs/BYOVD_ALTERNATIVES.md), e o
[docs/REDTEAM_PLAYBOOK.md](docs/REDTEAM_PLAYBOOK.md) amarra as peças numa cadeia.

`DevOn=1` expõe um device de depuração com nome (`\Device\WincacheKm`) para o
`kmprobe`; o padrão é nenhum device. O modelo de acesso está em
[docs/DEVICE_SECURITY.md](docs/DEVICE_SECURITY.md): criado com `IoCreateDeviceSecure`
e SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)`, IOCTLs exigem `FILE_WRITE_DATA`
(`0x22A004..0x22A024`) e o dispatcher nega quem não tenha token de LocalSystem ou de
Administrador elevado.

## Estado

Escopo: estudo pessoal de internals do Windows (DKOM, callbacks, minifilter, ETW-TI,
object manager), publicado como material de laboratório e base para pesquisa
defensiva - não é produto e não é para rodar em máquina de produção.

| parte | testada em | o que foi medido |
|---|---|---|
| userland (`src/`) | Windows 10 Pro 19045 x64 | `rktest` dá `RESULT=1`: processo, serviço, diretório e registro ocultos, open negado, C2 filtrado, pid protegido não morre, AMSI hookado; `State=0` restaura tudo |
| driver (`km/wincache_km.c`) | Windows 11 x64 build **26300** (26300.10251), VM, `testsigning` ligado, caminhos service e `wcboot` | as linhas do `docs/SCOREBOARD.md`; 26100/26200 usam os mesmos offsets (não rodados pelo autor), builds mais antigos são palpite pela tabela de offsets no código |

Não verificado: HVCI/VBS (esperado bloquear), Windows 10 no kernel. Sem soak: a corrida
limpa mais longa com unlink + `BlindOn` + `SelfProtect` foram dois minutos; na rodada
independente de 2026-12-24 (`State=1` com três dummies escondidas e `kd -kl` local
ligado) o guest deu bugcheck `0x109` CRITICAL_STRUCTURE_CORRUPTION com ~9,5 min - arg3
apontou para o `_EPROCESS` da dummy escondida (atribuição KPP vs debugger local em
aberto, ver `docs/RING0_VM_TEST.md`). Patch de kernel depende de versão e patch level;
build diferente é alvo novo.

Evidência: as linhas do scoreboard saíram das ferramentas do próprio repo (`kmprobe`,
`devlist`, `t_drvobj`, `wcchan`) = nível A. [docs/VERIFICATION.md](docs/VERIFICATION.md)
lista as mesmas alegações contra ferramentas do SO (nível B) e de terceiros (nível C:
Process Explorer, Sysmon, `kd`/WinDbg) e registra a rodada de 2026-12-24: processo/dir/
registro ocultos confirmados por `tasklist`, CIM, .NET, Process Explorer e `kd`; driver
ausente do `lm`; `BlindOn` calou o Sysmon Event ID 1; acesso ao device confirmado
(err 5 para usuário padrão). Em aberto: MemProcFS/Volatility, WinObj, WPA, Fibratus.

Só para VM de laboratório. Isso mexe em estrutura do kernel.
