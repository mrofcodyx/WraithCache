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

## Estado

Userland: testado no Windows 10 Pro 19045 x64, `rktest` dá `RESULT=1` (processo,
serviço, diretório e registro ocultos, open negado, C2 filtrado, pid protegido não
morre, AMSI hookado). Com `State=0` tudo volta.

Driver: testado no Windows 11 build 26300, que é o da VM. 26100/26200 usam os mesmos
offsets; builds mais antigos são palpite por tabela e eu não testei. Só x64. HVCI/VBS
não testei (provavelmente bloqueia), o mais longo que deixei com tudo ligado (unlink do
módulo, `BlindOn`, `SelfProtect`) foram dois minutos sem bugcheck, o que também não é
soak, então não conte com isso num soak test.

Só para VM de laboratório. Isso mexe em estrutura do kernel.
