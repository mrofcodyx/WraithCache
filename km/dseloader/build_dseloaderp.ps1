$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "..\..\scripts\vsenv.ps1")
$e = Initialize-MsvcEnv
Set-Location $PSScriptRoot
& rc /nologo /fo pskd64.res pskd64.rc
if ($LASTEXITCODE -ne 0) { Write-Host "RC FAIL"; exit 1 }
& cl /nologo /O2 /W3 /EHsc /DUNICODE /D_UNICODE /I.. MainPskd.cpp pskd64.res /Fe:DseLoaderP.exe /link /SUBSYSTEM:CONSOLE advapi32.lib shlwapi.lib dbghelp.lib urlmon.lib psapi.lib ntdll.lib ole32.lib shell32.lib user32.lib
if ($LASTEXITCODE -ne 0) { Write-Host "DSELOADERP BUILD FAIL"; exit 1 }
Write-Host "DSELOADERP BUILD OK"
