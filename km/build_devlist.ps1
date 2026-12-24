$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "..\scripts\vsenv.ps1")
$e = Initialize-MsvcEnv
Set-Location $PSScriptRoot
& cl /nologo /O2 /W3 /DUNICODE /D_UNICODE devlist.c /Fe:devlist.exe /link /SUBSYSTEM:CONSOLE ntdll.lib
if ($LASTEXITCODE -ne 0) { Write-Host "DEVLIST BUILD FAIL"; exit 1 }
Write-Host "DEVLIST BUILD OK"
