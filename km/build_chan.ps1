$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "..\scripts\vsenv.ps1")
$e = Initialize-MsvcEnv
Set-Location $PSScriptRoot
& cl /nologo /O2 /W3 wcchan.c /Fe:wcchan.exe /link /SUBSYSTEM:CONSOLE advapi32.lib
if ($LASTEXITCODE -ne 0) { Write-Host "CHAN BUILD FAIL"; exit 1 }
Write-Host "CHAN BUILD OK"
