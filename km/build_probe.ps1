$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "..\scripts\vsenv.ps1")
$e = Initialize-MsvcEnv
Set-Location $PSScriptRoot
& cl /nologo /O2 /W3 kmprobe.c /Fe:kmprobe.exe /link /SUBSYSTEM:CONSOLE advapi32.lib ntdll.lib
if ($LASTEXITCODE -ne 0) { Write-Host "PROBE BUILD FAIL"; exit 1 }
& cl /nologo /O2 /W3 /DUNICODE /D_UNICODE /DUNICODE dummy.c /Fe:wincache_dummy.exe /link /SUBSYSTEM:CONSOLE advapi32.lib ntdll.lib
if ($LASTEXITCODE -ne 0) { Write-Host "DUMMY BUILD FAIL"; exit 1 }
Write-Host "UM BUILD OK"
