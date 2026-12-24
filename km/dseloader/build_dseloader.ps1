$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "..\..\scripts\vsenv.ps1")
$e = Initialize-MsvcEnv
Set-Location $PSScriptRoot
& cl /nologo /O2 /W3 /EHsc /DUNICODE /D_UNICODE Main.cpp /Fe:DseLoader.exe /link /SUBSYSTEM:CONSOLE advapi32.lib shlwapi.lib dbghelp.lib urlmon.lib psapi.lib ntdll.lib ole32.lib shell32.lib user32.lib
if ($LASTEXITCODE -ne 0) { Write-Host "DSELOADER BUILD FAIL"; exit 1 }
Write-Host "DSELOADER BUILD OK"
