param([string]$src = "wctestdll.c")
$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "..\scripts\vsenv.ps1")
$e = Initialize-MsvcEnv
Set-Location $PSScriptRoot
$out = Join-Path $PSScriptRoot ([IO.Path]::GetFileNameWithoutExtension($src) + ".dll")
& cl /nologo /O2 /LD $src "/Fe$out" /link user32.lib kernel32.lib
if ($LASTEXITCODE -ne 0) { Write-Host "DLL BUILD FAILED"; exit 1 }
Write-Host "DLL BUILD OK: $out"
