param([string]$src = "wctestdll.c")
$m = "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC\14.52.37025"
$wk = "C:\Program Files (x86)\Windows Kits\10"
$sh = "$wk\Include\10.0.26100.0\shared"
$um = "$wk\Include\10.0.26100.0\um"
$ul = "$wk\Lib\10.0.26100.0\um\x64"
$ul2 = "$wk\Lib\10.0.26100.0\ucrt\x64"
$uc = "$wk\Include\10.0.26100.0\ucrt"
$env:PATH = "$m\bin\Hostx64\x64;$wk\bin\10.0.26100.0\x64;$env:PATH"
$env:LIB = "$m\lib\x64;$ul;$ul2;$env:LIB"
$env:INCLUDE = "$m\include;$uc;$sh;$um;$env:INCLUDE"
Set-Location $PSScriptRoot
$out = Join-Path $PSScriptRoot ([IO.Path]::GetFileNameWithoutExtension($src) + ".dll")
& cl /nologo /O2 /LD $src "/Fe$out" /link user32.lib kernel32.lib
if ($LASTEXITCODE -ne 0) { Write-Host "DLL BUILD FAILED"; exit 1 }
Write-Host "DLL BUILD OK: $out"
