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
& cl /nologo /O2 /W3 kmprobe.c /Fe:kmprobe.exe /link /SUBSYSTEM:CONSOLE advapi32.lib ntdll.lib
if ($LASTEXITCODE -ne 0) { Write-Host "PROBE BUILD FAIL"; exit 1 }
& cl /nologo /O2 /W3 /DUNICODE /D_UNICODE /DUNICODE dummy.c /Fe:wincache_dummy.exe /link /SUBSYSTEM:CONSOLE advapi32.lib ntdll.lib
if ($LASTEXITCODE -ne 0) { Write-Host "DUMMY BUILD FAIL"; exit 1 }
Write-Host "UM BUILD OK"
