$m = "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC\14.52.37025"
$wk = "C:\Program Files (x86)\Windows Kits\10"
$inc = "$wk\Include\10.0.26100.0"
$lib = "$wk\Lib\10.0.26100.0"
$env:PATH = "$m\bin\Hostx64\x64;$wk\bin\10.0.26100.0\x64;$env:PATH"
$env:LIB = "$m\lib\x64;$lib\um\x64;$lib\ucrt\x64;$env:LIB"
$env:INCLUDE = "$m\include;$inc\ucrt;$inc\shared;$inc\um;$env:INCLUDE"
Set-Location $PSScriptRoot
& rc /nologo /fo pskd64.res pskd64.rc
if ($LASTEXITCODE -ne 0) { Write-Host "RC FAIL"; exit 1 }
& cl /nologo /O2 /W3 /EHsc /DUNICODE /D_UNICODE /I.. MainPskd.cpp pskd64.res /Fe:DseLoaderP.exe /link /SUBSYSTEM:CONSOLE advapi32.lib shlwapi.lib dbghelp.lib urlmon.lib psapi.lib ntdll.lib ole32.lib shell32.lib user32.lib
if ($LASTEXITCODE -ne 0) { Write-Host "DSELOADERP BUILD FAIL"; exit 1 }
Write-Host "DSELOADERP BUILD OK"
