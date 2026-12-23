param([string]$src = "wincache_km.c")
$m = "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC\14.52.37025"
$wk = "C:\Program Files (x86)\Windows Kits\10"
$km = "$wk\Include\10.0.26100.0\km"
$sh = "$wk\Include\10.0.26100.0\shared"
$km64 = "$wk\Lib\10.0.26100.0\km\x64"
$env:PATH = "$m\bin\Hostx64\x64;$env:PATH"
$out = Join-Path $PSScriptRoot ([IO.Path]::GetFileNameWithoutExtension($src) + ".sys")
$obj = Join-Path $PSScriptRoot ([IO.Path]::GetFileNameWithoutExtension($src) + ".obj")
$args1 = @("/nologo", "/c", "/O2", "/GS-", "/GF-", "/Gy-", "/W3", "/wd4324", "/Zl",
  "/D", "_UNICODE", "/D", "UNICODE", "/D", "AMD64", "/D", "_AMD64_",
  "/I$km", "/I$km\crt", "/I$sh", "/I$m\include",
  "/Fo$obj", $src)
& cl @args1
if ($LASTEXITCODE -ne 0) { Write-Host "COMPILE FAILED"; exit 1 }
$um64 = "$wk\Lib\10.0.26100.0\um\x64"
$libs = @("ntoskrnl.lib", "hal.lib", "BufferOverflowK.lib", "fltMgr.lib", "ntstrsafe.lib", "wdmsec.lib", "fwpkclnt.lib", "uuid.lib", "aux_klib.lib")
& link /nologo /DRIVER /INTEGRITYCHECK /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /NODEFAULTLIB /OUT:$out /LIBPATH:$km64 /LIBPATH:$um64 $obj @libs
if ($LASTEXITCODE -ne 0) { Write-Host "LINK FAILED"; exit 1 }
Write-Host "KM BUILD OK: $out"
