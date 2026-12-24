param([string]$src = "wincache_km.c")
$ErrorActionPreference = "Stop"
# Toolchain paths come from scripts/vsenv.ps1 (vswhere + Windows Kits discovery).
# The kernel build needs the Windows Driver Kit installed on top of the SDK
# (Include\<ver>\km, Lib\<ver>\km\x64). Overrides: WC_MSVC_TOOLSET, WC_KITS_ROOT,
# WC_SDK_VERSION, WC_VS_PATH -- see docs/BUILD.md.
. (Join-Path $PSScriptRoot "..\scripts\vsenv.ps1")
$e = Initialize-MsvcEnv -Kernel
Write-Host "[*] MSVC $($e.Msvc)"
Write-Host "[*] WDK  $($e.SdkVersion) under $($e.Kits)"
Set-Location $PSScriptRoot

$out = Join-Path $PSScriptRoot ([IO.Path]::GetFileNameWithoutExtension($src) + ".sys")
$obj = Join-Path $PSScriptRoot ([IO.Path]::GetFileNameWithoutExtension($src) + ".obj")
# /GS (stack cookie) is left at the compiler default: BufferOverflowK.lib is
# linked below and supplies the kernel side security-cookie support.
$args1 = @("/nologo", "/c", "/O2", "/GF-", "/Gy-", "/W3", "/wd4324", "/Zl",
  "/D", "_UNICODE", "/D", "UNICODE", "/D", "AMD64", "/D", "_AMD64_",
  "/I$($e.IncKm)", "/I$($e.IncKmCrt)", "/I$($e.IncShared)", "/I$($e.MsvcInc)",
  "/Fo$obj", $src)
& cl @args1
if ($LASTEXITCODE -ne 0) { Write-Host "COMPILE FAILED"; exit 1 }
$libs = @("ntoskrnl.lib", "hal.lib", "BufferOverflowK.lib", "fltMgr.lib", "ntstrsafe.lib", "wdmsec.lib", "fwpkclnt.lib", "uuid.lib", "aux_klib.lib")
& link /nologo /DRIVER /INTEGRITYCHECK /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /NODEFAULTLIB /OUT:$out /LIBPATH:$($e.LibKm) /LIBPATH:$($e.LibUm) $obj @libs
if ($LASTEXITCODE -ne 0) { Write-Host "LINK FAILED"; exit 1 }
Write-Host "KM BUILD OK: $out"
