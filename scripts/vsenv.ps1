# Shared toolchain discovery for the WraithCache build scripts.
#
# Dot-source this file from any build script, then call:
#   $e = Initialize-MsvcEnv            # userland: MSVC + Windows SDK (um/ucrt/shared)
#   $e = Initialize-MsvcEnv -Kernel    # kernel:   MSVC + WDK (km/km\crt/shared)
#
# It sets $env:PATH, $env:INCLUDE and $env:LIB for the current process and returns
# an object with the resolved paths as properties (Msvc, Kits, SdkVersion, IncUm,
# IncKm, LibUm, LibKm, ...) so scripts never hardcode a machine-specific path.
#
# Discovery order
#   Visual Studio : $env:WC_VS_PATH -> vswhere.exe -> scan Program Files\Microsoft Visual Studio
#   MSVC toolset  : $env:WC_MSVC_TOOLSET -> highest version under <VS>\VC\Tools\MSVC
#   Kits root     : $env:WC_KITS_ROOT -> registry Installed Roots\KitsRoot10 -> default path
#   SDK/WDK ver   : $env:WC_SDK_VERSION -> highest version that has the headers/libs needed
#                   (the kernel build additionally requires Include\<ver>\km and Lib\<ver>\km\x64,
#                    i.e. the Windows Driver Kit installed on top of the SDK)

function Get-VsInstallPath {
    if ($env:WC_VS_PATH) {
        if (Test-Path (Join-Path $env:WC_VS_PATH 'VC\Tools\MSVC')) { return $env:WC_VS_PATH.TrimEnd('\') }
        throw "WC_VS_PATH='$env:WC_VS_PATH' has no VC\Tools\MSVC directory."
    }
    $vswhere = @(
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe",
        "$env:ProgramFiles\Microsoft Visual Studio\Installer\vswhere.exe"
    ) | Where-Object { $_ -and (Test-Path $_) }
    foreach ($vw in $vswhere) {
        $p = & $vw -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
        if ($p) {
            $p = ("$p" -split "`r?`n")[0].Trim()
            if ($p -and (Test-Path (Join-Path $p 'VC\Tools\MSVC'))) { return $p }
        }
    }
    $cands = @()
    foreach ($base in @("$env:ProgramFiles\Microsoft Visual Studio", "${env:ProgramFiles(x86)}\Microsoft Visual Studio")) {
        if (-not (Test-Path $base)) { continue }
        foreach ($ed in (Get-ChildItem $base -Directory -ErrorAction SilentlyContinue)) {
            foreach ($inst in (Get-ChildItem $ed.FullName -Directory -ErrorAction SilentlyContinue)) {
                if (Test-Path (Join-Path $inst.FullName 'VC\Tools\MSVC')) { $cands += $inst.FullName }
            }
        }
    }
    if ($cands.Count -gt 0) { return $cands[0] }
    throw "Visual Studio with the C++ x64 toolset was not found. Install the 'Desktop development with C++' workload (MSVC x64 compiler) or set WC_VS_PATH."
}

function Find-MsvcToolset {
    param([string]$VsPath)
    if ($env:WC_MSVC_TOOLSET) {
        $m = $env:WC_MSVC_TOOLSET.TrimEnd('\')
        if (-not (Test-Path (Join-Path $m 'bin\Hostx64\x64\cl.exe'))) {
            throw "WC_MSVC_TOOLSET='$m' does not contain bin\Hostx64\x64\cl.exe."
        }
        return $m
    }
    $dir = Join-Path $VsPath 'VC\Tools\MSVC'
    $cands = @(Get-ChildItem $dir -Directory -ErrorAction SilentlyContinue |
        Where-Object { Test-Path (Join-Path $_.FullName 'bin\Hostx64\x64\cl.exe') } |
        Sort-Object Name -Descending)
    if ($cands.Count -eq 0) {
        throw "No x64 MSVC toolset with cl.exe under '$dir'. Install the MSVC x64 build tools or set WC_MSVC_TOOLSET."
    }
    return $cands[0].FullName
}

function Find-KitsRoot {
    if ($env:WC_KITS_ROOT) {
        if (Test-Path $env:WC_KITS_ROOT) { return $env:WC_KITS_ROOT.TrimEnd('\') }
        throw "WC_KITS_ROOT='$env:WC_KITS_ROOT' does not exist."
    }
    $reg = 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots'
    if (Test-Path $reg) {
        $r = (Get-ItemProperty $reg -ErrorAction SilentlyContinue).KitsRoot10
        if ($r -and (Test-Path $r)) { return $r.TrimEnd('\') }
    }
    $def = "${env:ProgramFiles(x86)}\Windows Kits\10"
    if (Test-Path $def) { return $def }
    throw "Windows Kits 10 not found. Install the Windows SDK (and the WDK for kernel builds) or set WC_KITS_ROOT."
}

function Find-SdkVersion {
    param([string]$KitsRoot, [switch]$Kernel)
    $check = {
        param($v)
        $inc = Join-Path $KitsRoot "Include\$v"
        $lib = Join-Path $KitsRoot "Lib\$v"
        $need = @("$inc\um", "$inc\ucrt", "$inc\shared", "$lib\um\x64")
        if ($Kernel) { $need += @("$inc\km", "$inc\km\crt", "$inc\km\wdmsec.h", "$lib\km\x64") }
        foreach ($p in $need) { if (-not (Test-Path $p)) { return $false } }
        return $true
    }
    if ($env:WC_SDK_VERSION) {
        $v = $env:WC_SDK_VERSION
        if (& $check $v) { return $v }
        $extra = if ($Kernel) { " (kernel build also needs the Windows Driver Kit for this SDK: Include\$v\km and Lib\$v\km\x64)" } else { "" }
        throw "WC_SDK_VERSION='$v' is incomplete under '$KitsRoot'$extra."
    }
    $vers = @(Get-ChildItem (Join-Path $KitsRoot 'Include') -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^10\.\d+\.\d+' } |
        Sort-Object { [version]$_.Name } -Descending)
    foreach ($d in $vers) { if (& $check $d.Name) { return $d.Name } }
    if ($Kernel) {
        throw "No SDK version under '$KitsRoot' has the WDK kernel files (Include\<ver>\km, Lib\<ver>\km\x64). Install the Windows Driver Kit matching your SDK (Visual Studio Installer -> 'Windows Driver Kit') or set WC_SDK_VERSION."
    }
    throw "No usable Windows SDK found under '$KitsRoot\Include'. Install the Windows SDK or set WC_SDK_VERSION."
}

function Initialize-MsvcEnv {
    param([switch]$Kernel)
    $vs   = Get-VsInstallPath
    $msvc = Find-MsvcToolset -VsPath $vs
    $kits = Find-KitsRoot
    $sdk  = Find-SdkVersion -KitsRoot $kits -Kernel:$Kernel

    $e = [pscustomobject]@{
        Vs         = $vs
        Msvc       = $msvc
        Kits       = $kits
        SdkVersion = $sdk
        HostBin    = Join-Path $msvc 'bin\Hostx64\x64'
        SdkBin     = Join-Path $kits "bin\$sdk\x64"
        IncUm      = Join-Path $kits "Include\$sdk\um"
        IncUcrt    = Join-Path $kits "Include\$sdk\ucrt"
        IncShared  = Join-Path $kits "Include\$sdk\shared"
        IncKm      = Join-Path $kits "Include\$sdk\km"
        IncKmCrt   = Join-Path $kits "Include\$sdk\km\crt"
        LibUm      = Join-Path $kits "Lib\$sdk\um\x64"
        LibUcrt    = Join-Path $kits "Lib\$sdk\ucrt\x64"
        LibKm      = Join-Path $kits "Lib\$sdk\km\x64"
        MsvcInc    = Join-Path $msvc 'include'
        MsvcLib    = Join-Path $msvc 'lib\x64'
    }

    $env:PATH = "$($e.HostBin);$($e.SdkBin);$env:PATH"
    if ($Kernel) {
        $env:INCLUDE = "$($e.MsvcInc);$($e.IncKm);$($e.IncKmCrt);$($e.IncShared)"
        $env:LIB     = "$($e.MsvcLib);$($e.LibKm);$($e.LibUm)"
    } else {
        $env:INCLUDE = "$($e.MsvcInc);$($e.IncUcrt);$($e.IncUm);$($e.IncShared)"
        $env:LIB     = "$($e.MsvcLib);$($e.LibUcrt);$($e.LibUm)"
    }
    return $e
}
