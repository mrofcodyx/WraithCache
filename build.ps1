$ErrorActionPreference = "Stop"
$root  = Split-Path -Parent $MyInvocation.MyCommand.Path
$src   = Join-Path $root "src"
$build = Join-Path $root "build"
New-Item -ItemType Directory -Force -Path $build | Out-Null

$msvc   = "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC\14.52.37025"
$sdkInc = "C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0"
$sdkLib = "C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0"
$sdkBin = "C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64"
$env:PATH    = "$msvc\bin\Hostx64\x64;$sdkBin;$env:PATH"
$env:INCLUDE = "$msvc\include;$sdkInc\ucrt;$sdkInc\um;$sdkInc\shared"
$env:LIB     = "$msvc\lib\x64;$sdkLib\ucrt\x64;$sdkLib\um\x64"

Push-Location $build
try {
    Write-Host "[*] Building DLL"
    cl /nologo /std:c++17 /EHsc /O2 /MT /LD /DUNICODE /D_UNICODE /I"$src" /I"$src\detours" `
        /Fe:"$build\wincache_Dll.dll" /Fo:"$build\\" `
        "$src\dllmain.cpp" "$src\hooks.cpp" "$src\rootkit.cpp" "$src\policy.cpp" `
        /link /SUBSYSTEM:WINDOWS /LIBPATH:"$src\detours" detours.lib user32.lib advapi32.lib shlwapi.lib iphlpapi.lib ws2_32.lib
    if ($LASTEXITCODE -ne 0) { throw "DLL build failed" }

    Write-Host "[*] Building Service"
    cl /nologo /std:c++17 /EHsc /O2 /MT /DUNICODE /D_UNICODE /I"$src" `
        /Fe:"$build\wincache_Service.exe" /Fo:"$build\\" `
        "$src\Service.cpp" /link /SUBSYSTEM:CONSOLE advapi32.lib psapi.lib user32.lib
    if ($LASTEXITCODE -ne 0) { throw "Service build failed" }

    Write-Host "[*] Generating Raw.h"
    $dll = [IO.File]::ReadAllBytes("$build\wincache_Dll.dll")
    $svc = [IO.File]::ReadAllBytes("$build\wincache_Service.exe")
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("#pragma once")
    [void]$sb.AppendLine("static const unsigned char rkDll[] = {")
    for ($i=0; $i -lt $dll.Length; $i++) {
        if ($i % 24 -eq 0) { [void]$sb.Append("  ") }
        [void]$sb.Append("0x{0:X2}," -f $dll[$i])
        if ($i % 24 -eq 23) { [void]$sb.AppendLine() }
    }
    [void]$sb.AppendLine("};")
    [void]$sb.AppendLine("static const unsigned char rkService[] = {")
    for ($i=0; $i -lt $svc.Length; $i++) {
        if ($i % 24 -eq 0) { [void]$sb.Append("  ") }
        [void]$sb.Append("0x{0:X2}," -f $svc[$i])
        if ($i % 24 -eq 23) { [void]$sb.AppendLine() }
    }
    [void]$sb.AppendLine("};")
    [IO.File]::WriteAllText("$build\Raw.h", $sb.ToString(), [Text.UTF8Encoding]::new($false))

    Write-Host "[*] Building Deployer"
    cl /nologo /std:c++17 /EHsc /O2 /MT /DUNICODE /D_UNICODE /I"$src" /I"$build" `
        /Fe:"$build\Deployer.exe" /Fo:"$build\\" "$src\Deployer.cpp" `
        /link /SUBSYSTEM:CONSOLE advapi32.lib
    if ($LASTEXITCODE -ne 0) { throw "Deployer build failed" }

    Write-Host "[*] Building Uninstall"
    cl /nologo /std:c++17 /EHsc /O2 /MT /DUNICODE /D_UNICODE /I"$src" `
        /Fe:"$build\Uninstall.exe" /Fo:"$build\\" "$src\Uninstall.cpp" `
        /link /SUBSYSTEM:CONSOLE advapi32.lib psapi.lib
    if ($LASTEXITCODE -ne 0) { throw "Uninstall build failed" }

    Write-Host "[*] Building rktest"
    cl /nologo /std:c++17 /EHsc /O2 /MT /DUNICODE /D_UNICODE /I"$src" `
        /Fe:"$build\rktest.exe" /Fo:"$build\\" "$src\rktest.cpp" `
        /link /SUBSYSTEM:CONSOLE advapi32.lib psapi.lib
    if ($LASTEXITCODE -ne 0) { throw "rktest build failed" }

    Write-Host "[*] Building amsitest"
    cl /nologo /std:c++17 /EHsc /O2 /MT /DUNICODE /D_UNICODE /I"$src" `
        /Fe:"$build\amsitest.exe" /Fo:"$build\\" "$src\amsitest.cpp" `
        /link /SUBSYSTEM:CONSOLE
    if ($LASTEXITCODE -ne 0) { throw "amsitest build failed" }

    Write-Host "[*] Building UnloadTool"
    cl /nologo /std:c++17 /EHsc /O2 /MT /DUNICODE /D_UNICODE /I"$src" `
        /Fe:"$build\UnloadTool.exe" /Fo:"$build\\" "$src\UnloadTool.cpp" `
        /link /SUBSYSTEM:CONSOLE psapi.lib
    if ($LASTEXITCODE -ne 0) { throw "UnloadTool build failed" }

    Write-Host "[*] Building child tests"
    Copy-Item "$src\wincache_dummy.cpp" "$build\wd_src.cpp" -Force
    cl /nologo /std:c++17 /EHsc /O2 /MT /DUNICODE /D_UNICODE /I"$src" `
        /Fe:"$build\wincache_dummy.exe" /Fo:"$build\\" "$build\wd_src.cpp" `
        /link /SUBSYSTEM:CONSOLE
    if ($LASTEXITCODE -ne 0) { throw "wincache_dummy build failed" }
    cl /nologo /std:c++17 /EHsc /O2 /MT /DUNICODE /D_UNICODE /I"$src" `
        /Fe:"$build\childprobe.exe" /Fo:"$build\\" "$src\childprobe.cpp" `
        /link /SUBSYSTEM:CONSOLE
    if ($LASTEXITCODE -ne 0) { throw "childprobe build failed" }
    cl /nologo /std:c++17 /EHsc /O2 /MT /DUNICODE /D_UNICODE /I"$src" `
        /Fe:"$build\loadhold.exe" /Fo:"$build\\" "$src\loadhold.cpp" `
        /link /SUBSYSTEM:CONSOLE
    if ($LASTEXITCODE -ne 0) { throw "loadhold build failed" }
    cl /nologo /std:c++17 /EHsc /O2 /MT /DUNICODE /D_UNICODE /I"$src" `
        /Fe:"$build\childparent.exe" /Fo:"$build\\" "$src\childparent.cpp" `
        /link /SUBSYSTEM:CONSOLE
    if ($LASTEXITCODE -ne 0) { throw "childparent build failed" }

    Write-Host "[*] Building netprobe (unhooked control)"
    cl /nologo /std:c++17 /EHsc /O2 /MT /DUNICODE /D_UNICODE /I"$src" `
        /Fe:"$build\netprobe.exe" /Fo:"$build\\" "$src\netprobe.cpp" `
        /link /SUBSYSTEM:CONSOLE advapi32.lib iphlpapi.lib ws2_32.lib
    if ($LASTEXITCODE -ne 0) { throw "netprobe build failed" }

    Write-Host "BUILD OK"
    Get-ChildItem $build -File | Select-Object Name,Length | Format-Table -AutoSize
} finally {
    Pop-Location
}
