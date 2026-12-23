# WraithCache - PoC lab setup (service + policy, State=0).
# Run once before loading the driver. Everything here is the same install the
# Deployer / service path performs; it just sets State=0 so the driver comes up
# inert and the policy is flipped live later.

$ErrorActionPreference = "Continue"
New-Item -ItemType Directory -Force C:\ProgramData\WinCache | Out-Null
"hidden-data" | Out-File C:\ProgramData\WinCache\hidden.bin -Encoding ascii

sc.exe stop wincache_km 2>$null | Out-Null
sc.exe delete wincache_km 2>$null | Out-Null
Start-Sleep -Milliseconds 500
sc.exe create wincache_km type= filesys start= demand binPath= C:\UmbraLab\km\wincache_km.sys | Out-Null

$k = "HKLM:\SYSTEM\CurrentControlSet\Services\wincache_km"

# minifilter: the instance must exist before FltRegisterFilter, and its name
# must NOT match HideRegKeys (wincache_*), or FltMgr finds no instance.
New-Item -Path "$k\Instances\WRCK Instance" -Force | Out-Null
Set-ItemProperty -Path "$k\Instances" -Name DefaultInstance -Value "WRCK Instance" -Type String -Force
Set-ItemProperty -Path "$k\Instances\WRCK Instance" -Name Altitude -Value "370080" -Type String -Force
Set-ItemProperty -Path "$k\Instances\WRCK Instance" -Name Flags -Value 0 -Type DWord -Force
Remove-Item -Path "$k\Instances\wincache_km" -Force -Recurse -ErrorAction SilentlyContinue

New-Item -Path "$k\Parameters" -Force | Out-Null
Set-ItemProperty -Path "$k\Parameters" -Name State -Value 0 -Type DWord -Force
Set-ItemProperty -Path "$k\Parameters" -Name DenyAccess -Value 1 -Type DWord -Force
Set-ItemProperty -Path "$k\Parameters" -Name HideImages -Value @("wincache_*") -Type MultiString -Force
Set-ItemProperty -Path "$k\Parameters" -Name HidePaths -Value @("C:\ProgramData\WinCache") -Type MultiString -Force
Set-ItemProperty -Path "$k\Parameters" -Name HideRegKeys -Value @("wincache_*") -Type MultiString -Force
Set-ItemProperty -Path "$k\Parameters" -Name HideRegValues -Value @("wincache_*") -Type MultiString -Force
Set-ItemProperty -Path "$k\Parameters" -Name DkomOn -Value 1 -Type DWord -Force
Set-ItemProperty -Path "$k\Parameters" -Name CidOn -Value 1 -Type DWord -Force
Set-ItemProperty -Path "$k\Parameters" -Name ObOn -Value 1 -Type DWord -Force
Set-ItemProperty -Path "$k\Parameters" -Name StripOn -Value 1 -Type DWord -Force
Set-ItemProperty -Path "$k\Parameters" -Name StripMask -Value 1 -Type DWord -Force
Set-ItemProperty -Path "$k\Parameters" -Name wincache_secret -Value "topsecret" -Type String -Force

"SETUP_OK  service=wincache_km  policy State=0"
