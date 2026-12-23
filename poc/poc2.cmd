@echo off
cd /d C:\UmbraLab\km
echo.
echo  [3] State=1 (live, no reboot): hide process / file / registry, probe with kmprobe
reg add HKLM\SYSTEM\CurrentControlSet\Services\wincache_km\Parameters /v State /t REG_DWORD /d 1 /f >nul
start "" /min C:\UmbraLab\km\wincache_dummy.exe
timeout /t 2 >nul
kmprobe.exe
echo.
echo  tasklist ^| findstr /i wincache      (empty = process hidden)
tasklist | findstr /i wincache
echo.
echo  dir C:\ProgramData ^| findstr /i wincache      (empty = directory hidden)
dir C:\ProgramData | findstr /i wincache
echo.
echo  reg query ...\Services ^| findstr /i wincache_km      (empty = service key hidden)
reg query HKLM\SYSTEM\CurrentControlSet\Services | findstr /i wincache
