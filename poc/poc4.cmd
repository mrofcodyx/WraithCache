@echo off
cd /d C:\UmbraLab\km
echo.
echo  [5] State=0 (A/B, live): everything visible again, no reboot, no driver reload
reg add HKLM\SYSTEM\CurrentControlSet\Services\wincache_km\Parameters /v State /t REG_DWORD /d 0 /f >nul
timeout /t 1 >nul
kmprobe.exe | findstr /i "PROC_DUMMY_VISIBLE NT_PROC_DUMMY DRV_MODULE_VISIBLE REG_SVC_KEY FILE_OPEN_OK FILE_DIR_IN_PROGRAMDATA"
echo.
echo  [6] cleanup
taskkill /f /im wincache_dummy.exe >nul 2>&1
sc stop wincache_km >nul 2>&1
sc delete wincache_km >nul 2>&1
echo  done
