@echo off
setlocal
cd /d "%~dp0"
title SabaOS v0.7.0 (QEMU)

echo ==================================================
echo  SabaOS v0.7.0 - web server only OS
echo ==================================================
echo.

rem --- Find qemu-system-x86_64.exe (PATH first, then the default install) ---
set "QEMU="
where qemu-system-x86_64.exe >nul 2>nul
if not errorlevel 1 set "QEMU=qemu-system-x86_64.exe"
if not defined QEMU if exist "C:\Program Files\qemu\qemu-system-x86_64.exe" set "QEMU=C:\Program Files\qemu\qemu-system-x86_64.exe"

if not defined QEMU (
    echo ERROR: qemu-system-x86_64.exe was not found.
    echo.
    echo Install QEMU with winget:
    echo     winget install -e --id SoftwareFreedomConservancy.QEMU
    echo.
    echo Then run this file again.
    echo.
    pause
    exit /b 1
)

rem --- The disk image is the whole OS disk (boot + www + data) ---
set "IMG=sabaos-v0.7.0.img"
if not exist "%IMG%" (
    echo ERROR: %IMG% is missing. Keep this .bat next to the .img file.
    pause
    exit /b 1
)

rem --- UEFI firmware: bundled OVMF first, then QEMU's own edk2 files ---
for %%F in ("%QEMU%") do set "QEMU_DIR=%%~dpF"
set "CODE="
set "VARS_SRC="
if exist "OVMF_CODE.fd" set "CODE=OVMF_CODE.fd"
if exist "OVMF_VARS_TEMPLATE.fd" set "VARS_SRC=OVMF_VARS_TEMPLATE.fd"
if not defined CODE if exist "%QEMU_DIR%share\edk2-x86_64-code.fd" set "CODE=%QEMU_DIR%share\edk2-x86_64-code.fd"
if not defined VARS_SRC if exist "%QEMU_DIR%share\edk2-x86_64-vars.fd" set "VARS_SRC=%QEMU_DIR%share\edk2-x86_64-vars.fd"
if not defined CODE (
    echo ERROR: UEFI firmware ^(OVMF_CODE.fd^) was not found.
    echo Keep OVMF_CODE.fd and OVMF_VARS_TEMPLATE.fd next to this .bat.
    pause
    exit /b 1
)
rem Writable copy of the UEFI variables, created once.
if not exist "OVMF_VARS.fd" (
    if defined VARS_SRC copy "%VARS_SRC%" OVMF_VARS.fd >nul
)
if not exist "OVMF_VARS.fd" (
    echo ERROR: could not create OVMF_VARS.fd in this folder.
    echo Try moving the folder to Desktop or Documents.
    pause
    exit /b 1
)

rem --- Pick three free host ports in 8080..8099 (site + admin + https) ---
rem A leftover QEMU window (or another program) may already hold 8080,
rem and QEMU then refuses to start at all ("Could not set up host
rem forwarding rule"). Probe with PowerShell: try to bind each port and
rem keep the first three that work (site, admin, https). The probe
rem prints "<site> <admin> <https>", using 0 for a slot it could not
rem fill. If PowerShell cannot run, the probe prints nothing and we
rem fall back to 8080 / 8081 / 8082.
rem IMPORTANT: keep the probe free of escaped quotes; cmd cannot parse
rem them inside this for /f line and the window closes instantly.
set "PORT="
set "ADMIN_PORT="
set "HTTPS_PORT="
for /f "tokens=1,2,3" %%P in ('powershell -NoProfile -NonInteractive -Command "$f=@(); foreach ($i in 8080..8099) { if ($f.Count -ge 3) { break }; try { $l = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Any, $i); $l.Start(); $l.Stop(); $f += $i } catch { } }; while ($f.Count -lt 3) { $f += 0 }; Write-Output ($f[0].ToString() + [char]32 + $f[1].ToString() + [char]32 + $f[2].ToString())" 2^>nul') do (
    set "PORT=%%P"
    set "ADMIN_PORT=%%Q"
    set "HTTPS_PORT=%%R"
)
if not defined PORT set "PORT=8080"
if not defined ADMIN_PORT set "ADMIN_PORT=8081"
if not defined HTTPS_PORT set "HTTPS_PORT=8082"

if "%PORT%"=="0" goto :ports_busy
if "%ADMIN_PORT%"=="0" goto :ports_busy
if "%HTTPS_PORT%"=="0" goto :ports_busy

rem Sanity-check the probe output; anything unexpected falls back.
echo %PORT%| findstr /r "^[0-9][0-9]*$" >nul || set "PORT=8080"
echo %ADMIN_PORT%| findstr /r "^[0-9][0-9]*$" >nul || set "ADMIN_PORT=8081"
echo %HTTPS_PORT%| findstr /r "^[0-9][0-9]*$" >nul || set "HTTPS_PORT=8082"
if %PORT% LSS 8080 set "PORT=8080"
if %PORT% GTR 8099 set "PORT=8080"
if %ADMIN_PORT% LSS 8080 set "ADMIN_PORT=8081"
if %ADMIN_PORT% GTR 8099 set "ADMIN_PORT=8081"
if %HTTPS_PORT% LSS 8080 set "HTTPS_PORT=8082"
if %HTTPS_PORT% GTR 8099 set "HTTPS_PORT=8082"
if "%PORT%"=="%ADMIN_PORT%" set "ADMIN_PORT=8081"
if "%PORT%"=="%ADMIN_PORT%" set "PORT=8080"
if "%PORT%"=="%HTTPS_PORT%" set "HTTPS_PORT=8082"
if "%ADMIN_PORT%"=="%HTTPS_PORT%" set "HTTPS_PORT=8082"
if "%PORT%"=="%HTTPS_PORT%" set "PORT=8080"
if "%ADMIN_PORT%"=="%HTTPS_PORT%" set "ADMIN_PORT=8081"
goto :ports_ok
:ports_busy
echo ERROR: could not find three free ports in 8080-8099 on this PC.
echo Close the program using them ^(for example an old
echo SabaOS / QEMU window^) and run this file again.
echo.
pause
exit /b 1
:ports_ok
echo Starting SabaOS in QEMU (UEFI boot from %IMG%)...
echo.
echo   A QEMU window shows the boot menu, then the GUI dashboard
echo   (IP address, requests, access log). Click REBOOT / SHUTDOWN
echo   in the GUI, or press R / S, to stop the OS cleanly.
echo   When the GUI shows the URL, open these in your browser:
echo.
echo       Site  (public page): http://localhost:%PORT%/
echo       Admin (change page): https://localhost:%ADMIN_PORT%/
echo       HTTPS (public page): https://localhost:%HTTPS_PORT%/
echo.
echo   The admin PIN (6 digits) is shown on the SabaOS screen
echo   in the QEMU window. Open the admin URL, type the PIN,
echo   and you can upload / edit / zip-deploy the page and
echo   change detailed settings (HTTPS, production mode, ...).
echo.
echo   HTTPS uses a self-signed certificate at first, so the
echo   browser shows a warning. That is expected; proceed past
echo   it, or import a real certificate in the admin settings.
echo.
if not "%PORT%"=="8080" echo   Note: port 8080 was busy, so other free ports are used.
if not "%PORT%"=="8080" echo.
echo   Close the QEMU window (or press Ctrl+C here) to stop.
echo   Data persists in %IMG%: the access counter keeps
echo   counting across restarts. Copy the .img to back it up;
echo   replace it with a fresh copy to reset everything.
echo.

rem Machine pc (i440fx): v0.1.0 used q35 and panicked at boot on some
rem Windows QEMU builds ("IO-APIC + timer doesn't work"). The boot menu
rem also has a "fallback (noapic)" entry for odd firmware/hardware.
rem Inside the OS the ports are site 80, https 443, admin 8080.
"%QEMU%" ^
    -machine pc ^
    -m 512 ^
    -smp 2 ^
    -drive if=pflash,format=raw,readonly=on,file="%CODE%" ^
    -drive if=pflash,format=raw,file=OVMF_VARS.fd ^
    -drive file="%IMG%",format=raw,if=virtio ^
    -netdev user,id=net0,hostfwd=tcp::%PORT%-:80,hostfwd=tcp::%ADMIN_PORT%-:8080,hostfwd=tcp::%HTTPS_PORT%-:443 ^
    -device virtio-net-pci,netdev=net0 ^
    -device virtio-rng-pci ^
    -vga std ^
    -device qemu-xhci,id=xhci ^
    -device usb-tablet,bus=xhci.0 ^
    -device usb-kbd,bus=xhci.0 ^
    -serial stdio

set "RC=%ERRORLEVEL%"
echo.
if not "%RC%"=="0" (
    echo QEMU exited with error code %RC%.
    echo If another program grabbed a port just now, run this
    echo file again and it will pick a different free port.
) else (
    echo SabaOS stopped. Data is saved in %IMG%.
)
pause
endlocal
