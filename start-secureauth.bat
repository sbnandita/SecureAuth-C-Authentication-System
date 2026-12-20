@echo off
title SecureAuth Launcher
cd /d "%~dp0"

echo ==================================================
echo   Starting SecureAuth...
echo   URL: http://localhost:8080
echo ==================================================

tasklist /FI "IMAGENAME eq secureauth_server.exe" 2>NUL | find /I "secureauth_server.exe" >NUL
if "%ERRORLEVEL%"=="0" (
    echo SecureAuth server is already running! Opening browser...
) else (
    start "SecureAuth Server" cmd /k "cd /d ""%~dp0backend"" && secureauth_server.exe"
    timeout /t 2 /nobreak >nul
)

start "" "http://localhost:8080"

echo.
echo SecureAuth is open at http://localhost:8080
echo Close the "SecureAuth Server" window when you are done.
timeout /t 2 /nobreak >nul
exit /b 0
