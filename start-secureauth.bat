@echo off
title SecureAuth Launcher
cd /d "%~dp0"

echo Starting SecureAuth (C Backend + React Frontend on http://localhost:8080)...
start "SecureAuth Server" cmd /k "cd /d ""%~dp0backend"" && secureauth_server.exe"

timeout /t 2 /nobreak >nul
start "" "http://localhost:8080"

echo.
echo SecureAuth is running at http://localhost:8080
echo Close the SecureAuth Server window when you are done.
exit /b 0
