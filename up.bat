@echo off
cd /d "%~dp0"
echo Building and starting (first run takes 1-3 min)...
docker compose up --build -d --wait
if errorlevel 1 (echo Start failed. Try: clean.bat then up.bat & exit /b 1)
echo.
echo ============================================================
echo  Education demo is running (simulation only)
echo.
echo  OPEN THIS:   http://localhost:8484
echo  API health:  http://localhost:8485/api/health
echo.
echo  Stop: down.bat     Wipe everything: clean.bat
echo ============================================================
