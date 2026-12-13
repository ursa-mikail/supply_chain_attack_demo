@echo off
cd /d "%~dp0"
docker compose down
echo Stopped. Data kept. Start again with up.bat
