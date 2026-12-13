@echo off
cd /d "%~dp0"
docker compose down -v --rmi local --remove-orphans
echo Cleaned: containers, database volume and images removed.
