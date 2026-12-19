@echo off
chcp 65001 >nul
title LiteBoost - restore
cd /d "%~dp0"
python -X utf8 liteboost.py restore --relaunch
echo.
pause
