@echo off
chcp 65001 >nul
title LiteBoost - probe run (nothing is changed)
cd /d "%~dp0"
python -X utf8 liteboost.py scan
echo.
python -X utf8 liteboost.py boost
echo.
pause
