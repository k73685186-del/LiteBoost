@echo off
chcp 65001 >nul
title LiteBoost - boost
cd /d "%~dp0"
python -X utf8 liteboost.py boost --apply
echo.
pause
