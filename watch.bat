@echo off
chcp 65001 >nul
title LiteBoost - watch (auto)
cd /d "%~dp0"
python -X utf8 liteboost.py watch --ram-threshold 85 --interval 30
