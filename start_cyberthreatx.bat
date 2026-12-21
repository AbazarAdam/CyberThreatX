@echo off
cd /d "%~dp0"
title CyberThreatX
if not exist ".venv\Scripts\python.exe" (echo .venv not found & pause & exit /b 1)
start "" http://localhost:5000
".venv\Scripts\python.exe" run_all.py
pause
