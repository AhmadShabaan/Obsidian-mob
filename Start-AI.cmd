@echo off
rem Runs Start-AI.ps1 even when PowerShell script execution is disabled.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Start-AI.ps1"
exit /b %errorlevel%
