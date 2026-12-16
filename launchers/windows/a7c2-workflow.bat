@echo off
setlocal
chcp 65001 >nul
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0a7c2-workflow.ps1" %*
set "rc=%errorlevel%"
if "%~1"=="" if not "%rc%"=="0" (
    setlocal EnableDelayedExpansion
    if not "!cmdcmdline:/c =!"=="!cmdcmdline!" pause
    endlocal
)
exit /b %rc%
