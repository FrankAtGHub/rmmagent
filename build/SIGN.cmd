@echo off
REM ================================================================
REM  RTG / CyberOps365 agent signing  (T-104277)
REM  Place on VM122 as rtgsign.cmd (or put this folder on PATH) so
REM  Frank can just type:  rtgsign
REM  Self-elevates (architect #448198) - accept the UAC prompt.
REM ================================================================

REM --- self-elevate: if not admin, relaunch this .cmd elevated ---
net session >nul 2>&1
if %errorlevel% neq 0 (
  echo Administrator is required for signing - elevating ^(accept the UAC prompt^)...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)

setlocal EnableExtensions
cd /d "%~dp0"
echo ==================================================================
echo   RTG / CyberOps365 agent signing   (T-104277)   [Administrator]
echo   Folder: %~dp0
echo ==================================================================
echo.

REM --- Azure Trusted Signing login check (signing needs an Azure credential) ---
where az >nul 2>&1
if %errorlevel%==0 (
  az account show >nul 2>&1
  if errorlevel 1 (
    echo   [!] You are NOT signed in to Azure Trusted Signing.
    echo       Run once:   az login
    echo       then run rtgsign again.
    echo.
    pause
    exit /b 1
  ) else (
    echo   [ok] Azure login present.
  )
) else (
  echo   [i] 'az' CLI not detected. If signing fails with an auth error,
  echo       sign in to Azure Trusted Signing first, then re-run.
)
echo.
echo   Running the brand gate, then signing...
echo ------------------------------------------------------------------
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0sign-cyberops365.ps1"
set RC=%errorlevel%
echo ------------------------------------------------------------------
echo.
if "%RC%"=="0" (
  echo   RESULT: SIGNED OK. Tell the deployer the signed file is ready.
) else (
  echo   RESULT: NOT SIGNED  ^(gate REFUSED or signing error, code %RC%^).
  echo   Nothing was signed. Read the lines above for why.
)
echo.
pause
