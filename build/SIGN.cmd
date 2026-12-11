@echo off
setlocal EnableExtensions
cd /d "%~dp0"
echo ==================================================================
echo   RTG / CyberOps365 agent signing   (T-104277)
echo   Folder: %~dp0
echo ==================================================================
echo.
echo   This signs the CyberOps365 agent in this folder. Signing does NOT
echo   need an elevated / admin prompt - it runs as you, using your Azure
echo   Trusted Signing login.
echo.

REM --- Azure Trusted Signing login check (signing needs an Azure credential) ---
where az >nul 2>&1
if %errorlevel%==0 (
  az account show >nul 2>&1
  if errorlevel 1 (
    echo   [!] You are NOT signed in to Azure Trusted Signing.
    echo       Run this once:   az login
    echo       then double-click SIGN.cmd again.
    echo.
    pause
    exit /b 1
  ) else (
    echo   [ok] Azure login present.
  )
) else (
  echo   [i] 'az' CLI not detected here. If signing fails with an auth error,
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
