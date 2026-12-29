@echo off
:: Launch Share Migration HTA elevated via mshta
:: (Start-Process on the .hta alone fails when no app is associated with .hta)
set "HTA=%~dp0ShareMigration.hta"
if not exist "%HTA%" (
  echo ERROR: ShareMigration.hta not found next to this script.
  echo Expected: %HTA%
  pause
  exit /b 1
)

:: Pass path via env so PowerShell gets a clean ArgumentList (spaces-safe)
set "SHAREMIG_HTA=%HTA%"
powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath 'mshta.exe' -ArgumentList @($env:SHAREMIG_HTA) -Verb RunAs"
set "EXITCODE=%ERRORLEVEL%"
set "SHAREMIG_HTA="

if not "%EXITCODE%"=="0" (
  echo.
  echo Launch failed or elevation was cancelled.
  pause
  exit /b 1
)
