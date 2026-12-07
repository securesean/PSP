@echo off
setlocal EnableExtensions

title Personal Security Product (PSP) - Installer

set "NO_PAUSE=0"
for %%A in (%*) do (
    if /I "%%~A"=="/nopause" set "NO_PAUSE=1"
    if /I "%%~A"=="--no-pause" set "NO_PAUSE=1"
    if /I "%%~A"=="-nopause" set "NO_PAUSE=1"
)

:: Check for Administrator privileges; self-elevate via UAC if needed
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    set "PSP_SELF=%~f0"
    set "PSP_ARGS=%*"
    powershell -NoProfile -ExecutionPolicy Bypass -Command "try { if ($env:PSP_ARGS) { Start-Process -FilePath $env:PSP_SELF -ArgumentList $env:PSP_ARGS -Verb RunAs } else { Start-Process -FilePath $env:PSP_SELF -Verb RunAs } } catch { exit 1 }"
    if errorlevel 1 (
        echo.
        echo [ERROR] Administrator privileges are required to install PSP.
        if "%NO_PAUSE%"=="0" pause
        exit /b 1
    )
    exit /b 0
)

:: Locate PSP_Console.exe (same folder for extracted releases, or .\bin / .\PSP_Console\bin\Release from repo root)
set "PSP_DIR=%~dp0"
set "PSP_EXE="
if exist "%PSP_DIR%PSP_Console.exe" (
    set "PSP_EXE=%PSP_DIR%PSP_Console.exe"
) else if exist "%PSP_DIR%bin\PSP_Console.exe" (
    set "PSP_DIR=%PSP_DIR%bin\"
    set "PSP_EXE=%PSP_DIR%PSP_Console.exe"
) else if exist "%PSP_DIR%PSP_Console\bin\Release\PSP_Console.exe" (
    set "PSP_DIR=%PSP_DIR%PSP_Console\bin\Release\"
    set "PSP_EXE=%PSP_DIR%PSP_Console.exe"
)

if not defined PSP_EXE (
    echo [ERROR] PSP_Console.exe was not found next to this script.
    echo         Make sure you extracted the entire release archive, or run build.ps1 first.
    if "%NO_PAUSE%"=="0" pause
    exit /b 1
)

if not exist "%PSP_DIR%PSP_Notifier.exe" (
    echo [ERROR] PSP_Notifier.exe was not found in "%PSP_DIR%".
    echo         Make sure all files from the release archive are in the same folder.
    if "%NO_PAUSE%"=="0" pause
    exit /b 1
)

set "PSP_INSTALL_DIR=%ProgramW6432%\PSP"
if not defined ProgramW6432 set "PSP_INSTALL_DIR=%ProgramFiles%\PSP"

echo ============================================================================
echo  Personal Security Product (PSP) Installer
echo ============================================================================
echo.
echo Source folder: %PSP_DIR%
echo.

:: Unblock files extracted from a downloaded GitHub release archive (removes Zone.Identifier ADS)
set "PSP_UNBLOCK_DIR=%PSP_DIR%"
powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-ChildItem -LiteralPath $env:PSP_UNBLOCK_DIR -File -ErrorAction SilentlyContinue | Unblock-File -ErrorAction SilentlyContinue"

echo Installing PSP Windows Service and user-mode toast notifier...
echo.
"%PSP_EXE%" -install
set "INSTALL_EXIT=%errorlevel%"

echo.
sc query PSPService >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] PSPService was not detected after installation. Check the output above or %ProgramData%\PSP_Logs for details.
    if "%NO_PAUSE%"=="0" pause
    exit /b 1
)

if %INSTALL_EXIT% neq 0 (
    echo [WARNING] PSP_Console.exe exited with code %INSTALL_EXIT%.
)

echo ============================================================================
echo  PSP installation complete!
echo ============================================================================
echo  Install path : %PSP_INSTALL_DIR%
echo  Logs folder  : %ProgramData%\PSP_Logs
echo  Service name : PSPService
echo.
echo  Optional next steps (from an elevated prompt):
echo    "%PSP_INSTALL_DIR%\PSP_Console.exe" -sysmon
echo        Install Sysmon with PSP's tuned configuration
echo    "%PSP_INSTALL_DIR%\PSP_Console.exe" -SecurityEvaluation
echo        Run a host security evaluation
echo    "%PSP_INSTALL_DIR%\PSP_Console.exe" -uninstall
echo        Uninstall PSP completely
echo ============================================================================
echo.

if "%NO_PAUSE%"=="0" pause
exit /b 0
