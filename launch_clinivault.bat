@echo off
setlocal enabledelayedexpansion
title CliniVault — Clinical Data Research Workbench
REM Resolve optional folder argument BEFORE changing working directory so relative paths work
set "CUSTOM_DIR="
if not "%~1"=="" set "CUSTOM_DIR=%~f1"
cd /d "%~dp0"

set "PORT=8000"
set "URL=http://127.0.0.1:%PORT%"
set "DB_FILE=clinivault.duckdb"
set "DATA_DIR=data\coherent-clinical-data-csv"

echo ============================================================
echo   CliniVault — Mini Clinical Data Platform
echo ============================================================
echo.

REM 1. Pick virtual environment Python if present, otherwise system Python
if exist ".venv\Scripts\python.exe" (
    set "PYTHON=.venv\Scripts\python.exe"
) else (
    set "PYTHON=python"
)

"%PYTHON%" --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python 3.10+ was not found on PATH.
    echo         Install Python from https://www.python.org/downloads/ and re-run.
    pause
    exit /b 1
)

REM 2. Auto-install dependencies into .venv if core packages are missing
"%PYTHON%" -c "import duckdb, pyarrow, fastapi, multipart, uvicorn, typer, rich" >nul 2>&1
if errorlevel 1 (
    echo [INSTALL] Core dependencies missing. Setting up local .venv and installing CliniVault...
    if not exist ".venv\Scripts\python.exe" (
        python -m venv .venv
        if errorlevel 1 (
            echo [ERROR] Failed to create virtual environment.
            pause
            exit /b 1
        )
    )
    set "PYTHON=.venv\Scripts\python.exe"
    "%PYTHON%" -m pip install --upgrade pip >nul 2>&1
    "%PYTHON%" -m pip install -e ".[dev]"
    if errorlevel 1 (
        echo [ERROR] Failed to install CliniVault dependencies.
        pause
        exit /b 1
    )
    echo [OK] CliniVault installed successfully.
    echo.
)

REM 3. Check if server is already running on PORT FIRST (prevents WinError 32 file-lock crash on custom folder!)
powershell -NoProfile -Command "try { $r = Invoke-WebRequest -UseBasicParsing -Uri '%URL%/api/health' -TimeoutSec 1; if ($r.StatusCode -eq 200) { exit 0 } else { exit 1 } } catch { exit 1 }" >nul 2>&1
if %errorlevel%==0 (
    if not "%CUSTOM_DIR%"=="" (
        echo [SWITCH] CliniVault server is already running; hot-swapping to "%CUSTOM_DIR%"...
        powershell -NoProfile -Command "$body = @{ data_dir = $env:CUSTOM_DIR; date_shift = $true } | ConvertTo-Json; Invoke-RestMethod -Method Post -Uri ($env:URL + '/api/dataset/load-folder') -ContentType 'application/json' -Body $body | Out-Null"
        if errorlevel 1 (
            echo [ERROR] Live dataset switch failed on "%CUSTOM_DIR%".
            pause
            exit /b 1
        )
    ) else (
        echo [OK] CliniVault server is already running at %URL%
    )
    echo      Opening Clinical Research Workbench in your browser...
    start "" "%URL%"
    exit /b 0
)

REM 4. If a custom folder was passed (argument or drag-and-drop), run ETL on it before starting server
if not "%CUSTOM_DIR%"=="" (
    echo [SETUP] Custom dataset folder provided: "%CUSTOM_DIR%"
    echo         Running CliniVault ETL pipeline...
    echo.
    "%PYTHON%" -m clinivault run --data-dir "%CUSTOM_DIR%" --db-path "%DB_FILE%"
    if errorlevel 1 (
        echo.
        echo [ERROR] ETL pipeline failed on "%CUSTOM_DIR%". Check the messages above.
        pause
        exit /b 1
    )
    echo.
)

REM 5. Build DuckDB store automatically if missing and default dataset folder exists
if not exist "%DB_FILE%" (
    if exist "%DATA_DIR%\patients.csv" (
        echo [SETUP] %DB_FILE% not found. Running ETL pipeline on %DATA_DIR%...
        echo.
        "%PYTHON%" -m clinivault run --data-dir "%DATA_DIR%" --db-path "%DB_FILE%"
        if errorlevel 1 (
            echo.
            echo [ERROR] ETL pipeline failed. Check the messages above.
            pause
            exit /b 1
        )
        echo.
    ) else (
        echo [INFO] No prebuilt %DB_FILE% or default %DATA_DIR% found.
        echo        Opening the Workbench UI so you can choose your own CSV folder in the browser.
        echo.
    )
)

REM 6. Wait in the background until /api/health responds 200, then open the browser
echo [START] Launching server at %URL% ...
echo         Your browser will open automatically once ready.
echo         Tip: Click "Change folder" in the top bar anytime to load another CSV folder.
echo         Keep this window open; press Ctrl+C to stop the server.
echo.

start "" /b powershell -NoProfile -WindowStyle Hidden -Command "for ($i=0; $i -lt 40; $i++) { try { $r = Invoke-WebRequest -UseBasicParsing -Uri '%URL%/api/health' -TimeoutSec 1; if ($r.StatusCode -eq 200) { Start-Process '%URL%'; break } } catch {} ; Start-Sleep -Milliseconds 500 }"

REM 7. Start the FastAPI + Workbench UI server in the foreground
"%PYTHON%" -m clinivault serve --db-path "%DB_FILE%" --host 127.0.0.1 --port %PORT%

if errorlevel 1 (
    echo.
    echo [ERROR] Server exited unexpectedly.
    pause
)
endlocal
