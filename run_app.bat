@echo off
echo ========================================
echo  PhishNetra - AI Phishing Detection
echo ========================================
echo.

echo [1/2] Initialising Database...
venv\Scripts\python.exe init_db.py
if %errorlevel% neq 0 (
    echo ERROR: Database initialisation failed!
    echo Make sure MySQL is running and credentials in database.py are correct.
    pause
    exit /b 1
)

echo.
echo [2/2] Launching Flask Server...
echo  App is ready at: http://localhost:5000
echo  Press Ctrl+C to stop the server.
echo.

REM Open browser 2 seconds after launch
start /b cmd /c "timeout /t 2 /nobreak >nul && start http://localhost:5000"

REM Start Flask (keeps window open)
venv\Scripts\python.exe app.py

pause
