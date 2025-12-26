@echo off
echo Starting CyberDefender Nepal Development Environment...

:: Start Backend
echo Starting Backend...
start "CyberDefender Backend" cmd /c "cd backend && python -m venv venv 2>nul && venv\Scripts\activate && pip install -r requirements.txt && uvicorn main:app --reload --host 0.0.0.0 --port 8000"

:: Wait a moment
timeout /t 5 /nobreak >nul

:: Start Frontend
echo Starting Frontend...
start "CyberDefender Frontend" cmd /c "cd frontend && npm install && npm run dev"

echo.
echo Development servers starting...
echo Backend: http://localhost:8000
echo Frontend: http://localhost:3000
echo API Docs: http://localhost:8000/api/docs
echo.
pause
