@echo off
cd /d "%~dp0"
py -m venv venv || python -m venv venv
venv\Scripts\python -m pip install -r requirements.txt || goto fail
venv\Scripts\python guard.py --test-alert
echo Done. Now double-click start.bat
pause
exit /b 0
:fail
echo Install failed. Check that Python is installed and you are online.
pause
