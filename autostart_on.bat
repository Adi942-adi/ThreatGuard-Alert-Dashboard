@echo off
set "F=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\ThreatGuard.bat"
> "%F%" echo @call "%~dp0start.bat"
echo Threat Guard will now start when you sign in.
pause
