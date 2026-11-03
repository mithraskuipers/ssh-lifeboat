@echo off
setlocal
cd /d "%~dp0"

set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY where python >nul 2>nul && set "PY=python"
if not defined PY goto nopython

if exist ".venv\Scripts\python.exe" goto havevenv
echo First run: creating virtual environment...
%PY% -m venv .venv
if errorlevel 1 goto novenv

:havevenv
".venv\Scripts\python.exe" -c "import cryptography" >nul 2>nul
if not errorlevel 1 goto run
echo Installing dependencies...
".venv\Scripts\python.exe" -m pip install --quiet -r requirements.txt
if errorlevel 1 echo Could not install cryptography. Password encryption will be unavailable.

:run
".venv\Scripts\python.exe" ssh_backup.py %*
if errorlevel 1 pause
goto end

:nopython
echo Python 3 is required. Install it from https://www.python.org/downloads/ and tick "Add python.exe to PATH".
pause
goto end

:novenv
echo Could not create the virtual environment.
pause

:end
endlocal
