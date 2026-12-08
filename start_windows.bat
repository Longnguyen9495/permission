@echo off
setlocal
cd /d "%~dp0"
if errorlevel 1 goto error
title Permission Lab - Local Evidence Dashboard
echo Permission Lab - Local Evidence Dashboard
echo Checking Python 3.10+, SQLite and standard-library dependencies...
py -3 -c "import sys,sqlite3,ssl,http.server; sys.exit(0 if sys.version_info >= (3,10) else 1)" >nul 2>nul
if not errorlevel 1 goto use_py
python -c "import sys,sqlite3,ssl,http.server; sys.exit(0 if sys.version_info >= (3,10) else 1)" >nul 2>nul
if not errorlevel 1 goto use_python
echo ERROR: Install Python 3.10+ with SQLite and SSL support from https://www.python.org/downloads/
goto error

:use_py
py -3 -u -m permission_lab.cli demo %*
if errorlevel 1 goto error
goto done

:use_python
python -u -m permission_lab.cli demo %*
if errorlevel 1 goto error
goto done

:error
echo.
echo ERROR: Permission Lab could not start. Read the error above.
echo Keep this window open to copy the error. Check that port 8765 is free.
echo Try: start_windows.bat --port 8766
echo Project folder: %CD%
pause
exit /b 1

:done
endlocal
exit /b 0
