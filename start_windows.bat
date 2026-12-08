@echo off
setlocal
cd /d "%~dp0"
title Permission Lab - Local Evidence Dashboard

echo ==============================================
echo  Permission Lab - Local Demo Dashboard
 echo ==============================================
echo.
echo Checking Python 3.10 or newer...
py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)" >nul 2>nul
if not errorlevel 1 goto use_py
python -c "import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)" >nul 2>nul
if not errorlevel 1 goto use_python
echo.
echo ERROR: Python 3.10+ is not available.
echo Install Python from https://www.python.org/downloads/ and retry.
goto error

:use_py
py -3 -m permission_lab.cli demo
if errorlevel 1 goto error
goto done

:use_python
python -m permission_lab.cli demo
if errorlevel 1 goto error
goto done

:error
echo.
echo The dashboard did not start. See the error above.
echo Verify this BAT file is inside the permission project root.
echo.
pause

:done
endlocal
