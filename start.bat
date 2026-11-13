@echo off
setlocal
cd /d "%~dp0"
set "LAN_SHARE_MODE_ARG="
if not "%~1"=="" goto find_python
choice /C FR /N /M "Access code mode: [F] Fixed default / [R] Random: "
if errorlevel 3 goto done
if errorlevel 2 (
    set "LAN_SHARE_MODE_ARG=--random-code"
    goto find_python
)
if errorlevel 1 goto find_python
goto done
:find_python
where py >nul 2>&1
if not errorlevel 1 (
    py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3,9) else 1)" >nul 2>&1
    if not errorlevel 1 (
        py -3 "%~dp0lan_share.py" --open %LAN_SHARE_MODE_ARG% %*
        goto done
    )
)
python -c "import sys; sys.exit(0 if sys.version_info >= (3,9) else 1)" >nul 2>&1
if not errorlevel 1 (
    python "%~dp0lan_share.py" --open %LAN_SHARE_MODE_ARG% %*
    goto done
)
echo Python 3.9 or newer was not found.
echo Run this tool on the computer that already has Python.
echo No pip packages are required.
:done
pause
