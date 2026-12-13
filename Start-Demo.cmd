@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "MODE="
if /I "%~1"=="--check" set "MODE=--check"
set "RUNTIME=%USERPROFILE%\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe"
if exist "%RUNTIME%" goto run
set "RUNTIME="
for %%P in (py.exe) do set "RUNTIME=%%~$PATH:P"
if defined RUNTIME goto launcher
for %%P in (python.exe) do set "RUNTIME=%%~$PATH:P"
if defined RUNTIME goto run
echo Python 3.9 or later is required. No software was installed.
goto failed
:launcher
"%RUNTIME%" -3 -B -X utf8 "%~dp0demo_dashboard.py" %MODE%
if errorlevel 1 goto failed
exit /b 0
:run
"%RUNTIME%" -B -X utf8 "%~dp0demo_dashboard.py" %MODE%
if errorlevel 1 goto failed
exit /b 0
:failed
if not defined MODE pause
exit /b 1
