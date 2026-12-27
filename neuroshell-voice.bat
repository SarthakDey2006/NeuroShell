@echo off
setlocal
if exist "%~dp0.venv\Scripts\python.exe" (
    set "NEUROSHELL_PYTHON=%~dp0.venv\Scripts\python.exe"
) else if exist "%~dp0venv\Scripts\python.exe" (
    set "NEUROSHELL_PYTHON=%~dp0venv\Scripts\python.exe"
) else (
    set "NEUROSHELL_PYTHON=python"
)
"%NEUROSHELL_PYTHON%" -m voice_terminal.voice_panel %*
exit /b %ERRORLEVEL%
