@echo off
setlocal
set "_AGENT_DIR=%~dp0.."
set "_PY=python"
if exist "%_AGENT_DIR%\.venv\Scripts\python.exe" set "_PY=%_AGENT_DIR%\.venv\Scripts\python.exe"
if defined PYTHON set "_PY=%PYTHON%"
if defined DEEPEXTRACT_PYTHON set "_PY=%DEEPEXTRACT_PYTHON%"
"%_PY%" "%_AGENT_DIR%\helpers\deepextract_omp.py" %*
exit /b %ERRORLEVEL%
