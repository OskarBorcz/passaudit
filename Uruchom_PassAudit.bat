@echo off
cd /d "%~dp0"
if exist ".venv\Scripts\pythonw.exe" (
    start "" ".venv\Scripts\pythonw.exe" "PassAudit.pyw"
    exit /b 0
)
where pythonw >nul 2>&1
if %errorlevel%==0 (
    start "" pythonw "PassAudit.pyw"
    exit /b 0
)
where pyw >nul 2>&1
if %errorlevel%==0 (
    start "" pyw "PassAudit.pyw"
    exit /b 0
)
echo Nie znaleziono Pythona (pythonw / pyw). Zainstaluj Python 3.10+ ze strony python.org.
pause
