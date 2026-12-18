@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo ======================================================
echo   PassAudit — Automatyczne budowanie PassAudit.exe
echo ======================================================
echo.
if not exist ".venv\Scripts\python.exe" (
    echo [1/3] Tworzenie srodowiska wirtualnego .venv...
    python -m venv .venv || (echo Blad: brak Pythona w PATH! & pause & exit /b 1)
)
echo [2/3] Instalacja PyInstaller i opcjonalnych bibliotek (PyYAML, Jinja2)...
".venv\Scripts\pip.exe" install --quiet --upgrade pip pyinstaller PyYAML Jinja2
if errorlevel 1 (
    echo Blad podczas instalacji zaleznosci!
    pause
    exit /b 1
)
echo [3/3] Kompilacja samodzielnego pliku dist\PassAudit.exe...
".venv\Scripts\pyinstaller.exe" --noconfirm --clean passaudit.spec
if errorlevel 1 (
    echo Blad podczas budowania PassAudit.exe!
    pause
    exit /b 1
)
echo.
echo ======================================================
echo   GOTOWE! Plik aplikacji: dist\PassAudit.exe
echo ======================================================
start "" "dist"
pause
