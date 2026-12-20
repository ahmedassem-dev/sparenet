@echo off
rem Builds dist\SpareNet.exe from SpareNet.pyw on this PC.
rem First run downloads PyInstaller from PyPI into a private .venv folder here
rem (nothing is installed system-wide). Later runs reuse it.
setlocal
cd /d "%~dp0"
echo.
echo === Building SpareNet.exe ===
echo.
if not exist ".venv\Scripts\python.exe" (
    echo Creating build environment in .venv ...
    python -m venv .venv || goto :fail
)
".venv\Scripts\python.exe" -m pip install --upgrade pip "pyinstaller>=6,<7" || goto :fail
".venv\Scripts\python.exe" -m py_compile SpareNet.pyw || goto :fail
".venv\Scripts\python.exe" -m PyInstaller --noconfirm --clean --onefile --windowed --uac-admin --name SpareNet SpareNet.pyw || goto :fail
rem Carry this PC's remembered adapters over, so the .exe starts where the .pyw left off.
if exist sparenet_settings.json (copy /y sparenet_settings.json dist\ >nul) else if exist hud_adapters.json copy /y hud_adapters.json dist\sparenet_settings.json >nul
echo.
echo === Done: dist\SpareNet.exe ===
echo Close any running copy of the HUD before starting the .exe.
start "" explorer "%~dp0dist"
pause
exit /b 0
:fail
echo.
echo === Build failed - the lines above say why. ===
pause
exit /b 1
