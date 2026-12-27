@echo off
REM Crea dist\Diagnostico.exe (ejecutar en una computadora con Windows)
python -m pip install -r requirements.txt pyinstaller
python -m PyInstaller --onefile --windowed --name Diagnostico diagnostico.py
echo.
echo Listo: copia dist\Diagnostico.exe a tu memoria USB.
pause
