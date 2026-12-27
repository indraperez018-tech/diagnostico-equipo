#!/usr/bin/env bash
# Crea el ejecutable en dist/ (ejecutar en macOS o en Linux)
set -e
python3 -m pip install -r requirements.txt pyinstaller
python3 -m PyInstaller --onefile --windowed --name Diagnostico diagnostico.py
echo
echo "Listo: copia el contenido de dist/ a tu memoria USB."
