@echo off
title CryptoArena
cd /d "%~dp0"
echo Installing / checking requirements...
python -m pip install -q -r requirements.txt
echo Starting CryptoArena on http://127.0.0.1:8000 ...
python server.py
pause
