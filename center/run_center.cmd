@echo off
cd /d "%~dp0"
if not exist "center_data" mkdir "center_data"
"C:\Users\7950x\AppData\Local\Programs\Python\Python312\python.exe" server.py >> "center_data\center.log" 2>&1
