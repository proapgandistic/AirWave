@echo off
cd /d "%~dp0"
if not exist "center_data" mkdir "center_data"
"C:\Users\7950x\AppData\Local\Programs\Python\Python312\python.exe" tls_edge_proxy.py >> "center_data\tls_edge.log" 2>&1
