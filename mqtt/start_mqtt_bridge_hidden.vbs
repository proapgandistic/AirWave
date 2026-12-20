Set shell = CreateObject("WScript.Shell")
centerDir = "C:\Users\7950x\Desktop\software i like\AirWave\center"
pythonw = "C:\Users\7950x\AppData\Local\Programs\Python\Python312\pythonw.exe"
shell.CurrentDirectory = centerDir
shell.Run """" & pythonw & """ """ & centerDir & "\mqtt_bridge.py""", 0, False
