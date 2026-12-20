Set shell = CreateObject("WScript.Shell")
mqttRoot = "C:\Users\7950x\Desktop\software i like\AirWave\mqtt"
shell.CurrentDirectory = mqttRoot
shell.Run """" & mqttRoot & "\mosquitto\mosquitto.exe"" -c """ & mqttRoot & "\config\mosquitto.conf""", 0, False
