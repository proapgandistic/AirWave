# Run once in an elevated PowerShell window if Windows Firewall blocks MQTTS.
$ErrorActionPreference = 'Stop'
New-NetFirewallRule `
  -DisplayName 'AirWave MQTTS 8883' `
  -Direction Inbound `
  -Action Allow `
  -Protocol TCP `
  -LocalPort 8883 `
  -Profile Any
