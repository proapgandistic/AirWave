param(
  [Parameter(Position = 0)][string]$Action = "status",
  [Parameter(Position = 1, ValueFromRemainingArguments = $true)][string[]]$Rest
)
# 便捷包装：pi.ps1 status | pi.ps1 push | pi.ps1 exec "cmd" | pi.ps1 upload <files>
$tool = Join-Path $PSScriptRoot "pi_sync.py"
if ($Action -eq "bootstrap") {
  $script = Get-Content -Raw (Join-Path $PSScriptRoot "pi_bootstrap.sh")
  $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($script))
  python $tool exec "echo $encoded | base64 -d | bash"
} else {
  python $tool $Action @Rest
}
exit $LASTEXITCODE
