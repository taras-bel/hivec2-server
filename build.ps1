$ErrorActionPreference = 'Continue'
Set-Location 'D:\kali_blackarch_tools\implemented\rust\hivec2-server'
$env:CARGO_TARGET_DIR = 'C:\Users\user\AppData\Local\Temp\opencode\hivec2srv_target'
& cargo build --release --features agent --bins 2>&1 | Select-Object -Last 60
Write-Host ("exit: " + $LASTEXITCODE)
if (Test-Path "$env:CARGO_TARGET_DIR\release\hivec2-server.exe") {
  Copy-Item "$env:CARGO_TARGET_DIR\release\hivec2-server.exe" '.\hivec2-server.exe' -Force
  Get-Item '.\hivec2-server.exe' | Select-Object Name, Length
}
if (Test-Path "$env:CARGO_TARGET_DIR\release\hivec2-agent.exe") {
  Copy-Item "$env:CARGO_TARGET_DIR\release\hivec2-agent.exe" '.\hivec2-agent.exe' -Force
  Get-Item '.\hivec2-agent.exe' | Select-Object Name, Length
}
