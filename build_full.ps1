Set-Location 'D:\kali_blackarch_tools\implemented\rust\adaptixserver'
$env:CARGO_TARGET_DIR = 'C:\Users\user\AppData\Local\Temp\opencode\adaptixsrv_target'
& cargo build --release 2>&1 | Out-File -FilePath 'build_errors.txt' -Encoding UTF8
Write-Host ("exit: " + $LASTEXITCODE)
