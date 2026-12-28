# Shows live progress of the running `adb install` (bytes sent to the phone).
$apk = Join-Path $PSScriptRoot 'build\app\outputs\flutter-apk\app-debug.apk'
$size = (Get-Item $apk).Length
$last = 0; $lastT = Get-Date
Write-Host "Watching adb install of $([math]::Round($size/1MB,1)) MB to the phone. Ctrl+C to stop watching." -ForegroundColor Cyan
while ($true) {
    $p = Get-CimInstance Win32_Process -Filter "Name='adb.exe'" | Where-Object { $_.CommandLine -match 'install' } | Select-Object -First 1
    if (-not $p) { Write-Host "`nInstall finished (adb install is no longer running)." -ForegroundColor Green; break }
    $done = [double]$p.ReadTransferCount
    $now = Get-Date
    $rate = ($done - $last) / [math]::Max(0.5, ($now - $lastT).TotalSeconds)
    $last = $done; $lastT = $now
    $pct = [math]::Min(100, 100 * $done / $size)
    $left = if ($rate -gt 0) { [math]::Round(($size - $done) / $rate) } else { 0 }
    $bar = ('#' * [int]($pct / 4)).PadRight(25, '.')
    Write-Host ("`r[{0}] {1,5:N1}%  {2,6:N1} / {3:N1} MB  {4,6:N2} MB/s  ~{5}s left   " -f $bar, $pct, ($done/1MB), ($size/1MB), ($rate/1MB), $left) -NoNewline
    Start-Sleep 2
}
