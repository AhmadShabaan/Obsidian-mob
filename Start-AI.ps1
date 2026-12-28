$ErrorActionPreference = 'Stop'
$nodePath = Join-Path $PSScriptRoot '.runtime/node.exe'
if (-not (Test-Path -LiteralPath $nodePath)) {
    $node = Get-Command node -ErrorAction SilentlyContinue
    if (-not $node) { throw 'Install Node.js 20 or newer and reopen PowerShell before starting the AI backend.' }
    $nodePath = $node.Source
}
if (-not $env:NVIDIA_API_KEY) { throw 'Set NVIDIA_API_KEY in this terminal before starting. The key stays on this laptop.' }

# A fresh random token on every start. Only the Obsidian app on the connected
# phone receives it (written into the app's private storage over ADB), and the
# backend rejects any request without it.
$bytes = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$env:OBSIDIAN_TOKEN = -join ($bytes | ForEach-Object { $_.ToString('x2') })

$adb = Join-Path $env:LOCALAPPDATA 'Android/Sdk/platform-tools/adb.exe'
$paired = 0
foreach ($line in (& $adb devices)) {
    if ($line -match '^(\S+)\s+device$') {
        $serial = $Matches[1]
        & $adb -s $serial reverse tcp:8767 tcp:8767 | Out-Null
        & $adb -s $serial shell "run-as edu.mad.obsidian_audit sh -c 'mkdir -p app_flutter && echo $($env:OBSIDIAN_TOKEN) > app_flutter/laptop_token'"
        if ($LASTEXITCODE -eq 0) { $paired++; Write-Host "Paired phone $serial with this backend." }
    }
}
if ($paired -eq 0) { Write-Warning 'No phone received the token. Connect the phone (USB or wireless debugging) and run Start-AI again.' }
& $nodePath (Join-Path $PSScriptRoot 'backend/server.mjs')
