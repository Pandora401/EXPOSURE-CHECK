<#
  Run exposurecheck ONLY inside its hardened, RAM-only container.

    .\docker.ps1                 build, start the web UI and open it in your browser.
                                 When it stops (Finish in the app, or Ctrl+C here) the container
                                 is removed and its RAM-only data is gone.
    .\docker.ps1 scan            headless: asks for the address, saves the HTML report to .\reports,
                                 wipes, exits. Add -Sources all|default|a,b,c and/or -Bundle.
    .\docker.ps1 down            remove a container left behind (e.g. after a crash).
    .\docker.ps1 ui -Vpn         same, but all traffic goes through the VPN container
                                 (docker-compose.vpn.yml + vpn.env; see vpn.env.example).
    -Testing                     development only: switch OFF ownership verification for this run.
                                 Reports from such runs state that ownership was not verified.

  API keys: taken from Windows Credential Manager (stored with "python -m exposurecheck keys set NAME"
  in the local venv) and/or secrets.env, passed to the container through this process only, and
  removed from this shell as soon as the container has them. -NoKeys skips them.
#>
param(
    [Parameter(Position = 0)][ValidateSet("ui", "scan", "down", "build")][string]$Command = "ui",
    [string]$Sources = "default",
    [switch]$Bundle,
    [switch]$Vpn,
    [switch]$NoKeys,
    [switch]$Testing
)
$ErrorActionPreference = "Continue"   # docker writes progress to stderr; exit codes are checked instead
Set-Location -Path $PSScriptRoot
# Set explicitly every run, so a value left in this shell by an earlier run is never inherited.
if ($Testing) {
    $env:EXPOSURECHECK_VERIFICATION = "off"
    Write-Warning "TESTING MODE: ownership verification is OFF for this run. Use only with addresses you own."
} else {
    $env:EXPOSURECHECK_VERIFICATION = "on"
}
$compose = @("compose", "-f", "docker-compose.yml")
if ($Vpn) {
    if (-not (Test-Path "vpn.env")) { Write-Error "vpn.env not found: copy vpn.env.example to vpn.env and fill it in."; exit 2 }
    $compose += @("-f", "docker-compose.vpn.yml")
}
New-Item -ItemType Directory -Force -Path "reports", "config" | Out-Null
$KeyNames = "HIBP_API_KEY", "INTELX_API_KEY", "SPAMHAUS_DQS_KEY", "EMAILREP_API_KEY", "URLSCAN_API_KEY", "OTX_API_KEY",
            "GITHUB_TOKEN", "BRAVE_API_KEY", "WHOISXML_API_KEY", "EU_FSF_TOKEN", "SMTP_PASSWORD"

function Import-Keys {
    if ($NoKeys) { return }
    $found = @{}
    if (Test-Path "secrets.env") {
        foreach ($line in Get-Content "secrets.env") {
            if ($line -match '^\s*EXPOSURECHECK_([A-Z_]+)\s*=\s*(\S.*?)\s*$' -and $KeyNames -contains $Matches[1]) {
                $found[$Matches[1]] = $Matches[2]
            }
        }
    }
    $py = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
    if (Test-Path $py) {
        $list = ($KeyNames | ForEach-Object { "'$_'" }) -join ","
        $json = & $py -I -c "import json,keyring;N=[$list];print(json.dumps({n:keyring.get_password('exposurecheck',n) for n in N}))" 2>$null
        if ($LASTEXITCODE -eq 0 -and $json) {
            ($json | ConvertFrom-Json).PSObject.Properties | Where-Object { $_.Value } | ForEach-Object { $found[$_.Name] = $_.Value }
        }
    }
    foreach ($k in $found.Keys) { Set-Item -Path "Env:EXPOSURECHECK_$k" -Value $found[$k] }
    Write-Host "  API keys passed to the container: $($found.Count) (values not shown)"
}

function Clear-Keys {
    Get-ChildItem Env: | Where-Object { $_.Name -like "EXPOSURECHECK_*" } | ForEach-Object { Remove-Item "Env:$($_.Name)" }
}

function Remove-Stack {
    & docker @compose --profile cli down --remove-orphans --timeout 5 2>&1 | Out-Null
}

function Build-Image {
    & docker @compose build ui
    if ($LASTEXITCODE -ne 0) { Write-Error "Image build failed."; exit 1 }
}

try {
    switch ($Command) {
        "build" { Build-Image }
        "down" { Remove-Stack; Write-Host "Removed. Any RAM-only data is gone." }
        "scan" {
            Build-Image
            Import-Keys
            $cargs = @("run", "--rm", "scan", "scan", "--sources", $Sources)
            if ($Bundle) { $cargs += "--bundle" }
            try { & docker @compose @cargs }
            finally { Clear-Keys; Remove-Stack }
            Write-Host "`nReports are in $(Join-Path $PSScriptRoot 'reports'). The container and its RAM-only data are gone."
        }
        "ui" {
            Build-Image
            $bytes = New-Object byte[] 32
            $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($bytes); $rng.Dispose()
            $token = [Convert]::ToBase64String($bytes).TrimEnd("=").Replace("+", "-").Replace("/", "_")
            $env:EXPOSURECHECK_LAUNCH_TOKEN = $token
            Import-Keys
            try {
                & docker @compose up -d ui
                if ($LASTEXITCODE -ne 0) { throw "Could not start the container." }
                Clear-Keys   # the container has them now
                $ready = $false
                for ($i = 0; $i -lt 90 -and -not $ready; $i++) {
                    try { Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:8765/" -TimeoutSec 2 | Out-Null; $ready = $true }
                    catch { if ($_.Exception.Response) { $ready = $true } else { Start-Sleep -Milliseconds 500 } }
                }
                if (-not $ready) { throw "The app did not answer on 127.0.0.1:8765. Run: docker compose run --rm --service-ports ui  (shows its output)" }
                Start-Process "http://127.0.0.1:8765/launch?t=$token"
                Write-Host "`n  Running in the container at http://127.0.0.1:8765 (opened in your browser)."
                Write-Host "  Finish in the app (save report & wipe, shut down), or press Ctrl+C here.`n"
                $id = & docker @compose ps -q ui
                if ($id) { & docker wait $id | Out-Null }
            }
            finally {
                Clear-Keys
                Remove-Stack
                Write-Host "  Container removed: its RAM-only data is gone. Reports are in $(Join-Path $PSScriptRoot 'reports')."
            }
        }
    }
}
finally {
    # never leave the verification setting behind in this PowerShell window
    Remove-Item Env:EXPOSURECHECK_VERIFICATION -ErrorAction SilentlyContinue
}
