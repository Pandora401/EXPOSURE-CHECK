# Starts the exposure check UI on 127.0.0.1 (this machine only), without Docker.
#   .\run.ps1              ownership verification ON (default)
#   .\run.ps1 -Testing     development only: verification OFF for this run; reports say so
# Any other arguments are passed to "python -m exposurecheck serve" (e.g. -- --port 8800).
param(
    [switch]$Testing,
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$ServeArgs
)
$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot
if (-not (Test-Path ".\.venv\Scripts\python.exe")) {
    python -m venv .venv
    .\.venv\Scripts\python.exe -m pip install --upgrade pip
    .\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
}
$previous = $env:EXPOSURECHECK_VERIFICATION
try {
    if ($Testing) {
        $env:EXPOSURECHECK_VERIFICATION = "off"
        Write-Warning "TESTING MODE: ownership verification is OFF for this run. Use only with addresses you own."
    } else {
        $env:EXPOSURECHECK_VERIFICATION = "on"
    }
    .\.venv\Scripts\python.exe -m exposurecheck serve @ServeArgs
}
finally {
    # environment variables set by a script persist in the PowerShell window: restore it
    $env:EXPOSURECHECK_VERIFICATION = $previous
}
