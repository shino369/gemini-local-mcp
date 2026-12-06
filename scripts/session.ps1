<#
.SYNOPSIS
  Start gemini-local-mcp and open Tailscale Funnel on demand.
  Automatically turns Tailscale Funnel OFF when you press Ctrl+C or exit.
#>
param(
    [string]$DataDir = "",
    [int]$Port = 0,
    [switch]$NoFunnel
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$DistCli = Join-Path $RepoRoot "dist\cli.js"

if (-not (Test-Path $DistCli)) {
    Write-Host "Building gemini-local-mcp..."
    Push-Location $RepoRoot
    try {
        pnpm build
        if ($LASTEXITCODE -ne 0) { throw "Build failed." }
    } finally {
        Pop-Location
    }
}

# Read configured listenPort from settings.json unless explicitly overridden via -Port.
$EffectiveDataDir = if ($DataDir) { $DataDir } elseif ($env:GEMINI_MCP_DATA_DIR) { $env:GEMINI_MCP_DATA_DIR } else { Join-Path $HOME ".gemini-local-mcp" }
$SettingsFile = Join-Path $EffectiveDataDir "settings.json"
if ($Port -le 0) {
    if (Test-Path $SettingsFile) {
        $parsedSettings = Get-Content -Path $SettingsFile -Raw | ConvertFrom-Json
        if ($parsedSettings.listenPort) {
            $Port = [int]$parsedSettings.listenPort
        }
    }
    if ($Port -le 0) { $Port = 8020 }
}

$nodeBin = (Get-Command node -CommandType Application -ErrorAction Stop).Source
$cliArgs = @($DistCli, "start")
if ($DataDir) {
    $cliArgs += @("--data-dir", $DataDir)
}

$ts = $null
$funnelStarted = $false
try {
    if (-not $NoFunnel) {
        $ts = Get-Command tailscale -CommandType Application -ErrorAction Stop
        Write-Host "[session] Enabling Tailscale Funnel -> http://127.0.0.1:$Port ..."
        & $ts.Source funnel --bg $Port
        if ($LASTEXITCODE -ne 0) { throw "Failed to start Tailscale Funnel." }
        $funnelStarted = $true
        Write-Host "[session] Tailscale Funnel active. Press Ctrl+C to stop server and close Funnel."
    }

    & $nodeBin @cliArgs
} finally {
    if ($funnelStarted -and $ts) {
        Write-Host ""
        Write-Host "[session] Closing Tailscale Funnel (https=443 off)..."
        & $ts.Source funnel --https=443 off | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "[session] Tailscale Funnel closed cleanly."
        } else {
            Write-Warning "tailscale funnel --https=443 off exited with code $LASTEXITCODE. Close it manually!"
        }
    }
}
