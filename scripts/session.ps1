<#
.SYNOPSIS
  Start gemini-local-mcp and open Tailscale Funnel on demand.
  Automatically turns Tailscale Funnel OFF when you press Ctrl+C or exit.
#>
param(
    [string]$DataDir = "",
    [int]$Port = 8020,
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

$nodeBin = (Get-Command node -CommandType Application -ErrorAction Stop).Source
$cliArgs = @($DistCli, "start")
if ($DataDir) {
    $cliArgs += @("--data-dir", $DataDir)
}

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
    if ($funnelStarted) {
        Write-Host ""
        Write-Host "[session] Closing Tailscale Funnel (https=443 off)..."
        try {
            tailscale funnel --https=443 off | Out-Null
            Write-Host "[session] Tailscale Funnel closed cleanly."
        } catch {
            Write-Warning "Could not turn off Tailscale Funnel automatically. Run: tailscale funnel --https=443 off"
        }
    }
}
