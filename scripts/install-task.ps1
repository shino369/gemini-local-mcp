<#
.SYNOPSIS
  Install a Windows Task Scheduler job that runs the locally built gemini-local-mcp
  (pinned lockfile build, zero npx -y usage).
  Note: May require an elevated PowerShell prompt depending on Windows policy.
#>
param(
    [string]$TaskName = "GeminiLocalMcp",
    [string]$DataDir = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$DistCli = Join-Path $RepoRoot "dist\cli.js"

if (-not (Test-Path $DistCli)) {
    throw "dist\cli.js not found. Run 'pnpm install && pnpm build' first."
}

$NodeExe = (Get-Command node -CommandType Application -ErrorAction Stop).Source
$ArgList = "`"$DistCli`" start"
if ($DataDir) {
    if ($DataDir -match '"') {
        throw "DataDir must not contain double quotes."
    }
    $cleanDataDir = $DataDir.TrimEnd("\")
    $ArgList += " --data-dir `"$cleanDataDir`""
}

$CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $CurrentUser
$Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1)

$Action = New-ScheduledTaskAction -Execute $NodeExe -Argument $ArgList -WorkingDirectory $RepoRoot

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $Action `
    -Trigger $Trigger `
    -Settings $Settings `
    -Force | Out-Null

Start-ScheduledTask -TaskName $TaskName
Write-Host "Installed and started Scheduled Task '$TaskName'."
Write-Host "  Executable : $NodeExe"
Write-Host "  Arguments  : $ArgList"
Write-Host "To expose permanently, also enable Tailscale Funnel: tailscale funnel --bg 8020"
Write-Host "Note: For maximum safety, prefer scripts\session.ps1 unless you truly need always-on access."
