#Requires -RunAsAdministrator
param(
    [string]$InstallDir,
    [switch]$RemoveFiles
)

$ErrorActionPreference = "Stop"

if (-not $InstallDir) {
    $ProgramFilesDir = if ($env:ProgramFiles) { $env:ProgramFiles } else { $env:ProgramW6432 }
    $InstallDir = Join-Path $ProgramFilesDir "NetControlCenter"
}
$ServiceName      = "NetControlCenterDaemon"
$WatchdogExe      = Join-Path $InstallDir "net-watchdog.exe"
$FirewallRuleName = "NetControlCenter Daemon Release"

$existingSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existingSvc) {
    if ($existingSvc.Status -ne "Stopped") {
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        $existingSvc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(10))
    }
    & sc.exe delete $ServiceName | Out-Null
}

Stop-Process -Name "net-ui", "net-daemon", "net-watchdog" -Force -ErrorAction SilentlyContinue

if (Test-Path $WatchdogExe) {
    & $WatchdogExe --emergency-cleanup
}

Remove-NetFirewallRule -DisplayName $FirewallRuleName -ErrorAction SilentlyContinue

if ($RemoveFiles -and (Test-Path $InstallDir)) {
    Remove-Item -Path $InstallDir -Recurse -Force
    Write-Host "Service '$ServiceName' removed, routes flushed, and '$InstallDir' deleted." -ForegroundColor Yellow
} else {
    Write-Host "Service '$ServiceName' removed and emergency routes flushed." -ForegroundColor Yellow
}
