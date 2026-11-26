#Requires -RunAsAdministrator
param(
    [switch]$AutoStart,
    [string]$ReleaseDir,
    [string]$InstallDir
)

$ErrorActionPreference = "Stop"

$arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
if ($arch -ne "AMD64") {
    throw "Unsupported CPU architecture '$arch'. NetControlCenter bundles x86_64 Wintun and requires 64-bit Windows (x64 / AMD64)."
}

$RepoRoot = Split-Path -Parent $PSScriptRoot
if (-not $ReleaseDir) {
    $ReleaseDir = Join-Path $RepoRoot "target\release"
}
if (-not $InstallDir) {
    $ProgramFilesDir = if ($env:ProgramFiles) { $env:ProgramFiles } else { $env:ProgramW6432 }
    $InstallDir = Join-Path $ProgramFilesDir "NetControlCenter"
}
$ServiceName = "NetControlCenterDaemon"

# 1. Stop existing service and running binaries before replacing files.
$existingSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existingSvc -and $existingSvc.Status -ne "Stopped") {
    Stop-Service -Name $ServiceName -Force
    $existingSvc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(10))
}
Stop-Process -Name "net-ui", "net-daemon", "net-watchdog" -Force -ErrorAction SilentlyContinue

# 2. Deploy release binaries and Wintun driver into InstallDir.
New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
foreach ($file in @("net-daemon.exe", "net-watchdog.exe", "net-ui.exe", "wintun.dll")) {
    $src = Join-Path $ReleaseDir $file
    if (-not (Test-Path $src) -and $file -eq "wintun.dll") {
        $assetFallback = Join-Path $RepoRoot "assets\wintun.dll"
        if (Test-Path $assetFallback) {
            $src = $assetFallback
        }
    }
    if (-not (Test-Path $src)) {
        throw "Required release artifact not found: $src. Run 'cargo build --workspace --release' first."
    }
    Copy-Item -Path $src -Destination (Join-Path $InstallDir $file) -Force
}

# 3. Verify SHA-256 integrity of wintun.dll at the installed location.
$DaemonExe   = Join-Path $InstallDir "net-daemon.exe"
$WatchdogExe = Join-Path $InstallDir "net-watchdog.exe"
& $DaemonExe --check-wintun
if ($LASTEXITCODE -ne 0) {
    throw "SHA-256 verification of wintun.dll failed at '$InstallDir'."
}

# 4. Ensure outbound Windows Firewall rule allows net-daemon egress.
$FirewallRuleName = "NetControlCenter Daemon Release"
if (Get-NetFirewallRule -DisplayName $FirewallRuleName -ErrorAction SilentlyContinue) {
    Remove-NetFirewallRule -DisplayName $FirewallRuleName -ErrorAction SilentlyContinue
}
New-NetFirewallRule -DisplayName $FirewallRuleName `
    -Direction Outbound -Program $DaemonExe -Action Allow | Out-Null

# 5. Register or recreate the Windows Service.
if ($existingSvc) {
    & sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 1
}

$startup = if ($AutoStart) { "Automatic" } else { "Manual" }
New-Service -Name $ServiceName `
    -BinaryPathName "`"$DaemonExe`" --service" `
    -DisplayName "NetControlCenter Multi-WAN Daemon" `
    -StartupType $startup `
    -Description "NetControlCenter Wintun data-plane, WFP DNS guard, and Multi-WAN steering service." | Out-Null

# 6. Attach net-watchdog emergency route cleanup to SCM failure actions.
cmd.exe /c "sc.exe failure $ServiceName reset= 86400 actions= run/0/restart/3000 command= `"\`"$WatchdogExe\`" --emergency-cleanup`"" | Out-Null
& sc.exe failureflag $ServiceName 1 | Out-Null

Write-Host "Installation completed at '$InstallDir' (StartupType: $startup)." -ForegroundColor Green
