$ErrorActionPreference = "Stop"

$RepoRoot        = Split-Path -Parent $PSScriptRoot
$ProgramFilesDir = if ($env:ProgramFiles) { $env:ProgramFiles } else { $env:ProgramW6432 }
$InstallDir      = Join-Path $ProgramFilesDir "NetControlCenter"
$FallbackDir     = Join-Path $RepoRoot "target\release"

$BaseDir = if (Test-Path (Join-Path $InstallDir "net-ui.exe")) { $InstallDir } else { $FallbackDir }
$DaemonExe = Join-Path $BaseDir "net-daemon.exe"
$UiExe     = Join-Path $BaseDir "net-ui.exe"
$PipeName  = "\\.\pipe\NetControlCenter_IPC_v1"
$SvcName   = "NetControlCenterDaemon"

if (-not (Test-Path $UiExe)) {
    throw "net-ui.exe not found in '$BaseDir'. Run 'cargo build --workspace --release' or 'scripts\install-service.ps1' first."
}
if (-not (Test-Path $DaemonExe)) {
    throw "net-daemon.exe not found in '$BaseDir'. Run 'cargo build --workspace --release' or 'scripts\install-service.ps1' first."
}

function Test-IpcReady {
    try {
        return ([System.IO.Directory]::GetFiles("\\.\pipe\") -contains $PipeName)
    } catch {
        return $false
    }
}

if (-not (Test-IpcReady)) {
    $svc = Get-Service -Name $SvcName -ErrorAction SilentlyContinue
    if ($svc) {
        if ($svc.Status -ne "Running") {
            Start-Process powershell.exe -Verb RunAs -WindowStyle Hidden -Wait `
                -ArgumentList "-NoProfile -Command `"Start-Service -Name '$SvcName'`""
        }
    } else {
        Start-Process -FilePath $DaemonExe -ArgumentList "--console" -Verb RunAs -WindowStyle Minimized
    }

    $deadline = (Get-Date).AddSeconds(10)
    while (-not (Test-IpcReady)) {
        if ((Get-Date) -gt $deadline) {
            throw "Timed out waiting for daemon IPC pipe '$PipeName' to become ready."
        }
        Start-Sleep -Milliseconds 200
    }
}

if (-not (Get-Process -Name "net-ui" -ErrorAction SilentlyContinue)) {
    Start-Process -FilePath $UiExe -WorkingDirectory $BaseDir
}
