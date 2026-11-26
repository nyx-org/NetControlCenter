# scripts\Watch-Failover.ps1
# Continuous HTTPS probe for verifying NetControlCenter Multi-WAN failover and recovery.

param(
    [string]$Url = "https://cloudflare.com/cdn-cgi/trace",
    [int]$TimeoutSec = 3,
    [int]$IntervalSec = 1
)

$ErrorActionPreference = "SilentlyContinue"
$SystemRootDir = if ($env:SystemRoot) { $env:SystemRoot } else { $env:WINDIR }
$CurlExe = Join-Path $SystemRootDir "System32\curl.exe"

if (-not (Test-Path $CurlExe)) {
    throw "Built-in curl.exe was not found at '$CurlExe' (Windows 10 build 17063+ or curl in System32 is required)."
}

Write-Host "Monitoring connectivity to $Url every ${IntervalSec}s (Ctrl+C to stop)..." -ForegroundColor Cyan

while ($true) {
    $t = Get-Date -Format "HH:mm:ss"
    $sw = [System.Diagnostics.Stopwatch]::StartNew()

    $out = & $CurlExe -s --max-time $TimeoutSec $Url
    $code = $LASTEXITCODE
    $sw.Stop()
    $ms = $sw.ElapsedMilliseconds

    if ($code -eq 0 -and $out) {
        $ipLine = (($out -split "`n") | Where-Object { $_ -match "^ip=" } | Select-Object -First 1) -replace "^ip=", ""
        $ipClean = ([string]$ipLine).Trim()
        $proto = if ($ipClean -match ":") { "IPv6" } else { "IPv4" }
        Write-Host "$t -> OK [$proto] $ipClean (${ms} ms)" -ForegroundColor Green
    } else {
        $reason = switch ($code) {
            28 { "Timeout" }
            35 { "TLS/SSL Handshake Error" }
            56 { "Recv/Reset" }
            7  { "Connect Failed" }
            6  { "DNS Failed" }
            default { "Error" }
        }
        Write-Host "$t -> FAIL (exit $code - $reason, ${ms} ms)" -ForegroundColor Red
    }

    Start-Sleep -Seconds $IntervalSec
}
