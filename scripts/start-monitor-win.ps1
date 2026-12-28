<#
.SYNOPSIS
  Khởi chạy God-View SIEM (Máy 3 - Monitor) trực tiếp trên Windows cho mô hình 3 máy LAN thật (F1-T1).

.EXAMPLE
  .\scripts\start-monitor-win.ps1 -TargetIp 192.168.1.101 -AttackerIp 192.168.1.102
#>
param(
  [string]$TargetIp = "",
  [int]$TargetPort = 18000,
  [int]$TargetAgentPort = 18080,
  [string]$AttackerIp = "",
  [int]$AttackerPort = 19090,
  [string]$MonitorIp = "",
  [int]$Port = 4000
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$FrontendDir = Join-Path $RepoRoot "god-view\frontend"
$BackendDir = Join-Path $RepoRoot "god-view\backend"

if (Test-Path (Join-Path $FrontendDir "package.json")) {
  if (-not (Test-Path (Join-Path $FrontendDir "node_modules"))) {
    Write-Host "[INFO] Cai dat dependencies cho god-view/frontend..." -ForegroundColor Cyan
    npm --prefix $FrontendDir ci --ignore-scripts
  }
  if (-not (Test-Path (Join-Path $FrontendDir "dist\index.html"))) {
    Write-Host "[INFO] Build giao dien God-View (Vite dist)..." -ForegroundColor Cyan
    npm --prefix $FrontendDir run build
  }
}

if (-not $MonitorIp) {
  $detected = Get-NetIPAddress -AddressFamily IPv4 |
    Where-Object {
      $_.IPAddress -notlike "127.*" -and
      $_.IPAddress -notlike "169.254.*" -and
      $_.InterfaceAlias -notmatch "vEthernet|WSL|Docker|VMware|VirtualBox|Loopback"
    } |
    Select-Object -First 1 -ExpandProperty IPAddress
  if ($detected) {
    $MonitorIp = $detected
  } else {
    $MonitorIp = "127.0.0.1"
  }
}

$env:LAB_DEPLOYMENT_MODE = "lan-3-machines"
$env:HOST = "0.0.0.0"
$env:PORT = "$Port"
$env:MONITOR_IP = $MonitorIp

if ($TargetIp) {
  $env:TARGET_IP = $TargetIp
  $env:TARGET_APP_URL = "http://${TargetIp}:${TargetPort}"
  $env:TARGET_AGENT_URL = "http://${TargetIp}:${TargetAgentPort}"
}

if ($AttackerIp) {
  $env:ATTACKER_IP = $AttackerIp
  $env:ATTACKER_URL = "http://${AttackerIp}:${AttackerPort}"
}

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  PBL4 GOD-VIEW MONITOR (MAY 3 - WINDOWS LAN LAUNCHER)" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  Monitor LAN IP : http://${MonitorIp}:${Port}" -ForegroundColor Green
if ($TargetIp) {
  Write-Host "  Target (May 1) : http://${TargetIp}:${TargetPort}" -ForegroundColor Yellow
} else {
  Write-Host "  Target (May 1) : Doc tu .env / lan-config.json (chinh truc tiep tren UI)" -ForegroundColor Yellow
}
if ($AttackerIp) {
  Write-Host "  Attacker (May 2): http://${AttackerIp}:${AttackerPort}" -ForegroundColor Magenta
} else {
  Write-Host "  Attacker (May 2): Doc tu .env / lan-config.json (chinh truc tiep tren UI)" -ForegroundColor Magenta
}
Write-Host "  Luu y: Neu May 1/May 2 khong gui duoc Telemetry ve cong $Port," -ForegroundColor DarkGray
Write-Host "  hay mo Windows Defender Firewall cho Inbound TCP Port $Port." -ForegroundColor DarkGray
Write-Host "============================================================" -ForegroundColor Cyan

Push-Location $BackendDir
try {
  npm start
} finally {
  Pop-Location
}
