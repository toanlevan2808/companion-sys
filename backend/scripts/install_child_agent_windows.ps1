#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Cài đặt OGK-Agent chạy thật dưới quyền SYSTEM trên máy của trẻ (Windows 10/11):
  - Khởi động Local HTTP API (127.0.0.1:17890) + Quét & diệt tiến trình theo tên/SHA-256
  - Khởi động Local DNS Proxy (127.0.0.1:53) + tự chuyển DNS card mạng sang 127.0.0.1
  - Tắt DNS-over-HTTPS (DoH) trên Chrome / Edge / Firefox qua Group Policy
#>
param(
    [string]$ServerUrl = "https://127.0.0.1:8443",
    [string]$LocalToken = "ogk-child-local-token",
    [string]$UpstreamDns = "8.8.8.8",
    [string]$ServerCertSha256 = "",
    [string]$ChildUsername = "",
    # Token cap phu huynh cho cac thao tac lam yeu luat (tat loc DNS, xoa du lieu, ghep lai).
    # De trong -> script tu sinh ngau nhien 32 byte va in ra MOT lan de phu huynh cat giu.
    [string]$AdminToken = ""
)

$ErrorActionPreference = "Stop"
$BackendDir = (Resolve-Path "$PSScriptRoot\..").Path
$DataDir = Join-Path $env:ProgramData "OGK-Agent"
$PythonExe = Join-Path $BackendDir ".venv\Scripts\python.exe"
if (-not (Test-Path $PythonExe)) {
    $PythonExe = (Get-Command python).Source
}

if ($ChildUsername) {
    $adminMembers = net localgroup Administrators 2>$null
    if ($adminMembers -match "^\s*$([regex]::Escape($ChildUsername))\s*$") {
        throw "[OGK-Security] Tai khoan tre '$ChildUsername' KHONG duoc phep thuoc nhom Administrators."
    }
}

Write-Host "[OGK] Thiet lap ACL thu muc du lieu chi SYSTEM & Administrators duoc ghi..." -ForegroundColor Cyan
New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
# Tai khoan cua tre (nhom Users) KHONG duoc doc thu muc du lieu: trong do co bo dem SQLite,
# khoa ma hoa cuc bo va token dong bo voi server. Giao dien cua tre chi di qua Local API.
& icacls $DataDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null

if (-not $AdminToken) {
    $bytes = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $AdminToken = [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    $GeneratedAdminToken = $true
}

Write-Host "[OGK] Cau hinh bien moi truong chay that cho may tre..." -ForegroundColor Cyan
$envPath = Join-Path $BackendDir ".env"
@"
OGK_AGENT_HOST=127.0.0.1
OGK_AGENT_PORT=17890
OGK_LOCAL_TOKEN=$LocalToken
OGK_ADMIN_TOKEN=$AdminToken
OGK_DEMO_MODE=false
OGK_AGENT_SERVER_URL=$ServerUrl
OGK_SERVER_CERT_SHA256=$ServerCertSha256
OGK_REQUIRE_VISIBLE_INDICATOR=true
OGK_RETENTION_DAYS=90
OGK_ENFORCE_PROCESS_KILL=true
OGK_NATIVE_BLOCK_POPUP=true
OGK_SYSTEM_DNS_ENFORCE=true
OGK_BLOCK_DOH_ENDPOINTS=true
OGK_DNS_ENABLED=true
OGK_DNS_HOST=127.0.0.1
OGK_DNS_PORT=53
OGK_UPSTREAM_DNS=$UpstreamDns
OGK_UPSTREAM_DNS_PORT=53
OGK_DNS_BLOCK_MODE=nxdomain
"@ | Set-Content -Path $envPath -Encoding UTF8

# .env chua OGK_ADMIN_TOKEN -> chi SYSTEM va Administrators doc duoc (truoc day co "Users:R",
# khien tai khoan cua tre doc duoc token va tu goi API tat loc).
& icacls $envPath /inheritance:r /grant:r "SYSTEM:F" "Administrators:F" | Out-Null

Push-Location $BackendDir
try {
    & $PythonExe -m ogk_agent.windows_service --startup auto install
    & $PythonExe -m ogk_agent.windows_service start
} finally {
    Pop-Location
}

Write-Host "[OGK] Da kich hoat OGKAgentService (SYSTEM) voi chi bao cong khai." -ForegroundColor Green
Write-Host ""
Write-Host "  Token giao dien cua tre (X-OGK-Local-Token): $LocalToken" -ForegroundColor White
if ($GeneratedAdminToken) {
    Write-Host "  Token quan tri (X-OGK-Admin-Token) - CHI HIEN MOT LAN, phu huynh hay cat giu:" -ForegroundColor Yellow
    Write-Host "    $AdminToken" -ForegroundColor Yellow
}
Write-Host ""
Write-Host "  nslookup www.google.com 127.0.0.1"
Write-Host "  nslookup cloudflare-dns.com 127.0.0.1"
