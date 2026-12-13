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
    [string]$AdminToken = "",
    [string]$ChildUiUrl = "http://localhost:3000"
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

# Loi N: server phong lab dung chung chi tu ky -> kiem tra theo chuoi CA (VERIFY_SSL=true)
# luon that bai, dich vu khong heartbeat duoc va khong nhan luat moi (im lang). Khi da co
# ma ghim SPKI thi xac minh bang ma ghim (chat hon CA); chi bat kiem tra CA khi khong ghim.
$VerifySsl = if ($ServerCertSha256) { "false" } else { "true" }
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
OGK_VERIFY_SSL=$VerifySsl
OGK_REQUIRE_VISIBLE_INDICATOR=true
OGK_TRAY_MODE=external
OGK_CHILD_UI_URL=$ChildUiUrl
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

# --- Bieu tuong khay (NT1): Service chay o "session 0" khong co man hinh, nen bieu tuong
# phai la chuong trinh rieng chay trong phien dang nhap cua tre. Dung Scheduled Task:
# tu bat khi bat ky ai dang nhap va tu bat lai neu bi tat.
$TrayDir = Join-Path $env:ProgramData "OGK-Tray"
New-Item -ItemType Directory -Path $TrayDir -Force | Out-Null
$TrayConfig = Join-Path $TrayDir "tray.json"
# Chi chua token CAP TRE (xem trang thai, xin them gio) -> cho phep nhom Users doc.
# Token quan tri KHONG nam o day.
@{ OGK_LOCAL_TOKEN = $LocalToken; OGK_AGENT_PORT = "17890"; OGK_CHILD_UI_URL = $ChildUiUrl } |
    ConvertTo-Json | Set-Content -Path $TrayConfig -Encoding UTF8
& icacls $TrayDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "Users:(OI)(CI)RX" | Out-Null

$PythonW = Join-Path (Split-Path $PythonExe) "pythonw.exe"
if (-not (Test-Path $PythonW)) { $PythonW = $PythonExe }
& $PythonExe -m pip install "pystray>=0.19.5" "Pillow>=10.0.0" | Out-Null

$TrayAction = New-ScheduledTaskAction -Execute $PythonW `
    -Argument "-m ogk_agent.tray_app --config `"$TrayConfig`"" -WorkingDirectory $BackendDir
$TrayTrigger = New-ScheduledTaskTrigger -AtLogOn
$TrayPrincipal = New-ScheduledTaskPrincipal -GroupId "S-1-5-32-545" -RunLevel Limited   # BUILTIN\Users
# Cho moi tai khoan dang nhap mot ban bieu tuong rieng (Parallel).
$TraySettings = New-ScheduledTaskSettingsSet -MultipleInstances Parallel -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName "OGK-Tray" -Action $TrayAction -Trigger $TrayTrigger `
    -Principal $TrayPrincipal -Settings $TraySettings -Force | Out-Null
Write-Host "[OGK] Da dang ky Scheduled Task 'OGK-Tray' (bieu tuong khay cho moi tai khoan dang nhap)." -ForegroundColor Green

# Loi M: tren may that, tac vu dang nhap cho NHOM Users bi Windows tu choi khi tre dang nhap
# (LastTaskResult 0x800710E0 "The operator or administrator has refused the request") ->
# tre khong thay bieu tuong. Them loi tat vao thu muc Startup CHUNG cua moi tai khoan
# (ProgramData, chi Administrators sua duoc -> tre khong xoa duoc).
$CommonStartup = [Environment]::GetFolderPath("CommonStartup")
$TrayLink = Join-Path $CommonStartup "OGK-Tray.lnk"
$Shell = New-Object -ComObject WScript.Shell
$Lnk = $Shell.CreateShortcut($TrayLink)
$Lnk.TargetPath = $PythonW
$Lnk.Arguments = "-m ogk_agent.tray_app --config `"$TrayConfig`""
$Lnk.WorkingDirectory = $BackendDir
$Lnk.Description = "Nguoi Ban Dong Hanh - bieu tuong khay (NT1)"
$Lnk.Save()
Write-Host "[OGK] Da tao loi tat $TrayLink (bieu tuong tu bat khi bat ky ai dang nhap)." -ForegroundColor Green

Push-Location $BackendDir
try {
    & $PythonExe -m ogk_agent.windows_service --startup auto install
    # Loi K (2): pythonservice.exe duoc dat trong thu muc .venv nhung python3XX.dll nam o thu
    # muc cai Python cua tai khoan dang cai dat. Chay duoi SYSTEM, Windows khong tim thay DLL
    # -> dich vu khong ket noi duoc voi SCM (su kien 7009, loi 1053). Chep DLL can thiet
    # vao canh pythonservice.exe.
    $VenvDir = Split-Path (Split-Path $PythonExe)
    $BasePython = (& $PythonExe -c "import sys; print(sys.base_prefix)").Trim()
    # Loi L: Python cai "chi cho tai khoan nay" nam trong C:\Users\<ten>\AppData -> tai khoan
    # cua tre (nhom Users) khong doc duoc, bieu tuong khay (chay bang tai khoan tre) khong
    # khoi dong: "did not find executable ... Access is denied". Cap quyen doc + chay
    # cho nhom Users tren thu muc Python (nen cai Python "for all users" de tranh loi nay).
    if ($BasePython -like "$env:SystemDrive\Users\*") {
        Write-Host "[OGK] Python dang nam trong thu muc rieng cua $env:USERNAME -> cap quyen doc cho nhom Users..." -ForegroundColor Yellow
        & icacls $BasePython /grant "*S-1-5-32-545:(OI)(CI)RX" | Out-Null
    }
    Get-ChildItem -Path $BasePython -Filter "python*.dll" -ErrorAction SilentlyContinue |
        Copy-Item -Destination $VenvDir -Force
    Get-ChildItem -Path (Join-Path $VenvDir "Lib\site-packages\pywin32_system32") -Filter "*.dll" -ErrorAction SilentlyContinue |
        Copy-Item -Destination $VenvDir -Force
    # Service Recovery Options cua SCM (de bai muc 2.2): neu dich vu bi dung/sap bat thuong,
    # Windows tu khoi dong lai sau 5 giay (2 lan dau) va 30 giay (cac lan sau); dem lai sau 1 ngay.
    & sc.exe failure OGKAgentService reset= 86400 actions= restart/5000/restart/5000/restart/30000 | Out-Null
    # Ap dung ca khi dich vu thoat voi ma loi (khong chi khi crash)
    & sc.exe failureflag OGKAgentService 1 | Out-Null
    & $PythonExe -m ogk_agent.windows_service start
} finally {
    Pop-Location
}

# Loi K: truoc day script van bao "Da kich hoat" du dich vu khong chay duoc.
# Cho toi da 20 giay, kiem tra trang thai THAT cua dich vu.
$svcOk = $false
for ($i = 0; $i -lt 20; $i++) {
    $svc = Get-Service -Name OGKAgentService -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -eq 'Running') { $svcOk = $true; break }
    Start-Sleep -Seconds 1
}
if (-not $svcOk) {
    Write-Host "[OGK] LOI: OGKAgentService KHONG chay duoc." -ForegroundColor Red
    $svcLog = Join-Path $DataDir "service.log"
    if (Test-Path $svcLog) {
        Write-Host "[OGK] 30 dong cuoi cua $svcLog :" -ForegroundColor Yellow
        Get-Content $svcLog -Tail 30
    } else {
        Write-Host "[OGK] Chua co $svcLog. Thu: & `"$BackendDir\.venv\pythonservice.exe`" -debug OGKAgentService" -ForegroundColor Yellow
    }
    exit 1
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
