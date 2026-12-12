param(
    [string]$ServerUrl = "https://127.0.0.1:8443",
    [int]$AgentPort = 17890,
    [string]$LocalToken = "ogk-local-dev-token",
    # Token cap phu huynh (tat loc, xoa du lieu, ghep lai). De trong = khoa cac thao tac do.
    [string]$AdminToken = "",
    [string]$PairCode = "",
    [string]$DeviceName = $env:COMPUTERNAME,
    [switch]$WithUi,
    [switch]$StrictSsl,
    # Ma ghim TLS (SPKI SHA-256) in ra boi start-parent.sh. Chi can nhap 1 lan, script tu nho.
    [string]$ServerPin = "",
    # Chi dung trong phong lab: hien cong cu "Mo phong kich ban kiem thu" tren man hinh tre
    [switch]$DemoMode,
    # Dia chi giao dien "Hom nay em da dung gi" ma bieu tuong khay se mo
    [string]$ChildUiUrl = "http://localhost:3000"
)

$ErrorActionPreference = "Stop"

$RootDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$BackendDir = Join-Path $RootDir "backend"
$VenvDir = Join-Path $BackendDir ".venv"
$PythonExe = Join-Path $VenvDir "Scripts\python.exe"

Write-Host "=== Khoi dong nhanh May cua Tre (OGK-Agent 127.0.0.1:$AgentPort) ===" -ForegroundColor Cyan

if (-not (Test-Path $PythonExe)) {
    Write-Host "[1/3] Tao Python virtualenv tai $VenvDir ..." -ForegroundColor Yellow
    python -m venv $VenvDir
    & $PythonExe -m pip install --upgrade pip
    & $PythonExe -m pip install -r (Join-Path $BackendDir "requirements.txt")
}

# Thu vien cho bieu tuong khay (pystray + Pillow). Cai bo sung neu venv cu chua co.
& $PythonExe -c "import pystray, PIL" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "[+] Cai thu vien bieu tuong khay (pystray, Pillow)..." -ForegroundColor Yellow
    & $PythonExe -m pip install "pystray>=0.19.5" "Pillow>=10.0.0"
}

$EnvFile = Join-Path $BackendDir ".env"
if (-not (Test-Path $EnvFile)) {
    Copy-Item (Join-Path $BackendDir ".env.example") $EnvFile
}

$env:OGK_AGENT_HOST = "127.0.0.1"
$env:OGK_AGENT_PORT = "$AgentPort"
$env:OGK_LOCAL_TOKEN = $LocalToken
$env:OGK_AGENT_SERVER_URL = $ServerUrl
$env:OGK_VERIFY_SSL = $(if ($StrictSsl) { "true" } else { "false" })

# --- Ghim chung chi TLS (de bai F5: "agent ghim chung chi va tu choi khi khong khop") ---
# Chung chi cua may phu huynh la tu ky nen khong kiem tra theo chuoi CA duoc; thay vao do
# agent so khoa cong khai (SPKI) cua server voi ma da ghim. Server gia mao -> bi tu choi.
$PinFile = Join-Path $BackendDir ".ogk_server_pin"
if ($ServerPin) {
    $ServerPin.Trim() | Set-Content -Path $PinFile -Encoding ASCII
} elseif (Test-Path $PinFile) {
    $ServerPin = (Get-Content $PinFile -Raw).Trim()
}
$env:OGK_SERVER_CERT_SHA256 = $ServerPin
$env:OGK_ADMIN_TOKEN = $AdminToken
$env:OGK_DEMO_MODE = $(if ($DemoMode) { "true" } else { "false" })
$env:OGK_CHILD_UI_URL = $ChildUiUrl
$env:OGK_TRAY_MODE = "spawn"

Write-Host ""
Write-Host "------------------------------------------------------------" -ForegroundColor DarkCyan
Write-Host " OGK-Agent Local HTTP : http://127.0.0.1:$AgentPort" -ForegroundColor Green
Write-Host " X-OGK-Local-Token    : $LocalToken" -ForegroundColor White
Write-Host " Ket noi OGK-Server   : $ServerUrl" -ForegroundColor Green
Write-Host " Token quan tri       : $(if ($AdminToken) { 'DA DAT (khong in ra)' } else { 'TRONG -> khoa tat loc/xoa du lieu/ghep lai' })" -ForegroundColor White
Write-Host " Che do demo (lab)    : $(if ($DemoMode) { 'BAT - chi dung de trinh dien' } else { 'TAT' })" -ForegroundColor $(if ($DemoMode) { 'Yellow' } else { 'Green' })
Write-Host " Bieu tuong khay      : tu bat cung agent (goc phai thanh Taskbar, co the nam trong dau ^)" -ForegroundColor Green
if ($ServerPin) {
    Write-Host (" Ghim chung chi TLS   : BAT (" + $ServerPin.Substring(0, [Math]::Min(16, $ServerPin.Length)) + "...)") -ForegroundColor Green
} else {
    Write-Host " Ghim chung chi TLS   : TAT - de bi server gia mao! Them -ServerPin (ma in ra o start-parent.sh)" -ForegroundColor Yellow
}
Write-Host "------------------------------------------------------------" -ForegroundColor DarkCyan
Write-Host ""

if ($WithUi) {
    if (-not (Test-Path (Join-Path $RootDir "node_modules"))) {
        Push-Location $RootDir
        npm install
        Pop-Location
    }
    Start-Process powershell -ArgumentList @(
        "-NoExit",
        "-Command",
        "Set-Location '$RootDir'; npm run dev"
    )
    Write-Host "Da mo Frontend UI tai http://localhost:3000 -> chon tab 'May cua Tre (Agent)'" -ForegroundColor Yellow
}

if ($PairCode -ne "") {
    Start-Job -ScriptBlock {
        param($Port, $Token, $Code, $DevName)
        $Url = "http://127.0.0.1:$Port/api/v1/agent/enroll"
        for ($i = 0; $i -lt 30; $i++) {
            Start-Sleep -Milliseconds 500
            try {
                $Health = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/health" -Method GET -TimeoutSec 2
                if ($Health.status -eq "ok") {
                    $Body = @{ code = $Code; deviceName = $DevName } | ConvertTo-Json
                    $Paired = Invoke-RestMethod -Uri $Url -Method POST `
                        -Headers @{ "X-OGK-Local-Token" = $Token; "Content-Type" = "application/json" } `
                        -Body $Body
                    Write-Host ""
                    Write-Host "[GHEP DOI THANH CONG] Device ID moi: $($Paired.deviceId)" -ForegroundColor Green
                    Write-Host "Hay nhap Device ID '$($Paired.deviceId)' tren App Phu huynh!" -ForegroundColor Cyan
                    return
                }
            } catch {
                # Cho Agent khoi dong xong
            }
        }
        Write-Warning "Khong the tu dong ghep doi voi ma $Code. Kiem tra ket noi toi Server."
    } -ArgumentList $AgentPort, $LocalToken, $PairCode, $DeviceName | Out-Null
}

Push-Location $BackendDir
try {
    & $PythonExe -m ogk_agent.windows_service run-local
} finally {
    Pop-Location
}
