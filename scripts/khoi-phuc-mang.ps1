# Khoi phuc mang cho may tre neu OGK-Agent bi tat dot ngot (mat dien, tat cua so,
# bam Ctrl+C nhieu lan...) ma chua kip tra DNS ve nhu cu.
# Chay trong PowerShell quyen Administrator:
#   powershell -ExecutionPolicy Bypass -File .\scripts\khoi-phuc-mang.ps1
$ErrorActionPreference = "SilentlyContinue"

Write-Host "[1/3] Dua DNS cua moi card mang ve tu dong (IPv4 + IPv6)..." -ForegroundColor Cyan
Get-NetAdapter | Set-DnsClientServerAddress -ResetServerAddresses

Write-Host "[2/3] Xoa bo nho dem DNS..." -ForegroundColor Cyan
ipconfig /flushdns | Out-Null

Write-Host "[3/3] Bo chinh sach tat 'DNS bao mat' cua trinh duyet do agent dat..." -ForegroundColor Cyan
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Google\Chrome','HKLM:\SOFTWARE\Policies\Microsoft\Edge' -Name 'DnsOverHttpsMode'
Remove-Item -Path 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS' -Recurse -Force

Write-Host ""
Write-Host "DNS hien tai:" -ForegroundColor Green
Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses } | Format-Table InterfaceAlias, AddressFamily, ServerAddresses -AutoSize
Write-Host "Xong. Neu cot ServerAddresses khong con 127.0.0.1 / ::1 la may da co mang lai." -ForegroundColor Green
