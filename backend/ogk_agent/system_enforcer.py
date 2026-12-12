from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

logger = logging.getLogger("ogk_agent.system_enforcer")

_LINUX_RESOLV_CONF = Path("/etc/resolv.conf")
_DOH_POLICY_DOMAINS_BACKUP_NAME = "system_dns_backup.json"


@dataclass
class SystemEnforcementStatus:
    platform: str
    isElevated: bool
    systemDnsEnforced: bool
    dohBrowserPolicyEnforced: bool
    dnsServerConfigured: str | None = None
    adaptersUpdated: list[str] = field(default_factory=list)
    lastAppliedAt: str | None = None
    lastError: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def is_process_elevated() -> bool:
    if sys.platform == "win32":
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return hasattr(os, "geteuid") and os.geteuid() == 0
    except Exception:
        return False


def _backup_path(data_dir: Path) -> Path:
    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir / _DOH_POLICY_DOMAINS_BACKUP_NAME


def _run_powershell(script: str, timeout: float = 10.0) -> tuple[int, str, str]:
    # CREATE_NEW_PROCESS_GROUP: tiến trình PowerShell con KHÔNG nhận Ctrl+C từ cửa sổ
    # của agent — nếu không, bấm Ctrl+C lần hai sẽ giết luôn lệnh đang trả DNS về cũ.
    extra: dict = {}
    if sys.platform == "win32":
        extra["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200) | getattr(
            subprocess, "CREATE_NO_WINDOW", 0x08000000
        )
    proc = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ],
        capture_output=True,
        text=True,
        timeout=timeout,
        **extra,
    )
    return proc.returncode, (proc.stdout or "").strip(), (proc.stderr or "").strip()


class SystemDnsAndDohEnforcer:
    """
    Applies and restores REAL OS-level DNS routing (127.0.0.1) and Browser DoH disablement
    on the child's computer so browsers and apps actually flow through OGK-Agent's local DNS proxy.

    Safety invariants:
    - Always saves prior DNS settings before modifying adapters/resolv.conf and supports clean restore.
    - Gracefully degrades with actionable diagnostics if started without Administrator/root rights.
    """

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self._last_status = SystemEnforcementStatus(
            platform=sys.platform,
            isElevated=is_process_elevated(),
            systemDnsEnforced=False,
            dohBrowserPolicyEnforced=False,
        )

    def get_status(self) -> dict[str, Any]:
        self._last_status.isElevated = is_process_elevated()
        return self._last_status.to_dict()

    def apply(self, *, dns_port: int = 53, dns_proxy_running: bool = True) -> dict[str, Any]:
        from datetime import datetime, timezone

        elevated = is_process_elevated()
        now_iso = datetime.now(timezone.utc).isoformat()
        status = SystemEnforcementStatus(
            platform=sys.platform,
            isElevated=elevated,
            systemDnsEnforced=False,
            dohBrowserPolicyEnforced=False,
            lastAppliedAt=now_iso,
        )

        if not dns_proxy_running or int(dns_port) != 53:
            status.lastError = (
                "DNS hệ thống Windows/Linux yêu cầu cổng chuẩn 53 trên 127.0.0.1 "
                "(chạy OGK-Agent với quyền SYSTEM/Administrator để chiếm cổng 53 và chuyển DNS hệ điều hành)."
            )
            self._last_status = status
            return status.to_dict()

        if not elevated:
            status.lastError = (
                "OGK-Agent chưa có quyền Administrator/SYSTEM nên chưa thể tự động đổi DNS card mạng "
                "hoặc ghi policy tắt DoH của trình duyệt."
            )
            self._last_status = status
            return status.to_dict()

        if sys.platform == "win32":
            self._apply_windows(status)
        elif sys.platform.startswith("linux"):
            self._apply_linux(status)
        else:
            status.lastError = f"Chưa hỗ trợ tự động cấu hình DNS hệ thống trên nền tảng {sys.platform}."

        self._last_status = status
        return status.to_dict()

    def restore(self) -> dict[str, Any]:
        elevated = is_process_elevated()
        if not elevated:
            self._last_status.isElevated = False
            self._last_status.lastError = "Cần quyền Administrator/root để khôi phục DNS gốc."
            return self._last_status.to_dict()

        if sys.platform == "win32":
            self._restore_windows()
        elif sys.platform.startswith("linux"):
            self._restore_linux()

        self._last_status.systemDnsEnforced = False
        self._last_status.dohBrowserPolicyEnforced = False
        self._last_status.dnsServerConfigured = None
        return self._last_status.to_dict()

    def _apply_windows(self, status: SystemEnforcementStatus) -> None:
        backup_file = _backup_path(self.data_dir)
        ps_backup_and_set = r"""
$ErrorActionPreference = 'Stop'
$adapters = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.HardwareInterface -eq $true }
$backup = @()
$updated = @()
foreach ($ad in $adapters) {
    $cfg4 = Get-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
    $cfg6 = Get-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue
    $backup += @{
        ifIndex = $ad.ifIndex
        name = $ad.Name
        servers = @($cfg4.ServerAddresses)
        servers6 = @($cfg6.ServerAddresses)
    }
    # Loi 5: dat CA IPv4 lan IPv6 ve proxy cuc bo. Truoc day chi dat IPv4 -> may chu DNS
    # IPv6 do router cap van tra loi, tre vao duoc trang bi chan.
    Set-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -ServerAddresses @('127.0.0.1', '::1')
    $updated += $ad.Name
}
ipconfig /flushdns | Out-Null
@{ backup = $backup; updated = $updated } | ConvertTo-Json -Depth 4
"""
        try:
            rc, out, err = _run_powershell(ps_backup_and_set)
            if rc != 0:
                status.lastError = err or "Không thể cập nhật DNS card mạng Windows."
                return
            data = json.loads(out or "{}")
            if not backup_file.exists():
                backup_file.write_text(
                    json.dumps(data.get("backup", []), ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
            updated_names = [str(n) for n in (data.get("updated") or [])]
            status.adaptersUpdated = updated_names
            status.systemDnsEnforced = len(updated_names) > 0
            status.dnsServerConfigured = "127.0.0.1, ::1"
        except Exception as exc:
            status.lastError = f"Lỗi cấu hình DNS Windows: {exc}"
            return

        # Disable browser DoH bypass on Chrome, Edge, Firefox via HKLM Policies
        ps_doh = r"""
$ErrorActionPreference = 'SilentlyContinue'
$paths = @(
    'HKLM:\SOFTWARE\Policies\Google\Chrome',
    'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
)
foreach ($p in $paths) {
    if (-not (Test-Path $p)) { New-Item -Path $p -Force | Out-Null }
    Set-ItemProperty -Path $p -Name 'DnsOverHttpsMode' -Value 'off' -Type String
}
$ff = 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS'
if (-not (Test-Path $ff)) { New-Item -Path $ff -Force | Out-Null }
Set-ItemProperty -Path $ff -Name 'Enabled' -Value 0 -Type DWord
Set-ItemProperty -Path $ff -Name 'Locked' -Value 1 -Type DWord
"""
        try:
            rc_doh, _, err_doh = _run_powershell(ps_doh)
            if rc_doh == 0:
                status.dohBrowserPolicyEnforced = True
            else:
                status.lastError = err_doh or None
        except Exception as exc:
            status.lastError = f"Đã bật DNS 127.0.0.1 nhưng chưa ghi được policy tắt DoH trình duyệt: {exc}"

    def _restore_windows(self) -> None:
        backup_file = _backup_path(self.data_dir)
        try:
            if backup_file.exists():
                entries = json.loads(backup_file.read_text(encoding="utf-8"))
                for item in entries:
                    if_idx = int(item.get("ifIndex") or 0)
                    servers = [
                        str(s)
                        for s in (item.get("servers") or [])
                        if str(s).strip() and str(s) not in ("127.0.0.1", "::1")
                    ]
                    if if_idx <= 0:
                        continue
                    # Đưa cả IPv4 lẫn IPv6 về tự động trước (DNS IPv6 thường do router cấp),
                    # rồi mới đặt lại danh sách IPv4 cũ nếu trước đó có.
                    cmd = f"Set-DnsClientServerAddress -InterfaceIndex {if_idx} -ResetServerAddresses"
                    if servers:
                        addr_expr = ",".join(f"'{s}'" for s in servers)
                        cmd += f"; Set-DnsClientServerAddress -InterfaceIndex {if_idx} -ServerAddresses @({addr_expr})"
                    _run_powershell(cmd)
                backup_file.unlink(missing_ok=True)
            else:
                _run_powershell(
                    "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses }"
                )
            _run_powershell("ipconfig /flushdns | Out-Null")
        except Exception as exc:
            logger.warning("Failed to restore Windows DNS: %s", exc)

        ps_clear_doh = r"""
$ErrorActionPreference = 'SilentlyContinue'
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Google\Chrome' -Name 'DnsOverHttpsMode'
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' -Name 'DnsOverHttpsMode'
Remove-Item -Path 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS' -Recurse -Force
"""
        try:
            _run_powershell(ps_clear_doh)
        except Exception:
            pass

    def _apply_linux(self, status: SystemEnforcementStatus) -> None:
        backup_file = _backup_path(self.data_dir)
        try:
            if _LINUX_RESOLV_CONF.exists() and not backup_file.exists():
                backup_file.write_text(
                    json.dumps(
                        {"resolv_conf": _LINUX_RESOLV_CONF.read_text(encoding="utf-8", errors="ignore")},
                        ensure_ascii=False,
                    ),
                    encoding="utf-8",
                )
            _LINUX_RESOLV_CONF.write_text(
                "# Managed by OGK-Agent local DNS proxy\nnameserver 127.0.0.1\noptions edns0\n",
                encoding="utf-8",
            )
            subprocess.run(["resolvectl", "flush-caches"], capture_output=True, timeout=3.0)
            status.systemDnsEnforced = True
            status.dnsServerConfigured = "127.0.0.1"
            status.adaptersUpdated = ["resolv.conf"]
        except Exception as exc:
            status.lastError = f"Không thể cập nhật /etc/resolv.conf: {exc}"

        try:
            for policy_dir in (
                Path("/etc/opt/chrome/policies/managed"),
                Path("/etc/chromium/policies/managed"),
            ):
                policy_dir.mkdir(parents=True, exist_ok=True)
                (policy_dir / "ogk_doh_off.json").write_text(
                    json.dumps({"DnsOverHttpsMode": "off"}), encoding="utf-8"
                )
            ff_dir = Path("/etc/firefox/policies")
            ff_dir.mkdir(parents=True, exist_ok=True)
            (ff_dir / "policies.json").write_text(
                json.dumps({"policies": {"DNSOverHTTPS": {"Enabled": False, "Locked": True}}}),
                encoding="utf-8",
            )
            status.dohBrowserPolicyEnforced = True
        except Exception as exc:
            logger.debug("Linux browser DoH policy write skipped: %s", exc)

    def _restore_linux(self) -> None:
        backup_file = _backup_path(self.data_dir)
        try:
            if backup_file.exists():
                payload = json.loads(backup_file.read_text(encoding="utf-8"))
                original = payload.get("resolv_conf")
                if isinstance(original, str) and original.strip():
                    _LINUX_RESOLV_CONF.write_text(original, encoding="utf-8")
                backup_file.unlink(missing_ok=True)
            for p in (
                Path("/etc/opt/chrome/policies/managed/ogk_doh_off.json"),
                Path("/etc/chromium/policies/managed/ogk_doh_off.json"),
                Path("/etc/firefox/policies/policies.json"),
            ):
                if p.exists():
                    p.unlink(missing_ok=True)
        except Exception as exc:
            logger.warning("Failed to restore Linux DNS/DoH settings: %s", exc)
