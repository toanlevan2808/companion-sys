"""3 lỗi phát hiện khi kiểm thử thật trên Windows (11/12/2026).

1. Bấm Ctrl+C nhiều lần cắt ngang bước trả DNS về như cũ -> máy trẻ mất mạng.
2. Click chuột vào cửa sổ agent (QuickEdit) làm agent "đóng băng" -> DNS không trả lời.
3. (lỗi 6) Bấm F5 trên giao diện làm mất cấu hình/token đã nhập.
"""
from __future__ import annotations

import signal
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def test_cleanup_ignores_further_ctrl_c() -> None:
    from ogk_agent.windows_service import _ignore_further_ctrl_c

    previous = signal.getsignal(signal.SIGINT)
    try:
        _ignore_further_ctrl_c()
        assert signal.getsignal(signal.SIGINT) is signal.SIG_IGN
    finally:
        signal.signal(signal.SIGINT, previous)


def test_powershell_child_is_shielded_from_ctrl_c_on_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    import ogk_agent.system_enforcer as se

    captured: dict = {}

    def fake_run(*args, **kwargs):  # noqa: ANN002, ANN003
        captured.update(kwargs)
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(se.sys, "platform", "win32")
    monkeypatch.setattr(se.subprocess, "run", fake_run)
    se._run_powershell("Write-Output ok")
    flags = captured.get("creationflags", 0)
    assert flags & 0x00000200  # CREATE_NEW_PROCESS_GROUP: không nhận Ctrl+C của cửa sổ agent


def test_quick_edit_disabler_is_safe_off_windows() -> None:
    from ogk_shared.win_asyncio import disable_windows_console_quick_edit

    # Trên Mac/Linux không làm gì và không được ném lỗi
    assert disable_windows_console_quick_edit() in (True, False)


def test_agent_disables_quick_edit_on_startup() -> None:
    src = (ROOT / "backend/ogk_agent/windows_service.py").read_text(encoding="utf-8")
    run_fg = src.split("def run_foreground", 1)[1].split("\ndef ", 1)[0]
    assert "disable_windows_console_quick_edit()" in run_fg


def test_network_rescue_script_resets_both_dns_families() -> None:
    script = (ROOT / "scripts/khoi-phuc-mang.ps1").read_text(encoding="utf-8")
    assert "Set-DnsClientServerAddress -ResetServerAddresses" in script
    assert "ipconfig /flushdns" in script


def test_frontend_persists_config_but_not_parent_token() -> None:
    cfg = (ROOT / "src/client/config.ts").read_text(encoding="utf-8")
    assert "sessionStorage" in cfg
    keys_line = next(line for line in cfg.splitlines() if "PERSISTED_KEYS =" in line)
    assert "localToken" in keys_line
    assert "parentToken" not in keys_line  # token phụ huynh không được lưu xuống trình duyệt
    client = (ROOT / "src/client/ogkClient.ts").read_text(encoding="utf-8")
    assert "persistOgkConfig(this.config)" in client
