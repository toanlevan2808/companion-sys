"""Lỗi K (phát hiện khi cài Windows Service thật 13/12/2026).

Cài xong, Windows báo "The service did not respond … in a timely fashion": dịch vụ
chạy từ C:\\Windows\\System32 nên không thấy gói ogk_agent / file .env, và lỗi ở luồng
chạy nền bị nuốt mất nên không để lại dấu vết nào.
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path

import ogk_agent.windows_service as ws


def test_backend_dir_is_importable_from_any_working_directory() -> None:
    assert ws.BACKEND_DIR == Path(ws.__file__).resolve().parents[1]
    assert (ws.BACKEND_DIR / "ogk_agent" / "__init__.py").exists()
    assert str(ws.BACKEND_DIR) in sys.path


def test_service_writes_its_own_log_file(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ProgramData", str(tmp_path))
    root = logging.getLogger()
    before = list(root.handlers)
    try:
        log_file = ws.setup_service_file_logging()
        logging.getLogger("ogk_agent.service").warning("thu ghi nhat ky")
        for h in root.handlers:
            h.flush()
        assert log_file == tmp_path / "OGK-Agent" / "service.log"
        assert "thu ghi nhat ky" in log_file.read_text(encoding="utf-8")
    finally:
        for h in list(root.handlers):
            if h not in before:
                root.removeHandler(h)
                h.close()


def test_install_script_checks_service_really_runs() -> None:
    script = (ws.BACKEND_DIR / "scripts" / "install_child_agent_windows.ps1").read_text(
        encoding="utf-8-sig"
    )
    assert "Get-Service -Name OGKAgentService" in script
    assert "KHONG chay duoc" in script


def test_install_script_copies_python_dll_next_to_service_host() -> None:
    # Chạy dưới SYSTEM, pythonservice.exe không thấy python3XX.dll trong thư mục
    # cài Python của tài khoản ASUS → sự kiện 7009, lỗi 1053.
    script = (ws.BACKEND_DIR / "scripts" / "install_child_agent_windows.ps1").read_text(
        encoding="utf-8-sig"
    )
    assert "sys.base_prefix" in script
    assert "python*.dll" in script
    assert "pywin32_system32" in script


def test_service_does_not_use_console_log_formatter() -> None:
    # Dịch vụ không có màn hình: uvicorn phải dùng nhật ký file, không dùng formatter tô màu.
    source = Path(ws.__file__).read_text(encoding="utf-8")
    assert "log_config=None" in source
    assert "sys.stdout is None" in source


def test_install_script_lets_child_account_run_python() -> None:
    # Lỗi L: Python cài riêng cho tài khoản ASUS → tài khoản "Con" không chạy được biểu tượng khay.
    script = (ws.BACKEND_DIR / "scripts" / "install_child_agent_windows.ps1").read_text(
        encoding="utf-8-sig"
    )
    assert "S-1-5-32-545:(OI)(CI)RX" in script


def test_tray_task_runs_once_per_logged_in_user() -> None:
    # Lỗi M: tác vụ đăng nhập cho nhóm Users bị Windows từ chối (0x800710E0) → trẻ không
    # thấy biểu tượng. Thêm lối tắt vào thư mục Startup chung của mọi tài khoản.
    script = (ws.BACKEND_DIR / "scripts" / "install_child_agent_windows.ps1").read_text(
        encoding="utf-8-sig"
    )
    assert 'GetFolderPath("CommonStartup")' in script
    # Chỉ một cách bật biểu tượng, tránh 2 biểu tượng và thông báo nhân đôi.
    assert "Register-ScheduledTask" not in script
    assert "OGK-Tray.lnk" in script


def test_install_script_uses_pin_instead_of_ca_for_self_signed_server() -> None:
    # Lỗi N: dịch vụ dùng VERIFY_SSL=true với chứng chỉ tự ký → không heartbeat được, im lặng.
    script = (ws.BACKEND_DIR / "scripts" / "install_child_agent_windows.ps1").read_text(
        encoding="utf-8-sig"
    )
    assert "OGK_VERIFY_SSL=$VerifySsl" in script
    assert 'if ($ServerCertSha256) { "false" }' in script


def test_heartbeat_failures_are_logged_visibly() -> None:
    source = (ws.BACKEND_DIR / "ogk_agent" / "sync_worker.py").read_text(encoding="utf-8")
    assert 'logger.debug("Heartbeat cycle error"' not in source


def test_service_stop_restores_dns_before_reporting_stopped() -> None:
    # Lỗi P: Stop-Service xong DNS vẫn 127.0.0.1 → mất mạng. SvcStop phải tự trả DNS.
    source = Path(ws.__file__).read_text(encoding="utf-8")
    stop_body = source.split("def SvcStop(self)", 1)[1].split("def _restore_system_dns_once", 1)[0]
    assert "self._restore_system_dns_once()" in stop_body
    assert stop_body.index("_restore_system_dns_once") < stop_body.index("SetEvent")
