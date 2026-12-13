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
