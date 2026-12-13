"""Lỗi J (phát hiện khi test thật 13/12/2026).

Đo trên Windows: 15:30:11 còn 6455 giây; khóa máy (Win+L) đúng 3 phút; 15:34:53
còn 6172 giây → trừ 283 giây cho 282 giây đồng hồ, tức là cả 3 phút khóa máy
vẫn bị tính. Đề F1 yêu cầu "không tính khi máy khóa".
"""

from __future__ import annotations

from types import SimpleNamespace

import ogk_agent.process_monitor as pm


def _procs(*names: str):
    return [SimpleNamespace(info={"name": n}) for n in names]


def test_logonui_running_means_locked(monkeypatch) -> None:
    monkeypatch.setattr(pm.sys, "platform", "win32")
    monkeypatch.setattr(
        pm.psutil, "process_iter", lambda attrs=None: _procs("explorer.exe", "LogonUI.exe")
    )
    assert pm.is_workstation_locked() is True


def test_normal_desktop_is_not_locked(monkeypatch) -> None:
    monkeypatch.setattr(pm.sys, "platform", "win32")
    monkeypatch.setattr(
        pm.psutil, "process_iter", lambda attrs=None: _procs("explorer.exe", "chrome.exe")
    )
    assert pm.is_workstation_locked() is False


def test_locked_screen_reports_long_idle_so_counter_stops(monkeypatch) -> None:
    monkeypatch.setattr(pm.sys, "platform", "win32")
    monkeypatch.setattr(pm, "is_workstation_locked", lambda: True)
    # Trên 300 giây thì bộ đếm dừng (cùng đường "không thao tác quá 5 phút").
    assert pm.get_os_idle_seconds() > 300


def test_not_windows_never_locked(monkeypatch) -> None:
    monkeypatch.setattr(pm.sys, "platform", "darwin")
    assert pm.is_workstation_locked() is False
    assert pm.get_os_idle_seconds() == 0
