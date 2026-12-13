"""Lỗi O (phát hiện khi chạy dạng Windows Service 13/12/2026).

Đo trên tài khoản Con: 18:19:49 còn 7200 giây, dùng máy liên tục tới 18:21:31 vẫn 7200.
Dịch vụ chạy ở session 0 nên không thấy chuột/phím của trẻ → không bao giờ trừ quota.
Biểu tượng khay (chạy trong phiên của trẻ) giờ báo số giây chưa thao tác về agent.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import ogk_agent.process_monitor as pm


@pytest.fixture(autouse=True)
def _clean_reports():
    pm.clear_user_idle_reports()
    yield
    pm.clear_user_idle_reports()


def test_fresh_tray_report_is_used_on_windows(monkeypatch) -> None:
    monkeypatch.setattr(pm.sys, "platform", "win32")
    # session 0 của dịch vụ "thấy" máy bỏ không từ lúc khởi động
    monkeypatch.setattr(pm, "is_workstation_locked", lambda: False)
    pm.record_user_idle_report(pid=4242, idle_seconds=3)
    assert pm.get_os_idle_seconds() == 3


def test_stale_report_is_ignored() -> None:
    pm.record_user_idle_report(pid=1, idle_seconds=2, now=0.0)
    assert pm.reported_user_idle_seconds(now=pm.USER_IDLE_REPORT_MAX_AGE_SEC + 5) is None


def test_most_active_session_wins() -> None:
    # Phiên phụ huynh để không (rất lâu) + phiên của con đang dùng → máy đang được dùng.
    pm.record_user_idle_report(pid=1, idle_seconds=86_400, now=100.0)
    pm.record_user_idle_report(pid=2, idle_seconds=4, now=100.0)
    assert pm.reported_user_idle_seconds(now=101.0) == 4


def test_tray_heartbeat_carries_idle_seconds(agent_local_client: TestClient) -> None:
    res = agent_local_client.post(
        "/api/v1/agent/tray/heartbeat",
        headers={"X-OGK-Local-Token": "local-test-token-12345"},
        json={"indicatorVisible": True, "pid": 777, "idleSeconds": 12},
    )
    assert res.status_code == 200
    assert pm.reported_user_idle_seconds() == 12


def test_tray_sends_idle_seconds() -> None:
    import inspect

    import ogk_agent.tray_app as tray

    assert '"idleSeconds": user_session_idle_seconds()' in inspect.getsource(tray)
