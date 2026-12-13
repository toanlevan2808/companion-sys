"""Kiểm thử biểu tượng khay + khóa máy thật (sửa lỗi 2–4).

Đề bài:
  * NT1 — biểu tượng khay luôn hiển thị; thông báo khi agent khởi động.
  * F1  — quota 3 phút: khóa đúng hạn; ngoài lịch: khóa trong 5 giây;
          cảnh báo 10/5/1 phút + ân hạn 60 giây.
  * F4  — lệnh khẩn "khóa ngay" có hiệu lực trong 5 giây.
  * F5  — không có chế độ ẩn; không hiện được biểu tượng thì agent tự dừng.
"""
from __future__ import annotations

import asyncio
from typing import Any

import pytest
from fastapi.testclient import TestClient

from ogk_agent.config import AgentSettings
from ogk_agent.local_api import create_agent_local_app
from ogk_agent.local_store import AgentLocalStore
from ogk_agent.tray_app import TrayController
from ogk_agent.tray_presence import (
    TrayIndicatorUnavailable,
    TrayPresence,
    resolve_tray_mode,
    supervise_tray,
    wait_for_visible_indicator,
)


def _status(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "serviceStatus": "running",
        "serviceStatusLabel": "Đang hoạt động",
        "remainingMinutesToday": 45,
        "limitPausedToday": False,
        "activeWarningLevel": None,
        "blockedPopups": [],
    }
    base.update(overrides)
    return base


# ---------------------------------------------------------------- TrayController
def test_start_notification_shown_once() -> None:
    c = TrayController()
    first = c.step(_status(), now=0.0)
    second = c.step(_status(), now=1.0)
    assert any("đang chạy" in msg for _t, msg in first.notifications)
    assert second.notifications == []
    assert first.icon_state == "ok"
    assert "45 phút" in first.tooltip


def test_locked_status_triggers_real_lock_immediately_then_relocks() -> None:
    c = TrayController(relock_seconds=15)
    c.step(_status(), now=0.0)
    d1 = c.step(_status(serviceStatus="locked", serviceStatusLabel="Hết giờ"), now=1.0)
    assert d1.lock_now is True  # khóa ngay ở lần đầu thấy trạng thái khóa (< 5 giây)
    assert d1.icon_state == "locked"
    d2 = c.step(_status(serviceStatus="locked"), now=5.0)
    assert d2.lock_now is False  # chưa tới hạn khóa lại: cho trẻ bấm "Xin thêm giờ"
    d3 = c.step(_status(serviceStatus="locked"), now=16.5)
    assert d3.lock_now is True  # trẻ đăng nhập lại khi vẫn đang khóa -> khóa lại


def test_unlock_notifies_and_stops_locking() -> None:
    c = TrayController()
    c.step(_status(serviceStatus="locked"), now=0.0)
    d = c.step(_status(), now=2.0)
    assert d.lock_now is False
    assert any("mở khóa" in msg for _t, msg in d.notifications)


def test_paused_today_does_not_lock_by_itself() -> None:
    c = TrayController()
    d = c.step(_status(serviceStatus="paused", limitPausedToday=True), now=0.0)
    assert d.lock_now is False
    assert d.icon_state == "paused"


def test_parent_lock_now_works_even_when_paused_today() -> None:
    # Lỗi S: "Khóa ngay" của phụ huynh phải khóa máy kể cả khi hôm đó đang tạm dừng giới hạn.
    c = TrayController()
    d = c.step(_status(serviceStatus="locked", limitPausedToday=True), now=0.0)
    assert d.lock_now is True


@pytest.mark.parametrize("level,keyword", [(10, "10 phút"), (5, "5 phút"), (1, "1 phút"), (0, "60 giây")])
def test_warning_levels_notified_once_each(level: int, keyword: str) -> None:
    c = TrayController()
    c.step(_status(), now=0.0)
    d1 = c.step(_status(activeWarningLevel=level), now=1.0)
    d2 = c.step(_status(activeWarningLevel=level), now=2.0)
    assert any(keyword in msg for _t, msg in d1.notifications)
    assert d2.notifications == []
    assert d1.icon_state == "warn"


def test_blocked_app_reason_is_explained_once() -> None:
    c = TrayController()
    popup = {"id": "pop-1", "appName": "game.exe", "reason": "Giờ học buổi tối"}
    d1 = c.step(_status(blockedPopups=[popup]), now=0.0)
    d2 = c.step(_status(blockedPopups=[popup]), now=1.0)
    assert any("Giờ học buổi tối" in msg for _t, msg in d1.notifications)
    assert d2.notifications == []


def test_agent_unreachable_shows_offline_and_does_not_lock() -> None:
    c = TrayController()
    d = c.step(None, now=0.0)
    assert d.icon_state == "offline"
    assert d.lock_now is False


# ---------------------------------------------------------------- TrayPresence / supervisor
def test_presence_connected_and_goes_stale() -> None:
    t = [100.0]
    p = TrayPresence(clock=lambda: t[0])
    assert p.connected() is False
    p.record(True, pid=1234)
    assert p.connected() is True and p.ever_visible is True
    t[0] += 30
    assert p.connected() is False  # quá 15 giây không có nhịp tim


def test_resolve_tray_mode_explicit_values() -> None:
    assert resolve_tray_mode("off", running_as_service=False) == "off"
    assert resolve_tray_mode("spawn", running_as_service=True) == "spawn"
    assert resolve_tray_mode("external", running_as_service=False) == "external"


async def test_wait_returns_false_when_tray_reports_icon_unavailable() -> None:
    p = TrayPresence()
    p.record(False)
    assert await wait_for_visible_indicator(p, timeout_sec=5, poll_sec=0.01) is False


async def test_agent_self_stops_when_no_icon_appears() -> None:
    p = TrayPresence()

    class FakeProc:
        pid = 1

        def poll(self):  # noqa: ANN201
            return None

        def terminate(self) -> None:
            pass

    with pytest.raises(TrayIndicatorUnavailable):
        await supervise_tray(
            p,
            mode="spawn",
            require_visible=True,
            startup_timeout_sec=0.05,
            spawn=lambda: FakeProc(),  # type: ignore[return-value]
        )


async def test_supervisor_restarts_killed_tray() -> None:
    p = TrayPresence()
    spawned: list[int] = []

    class FakeProc:
        def __init__(self, alive: bool) -> None:
            self.pid = len(spawned)
            self._alive = alive
            self.returncode = None if alive else 1

        def poll(self):  # noqa: ANN201
            return None if self._alive else 1

        def terminate(self) -> None:
            self._alive = False

    def fake_spawn() -> FakeProc:
        # Lần đầu: tray "bị trẻ tắt" ngay; các lần sau: sống bình thường
        proc = FakeProc(alive=bool(spawned))
        spawned.append(proc.pid)
        p.record(True, pid=proc.pid)
        return proc

    task = asyncio.ensure_future(
        supervise_tray(
            p,
            mode="spawn",
            require_visible=True,
            startup_timeout_sec=1,
            restart_delay_sec=0.01,
            spawn=fake_spawn,  # type: ignore[arg-type]
        )
    )
    await asyncio.sleep(1.3)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert len(spawned) >= 2  # đã bật lại biểu tượng sau khi bị tắt


# ---------------------------------------------------------------- Local API heartbeat
def test_tray_heartbeat_endpoint_updates_status(
    agent_settings: AgentSettings, agent_store: AgentLocalStore
) -> None:
    presence = TrayPresence()
    app = create_agent_local_app(
        settings=agent_settings,
        store=agent_store,
        tray_presence=presence,
        tray_mode="spawn",
    )
    headers = {"X-OGK-Local-Token": agent_settings.local_token}
    with TestClient(app) as client:
        before = client.get("/api/v1/agent/status", headers=headers).json()
        assert before["trayConnected"] is False
        assert before["trayMode"] == "spawn"

        # Không có token -> bị từ chối
        assert client.post("/api/v1/agent/tray/heartbeat", json={}).status_code == 401

        hb = client.post(
            "/api/v1/agent/tray/heartbeat",
            headers=headers,
            json={"indicatorVisible": True, "pid": 4321},
        )
        assert hb.status_code == 200
        after = client.get("/api/v1/agent/status", headers=headers).json()
        assert after["trayConnected"] is True


# ---------------------------------------------------------------- NT4: chặn web không giả lỗi mạng
def _dns_event(domain: str, ts: str, category: str = "Mạng xã hội", cat_id: str = "social") -> dict[str, Any]:
    return {
        "timestamp": ts,
        "domain": domain,
        "qtype": "A",
        "action": "block",
        "categoryId": cat_id,
        "categoryName": category,
    }


def test_web_block_explained_with_reason_not_network_error() -> None:
    c = TrayController()
    c.step(_status(dnsStats={"recentEvents": []}), now=0.0)  # khay vừa mở
    ev = _dns_event("www.facebook.com", "2026-12-09T13:00:01Z")
    d = c.step(_status(dnsStats={"recentEvents": [ev]}), now=1.0)
    joined = " ".join(f"{t} {m}" for t, m in d.notifications)
    assert "facebook.com" in joined
    assert "Mạng xã hội" in joined
    assert "không phải lỗi mạng" in joined


def test_web_block_notifications_are_throttled_per_site() -> None:
    c = TrayController()
    c.step(_status(dnsStats={"recentEvents": []}), now=0.0)
    e1 = _dns_event("www.tiktok.com", "t1")
    e2 = _dns_event("m.tiktok.com", "t2")
    d1 = c.step(_status(dnsStats={"recentEvents": [e1]}), now=1.0)
    d2 = c.step(_status(dnsStats={"recentEvents": [e2, e1]}), now=5.0)
    e3 = _dns_event("www.tiktok.com", "t3")
    d3 = c.step(_status(dnsStats={"recentEvents": [e3, e2, e1]}), now=70.0)
    assert len(d1.notifications) == 1
    assert d2.notifications == []  # cùng trang, trong 60 giây -> không báo dồn dập
    assert len(d3.notifications) == 1


def test_old_blocks_and_doh_are_not_notified() -> None:
    c = TrayController()
    old = _dns_event("roblox.com", "old", "Trò chơi", "games")
    first = c.step(_status(dnsStats={"recentEvents": [old]}), now=0.0)
    assert not any("roblox" in t for t, _m in first.notifications)
    doh = _dns_event("dns.google", "t9", "Điểm cuối DoH", "doh")
    d = c.step(_status(dnsStats={"recentEvents": [doh, old]}), now=1.0)
    assert d.notifications == []


def test_background_uncategorized_queries_do_not_spam_child() -> None:
    # Windows/ứng dụng hỏi DNS ngầm hàng trăm lần: không được hiện thông báo cho trẻ
    c = TrayController()
    c.step(_status(dnsStats={"recentEvents": []}), now=0.0)
    bg = [
        _dns_event("telemetry.some-app.io", "b1", "Chưa phân loại", "uncategorized"),
        _dns_event("api.weather-widget.net", "b2", "Chưa phân loại", "uncategorized"),
    ]
    d = c.step(_status(dnsStats={"recentEvents": bg}), now=1.0)
    assert d.notifications == []
    typed = _dns_event("www.trang-la.vn", "b3", "Chưa phân loại", "uncategorized")
    d2 = c.step(_status(dnsStats={"recentEvents": [typed, *bg]}), now=2.0)
    assert len(d2.notifications) == 1  # trẻ gõ địa chỉ trang lạ -> vẫn được giải thích


def test_one_page_with_many_subdomains_gives_one_clear_notification() -> None:
    # Lỗi R: mở facebook.com, trình duyệt hỏi hàng loạt tên miền phụ → trước đây hiện
    # nhiều thông báo với tên lạ (fbcdn.net, facebook.net…). Giờ chỉ 1 thông báo, tên trang chính.
    c = TrayController()
    c.step(_status(dnsStats={"recentEvents": []}), now=0.0)
    burst = [
        _dns_event("static.xx.fbcdn.net", "b4"),
        _dns_event("edge-chat.facebook.com", "b3"),
        _dns_event("connect.facebook.net", "b2"),
        _dns_event("www.facebook.com", "b1"),
    ]
    d = c.step(_status(dnsStats={"recentEvents": burst}), now=1.0)
    assert len(d.notifications) == 1
    title, message = d.notifications[0]
    assert title == "Trang facebook.com đang bị chặn"
    assert "2 tên miền liên quan" in message  # fbcdn.net, facebook.net

    later = [_dns_event("scontent.fbcdn.net", "b5")] + burst
    d2 = c.step(_status(dnsStats={"recentEvents": later}), now=10.0)
    assert d2.notifications == []  # tên miền phụ tải tiếp -> im lặng
