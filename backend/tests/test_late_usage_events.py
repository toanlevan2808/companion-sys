"""Lỗi U: đang quay cảnh hạn mức 11 phút, mới dùng khoảng 2 phút thì máy nhảy
thẳng sang "hết giờ, còn 60 giây ân hạn".

Nguyên nhân (xem trên máy thật): một chương trình nền hỏi một tên miền bị chặn
liên tục -> ~100 sự kiện chặn/phút, bằng đúng số sự kiện gửi mỗi heartbeat ->
hàng đợi kẹt, sự kiện "đã dùng thêm 1 phút" của lần trước tới server SAU khi
phụ huynh đặt lại về 0 -> server cộng vào -> máy con lấy số lớn hơn.
"""
from __future__ import annotations

from datetime import timedelta

from fastapi.testclient import TestClient

from ogk_agent.event_throttle import BlockedEventThrottle
from ogk_shared.schemas import utc_iso, utc_now


def _pair(server_client: TestClient, parent_headers: dict[str, str], suffix: str) -> tuple[str, dict[str, str]]:
    code = server_client.post(
        "/api/v1/enrollment/codes",
        headers=parent_headers,
        json={"deviceName": f"PC-{suffix}", "childName": "An", "childAge": 10},
    ).json()["code"]
    paired = server_client.post(
        "/api/v1/enrollment/pair",
        json={"code": code, "deviceFingerprint": f"fp-late-{suffix}", "deviceName": f"PC-{suffix}"},
    ).json()
    return paired["deviceId"], {"Authorization": f"Bearer {paired['accessToken']}"}


def _reset_to_11(server_client: TestClient, parent_headers: dict[str, str], device_id: str) -> None:
    resp = server_client.put(
        f"/api/v1/devices/{device_id}/age-profile",
        headers=parent_headers,
        json={
            "ageTier": "9-11",
            "weekdayLimitMinutes": 11,
            "weekendLimitMinutes": 11,
            "resetUsageToday": True,
        },
    )
    assert resp.status_code == 200
    assert resp.json()["usedMinutesToday"] == 0


def test_usage_events_from_before_reset_are_not_counted(
    server_client: TestClient, parent_headers: dict[str, str]
) -> None:
    device_id, agent_headers = _pair(server_client, parent_headers, "before")
    before_reset = utc_iso(utc_now() - timedelta(minutes=10))
    _reset_to_11(server_client, parent_headers, device_id)

    late = [
        {
            "idempotencyKey": f"late-tick-{i}",
            "eventType": "usage_tick",
            "occurredAt": before_reset,
            "durationMinutes": 1,
        }
        for i in range(11)
    ]
    late.append(
        {
            "idempotencyKey": "late-quota-lock",
            "eventType": "quota_locked",
            "occurredAt": before_reset,
            "durationMinutes": 11,
        }
    )
    resp = server_client.post(
        "/api/v1/agent-sync/events/batch",
        headers=agent_headers,
        json={"deviceId": device_id, "events": late},
    )
    assert resp.status_code == 200

    policy = server_client.get("/api/v1/agent-sync/policy", headers=agent_headers).json()
    assert policy["usedMinutesToday"] == 0
    assert policy["quotaLocked"] is False


def test_usage_events_after_reset_still_count(
    server_client: TestClient, parent_headers: dict[str, str]
) -> None:
    device_id, agent_headers = _pair(server_client, parent_headers, "after")
    _reset_to_11(server_client, parent_headers, device_id)
    resp = server_client.post(
        "/api/v1/agent-sync/events/batch",
        headers=agent_headers,
        json={
            "deviceId": device_id,
            "events": [
                {
                    "idempotencyKey": f"new-tick-{i}",
                    "eventType": "usage_tick",
                    "occurredAt": utc_iso(),
                    "durationMinutes": 1,
                }
                for i in range(2)
            ],
        },
    )
    assert resp.status_code == 200
    policy = server_client.get("/api/v1/agent-sync/policy", headers=agent_headers).json()
    assert policy["usedMinutesToday"] == 2


def test_same_blocked_domain_recorded_once_per_minute() -> None:
    now = [1000.0]
    throttle = BlockedEventThrottle(window_sec=60.0, clock=lambda: now[0])
    assert throttle.should_record("example.com") is True
    for _ in range(100):
        now[0] += 0.5
        assert throttle.should_record("example.com") is False
    assert throttle.should_record("facebook.com") is True
    now[0] += 61
    assert throttle.should_record("example.com") is True


def test_service_uses_throttle_and_drains_backlog() -> None:
    from pathlib import Path

    backend = Path(__file__).resolve().parents[1]
    service_src = (backend / "ogk_agent" / "windows_service.py").read_text(encoding="utf-8")
    assert "blocked_throttle.should_record(sld)" in service_src
    sync_src = (backend / "ogk_agent" / "sync_worker.py").read_text(encoding="utf-8")
    assert "MAX_EVENT_BATCHES_PER_HEARTBEAT" in sync_src
