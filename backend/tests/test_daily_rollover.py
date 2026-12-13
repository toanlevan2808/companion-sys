"""Lỗi H (phát hiện khi test thật trên Windows, 13/12/2026).

Hiện tượng: tối 12/12 trẻ dùng hết 120/120 phút. Chiều 13/12 bật máy lên,
agent tự đặt bộ đếm về 0 (đúng), nhưng ngay sau đó nhận chính sách từ server
vẫn ghi usedMinutesToday = 120 (server không bao giờ tự qua ngày). Agent lấy
max(0, 120) = 120 nên khóa máy liên tục cả ngày dù trẻ chưa dùng phút nào.

Các test dưới đây bảo đảm server tự đặt lại bộ đếm khi sang ngày mới.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from fastapi.testclient import TestClient

from ogk_server.database import DatabaseManager
from ogk_server.models import Device
from ogk_server.services import roll_over_device_day

VN = timezone(timedelta(hours=7))


def _fake_device(**overrides):
    base = dict(
        usage_date="2026-12-12",
        last_seen_at=None,
        used_minutes_today=120,
        bonus_minutes=15,
        limit_paused_today=True,
        quota_locked=True,
        grace_remaining_seconds=30,
        active_warning_level=1,
        category_usage_seconds_json='{"games": 600}',
    )
    base.update(overrides)
    return SimpleNamespace(**base)


def test_new_day_resets_all_daily_counters() -> None:
    dev = _fake_device()
    changed = roll_over_device_day(dev, datetime(2026, 12, 13, 15, 0, tzinfo=VN))

    assert changed is True
    assert dev.usage_date == "2026-12-13"
    assert dev.used_minutes_today == 0
    assert dev.bonus_minutes == 0
    assert dev.limit_paused_today is False
    assert dev.quota_locked is False
    assert dev.grace_remaining_seconds == 0
    assert dev.active_warning_level is None
    assert dev.category_usage_seconds_json == "{}"


def test_same_day_keeps_counters() -> None:
    dev = _fake_device(usage_date="2026-12-13", used_minutes_today=42)
    changed = roll_over_device_day(dev, datetime(2026, 12, 13, 23, 59, tzinfo=VN))

    assert changed is False
    assert dev.used_minutes_today == 42


def test_old_record_without_date_uses_last_seen_day() -> None:
    # Bản ghi tạo trước khi có cột usage_date: suy ngày từ lần agent liên lạc cuối.
    yesterday_night = datetime(2026, 12, 12, 22, 40, tzinfo=VN).astimezone(timezone.utc)
    dev = _fake_device(usage_date="", last_seen_at=yesterday_night)
    changed = roll_over_device_day(dev, datetime(2026, 12, 13, 15, 0, tzinfo=VN))

    assert changed is True
    assert dev.used_minutes_today == 0


def test_old_record_seen_today_is_not_reset() -> None:
    this_morning = datetime(2026, 12, 13, 9, 0, tzinfo=VN).astimezone(timezone.utc)
    dev = _fake_device(usage_date="", last_seen_at=this_morning, used_minutes_today=30)
    changed = roll_over_device_day(dev, datetime(2026, 12, 13, 15, 0, tzinfo=VN))

    assert changed is False
    assert dev.used_minutes_today == 30
    assert dev.usage_date == "2026-12-13"


def test_agent_policy_after_midnight_no_longer_carries_yesterday_usage(
    server_client: TestClient,
    parent_headers: dict[str, str],
    db_manager: DatabaseManager,
) -> None:
    code_res = server_client.post(
        "/api/v1/enrollment/codes",
        headers=parent_headers,
        json={"deviceName": "PC-Rollover", "childName": "An", "childAge": 10},
    ).json()
    paired = server_client.post(
        "/api/v1/enrollment/pair",
        json={
            "code": code_res["code"],
            "deviceFingerprint": "fp-rollover-test-001",
            "deviceName": "PC-Rollover",
        },
    ).json()
    device_id = paired["deviceId"]

    # Giả lập đúng tình huống thật: hôm qua đã dùng hết 120 phút.
    with db_manager.SessionLocal() as db:
        dev = db.get(Device, device_id)
        assert dev is not None
        dev.used_minutes_today = 120
        dev.quota_locked = True
        dev.usage_date = "2000-01-01"
        db.commit()

    policy = server_client.get(
        "/api/v1/agent-sync/policy",
        headers={"Authorization": f"Bearer {paired['accessToken']}"},
    )
    assert policy.status_code == 200
    body = policy.json()
    assert body["usedMinutesToday"] == 0
    assert body.get("quotaLocked") in (False, None)


def test_reset_usage_today_also_clears_pause(
    server_client: TestClient,
    parent_headers: dict[str, str],
    db_manager: DatabaseManager,
) -> None:
    code_res = server_client.post(
        "/api/v1/enrollment/codes",
        headers=parent_headers,
        json={"deviceName": "PC-Reset", "childName": "An", "childAge": 10},
    ).json()
    paired = server_client.post(
        "/api/v1/enrollment/pair",
        json={
            "code": code_res["code"],
            "deviceFingerprint": "fp-reset-test-001",
            "deviceName": "PC-Reset",
        },
    ).json()
    device_id = paired["deviceId"]

    with db_manager.SessionLocal() as db:
        dev = db.get(Device, device_id)
        assert dev is not None
        dev.used_minutes_today = 120
        dev.limit_paused_today = True
        db.commit()

    profile_path = f"/api/v1/devices/{device_id}/age-profile"
    res = server_client.put(
        profile_path,
        headers=parent_headers,
        json={"ageTier": "9-11", "resetUsageToday": True},
    )
    assert res.status_code == 200, res.text

    with db_manager.SessionLocal() as db:
        dev = db.get(Device, device_id)
        assert dev is not None
        assert dev.used_minutes_today == 0
        assert dev.limit_paused_today is False
