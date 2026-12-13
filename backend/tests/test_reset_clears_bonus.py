"""Lỗi T: 'Đặt lại thời gian đã dùng hôm nay' phải bỏ cả phút cộng thêm.

Thấy trên máy thật: đã duyệt xin thêm giờ, sau đó đặt hạn mức 11 phút + tích
"Đặt lại…", nhưng trang của con hiện tổng 56 phút (11 + 45 phút cộng thêm cũ).
"""
from __future__ import annotations

from fastapi.testclient import TestClient


def _pair_test_device(server_client: TestClient, parent_headers: dict[str, str], suffix: str) -> tuple[str, dict[str, str]]:
    code_res = server_client.post(
        "/api/v1/enrollment/codes",
        headers=parent_headers,
        json={"deviceName": f"PC-{suffix}", "childName": "An", "childAge": 10},
    ).json()
    paired = server_client.post(
        "/api/v1/enrollment/pair",
        json={
            "code": code_res["code"],
            "deviceFingerprint": f"fp-reset-bonus-{suffix}",
            "deviceName": f"PC-{suffix}",
        },
    ).json()
    return paired["deviceId"], {"Authorization": f"Bearer {paired['accessToken']}"}


def test_reset_usage_today_also_clears_bonus_minutes(
    server_client: TestClient,
    parent_headers: dict[str, str],
) -> None:
    device_id, agent_headers = _pair_test_device(server_client, parent_headers, "resetbonus")

    task = server_client.post(
        f"/api/v1/devices/{device_id}/tasks",
        headers=parent_headers,
        json={"title": "Bài tập", "description": "", "rewardMinutes": 15},
    ).json()["tasks"][0]
    server_client.post(
        f"/api/v1/agent-sync/tasks/{task['id']}/complete",
        headers=agent_headers,
        json={"childNote": "xong"},
    )
    snap = server_client.patch(
        f"/api/v1/devices/{device_id}/tasks/{task['id']}/review",
        headers=parent_headers,
        json={"decision": "approved"},
    ).json()
    assert snap["bonusMinutes"] == 15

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
    assert resp.json()["bonusMinutes"] == 0

    policy = server_client.get("/api/v1/agent-sync/policy", headers=agent_headers).json()
    assert policy["bonusMinutes"] == 0
    assert policy["dailyLimitMinutes"] == 11


def test_without_reset_bonus_is_kept(
    server_client: TestClient,
    parent_headers: dict[str, str],
) -> None:
    device_id, agent_headers = _pair_test_device(server_client, parent_headers, "keepbonus")
    task = server_client.post(
        f"/api/v1/devices/{device_id}/tasks",
        headers=parent_headers,
        json={"title": "Bài tập", "description": "", "rewardMinutes": 15},
    ).json()["tasks"][0]
    server_client.post(
        f"/api/v1/agent-sync/tasks/{task['id']}/complete",
        headers=agent_headers,
        json={"childNote": "xong"},
    )
    server_client.patch(
        f"/api/v1/devices/{device_id}/tasks/{task['id']}/review",
        headers=parent_headers,
        json={"decision": "approved"},
    )
    resp = server_client.put(
        f"/api/v1/devices/{device_id}/age-profile",
        headers=parent_headers,
        json={"ageTier": "9-11", "weekdayLimitMinutes": 11, "weekendLimitMinutes": 11},
    )
    assert resp.json()["bonusMinutes"] == 15
