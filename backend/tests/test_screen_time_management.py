from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from ogk_agent.config import AgentSettings
from ogk_agent.local_store import AgentLocalStore
from ogk_shared.schemas import (
    AgeTierId,
    PolicyBundleSchema,
    default_category_budgets,
    default_schedule_matrix,
    utc_iso,
)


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
            "deviceFingerprint": f"fp-screen-time-{suffix}",
            "deviceName": f"PC-{suffix}",
        },
    ).json()
    return paired["deviceId"], {"Authorization": f"Bearer {paired['accessToken']}"}


def _make_bundle(
    *,
    device_id: str = "pc-st-local",
    weekday_limit: int = 90,
    weekend_limit: int = 120,
    schedule_matrix: list[list[bool]] | None = None,
    category_budgets: list | None = None,
    grace_seconds: int = 60,
) -> PolicyBundleSchema:
    return PolicyBundleSchema(
        deviceId=device_id,
        policyVersion=1,
        childName="An",
        childAge=10,
        deviceName="PC-Test",
        consentDate="03/12/2026",
        ageTier=AgeTierId.AGE_9_11,
        dailyLimitMinutes=weekday_limit,
        weekdayLimitMinutes=weekday_limit,
        weekendLimitMinutes=weekend_limit,
        bonusMinutes=0,
        entertainmentRemaining=60,
        limitPausedToday=False,
        lockedByParent=False,
        safeSearchEnabled=True,
        scheduleMatrix=schedule_matrix or default_schedule_matrix(True),
        gracePeriodSeconds=grace_seconds,
        categoryBudgets=category_budgets or default_category_budgets(),
        apps=[],
        webCategories=[],
        updatedAt=utc_iso(),
    )


def test_1_daily_quota_weekday_weekend_and_3min_exact_lock(
    agent_store: AgentLocalStore,
) -> None:
    # 3-minute quota configured for both weekday and weekend
    agent_store.save_policy(_make_bundle(weekday_limit=3, weekend_limit=3))

    base_dt = datetime(2026, 12, 3, 10, 0, 0, tzinfo=timezone.utc)
    # 179s -> not yet locked
    res_179 = agent_store.advance_usage_tick(179, now=base_dt, mono_now=1000.0, apply_grace=False)
    assert res_179["quota_locked"] is False
    assert res_179["used_minutes_today"] == 2

    # +1s = 180s (3 minutes) -> locks immediately on time
    res_180 = agent_store.advance_usage_tick(
        1, now=base_dt + timedelta(seconds=1), mono_now=1001.0, apply_grace=False
    )
    assert res_180["quota_locked"] is True
    assert res_180["used_minutes_today"] == 3


def test_2_weekly_7x48_schedule_matrix_locks_outside_allowed_slot(
    server_client: TestClient,
    parent_headers: dict[str, str],
    agent_store: AgentLocalStore,
) -> None:
    device_id, agent_headers = _pair_test_device(server_client, parent_headers, "sched7x48")

    # Build 7x48 matrix blocking current local slot
    now_local = datetime.now().astimezone()
    day_idx = now_local.weekday()
    slot_idx = now_local.hour * 2 + (1 if now_local.minute >= 30 else 0)
    matrix = default_schedule_matrix(True)
    matrix[day_idx][slot_idx] = False

    resp = server_client.put(
        f"/api/v1/devices/{device_id}/schedule-matrix",
        headers=parent_headers,
        json={"scheduleMatrix": matrix, "note": "Khoa khung hien tai"},
    )
    assert resp.status_code == 200
    snap = resp.json()
    assert len(snap["scheduleMatrix"]) == 7
    assert len(snap["scheduleMatrix"][0]) == 48
    assert snap["scheduleMatrix"][day_idx][slot_idx] is False

    # Agent pulls policy and runs a 2-second tick (<= 5s requirement)
    bundle = PolicyBundleSchema.model_validate(
        server_client.get("/api/v1/agent-sync/policy", headers=agent_headers).json()
    )
    agent_store.save_policy(bundle)
    tick_res = agent_store.advance_usage_tick(2, now=now_local.astimezone(timezone.utc), mono_now=200.0)
    assert tick_res["schedule_locked"] is True

    # Opening the slot back unlocks on the very next tick
    matrix[day_idx][slot_idx] = True
    bundle.scheduleMatrix = matrix
    bundle.policyVersion += 1
    agent_store.save_policy(bundle)
    tick_open = agent_store.advance_usage_tick(2, now=now_local.astimezone(timezone.utc), mono_now=202.0)
    assert tick_open["schedule_locked"] is False


def test_3_true_active_usage_excludes_idle_over_5min_and_lock_within_30s_per_hour(
    agent_store: AgentLocalStore,
) -> None:
    agent_store.save_policy(_make_bundle(weekday_limit=120, weekend_limit=120))
    t0 = datetime(2026, 12, 3, 9, 0, 0, tzinfo=timezone.utc)

    # Simulate 3600s of 2-second active ticks (1800 * 2 = 3600s) -> zero drift
    mono = 100.0
    dt = t0
    for _ in range(1800):
        mono += 2.0
        dt += timedelta(seconds=2)
        res = agent_store.advance_usage_tick(2, now=dt, mono_now=mono, idle_seconds=10)

    assert abs(res["active_seconds_today"] - 3600) <= 30
    assert res["used_minutes_today"] == 60

    # Idle > 5 minutes (360s) must NOT increment usage
    res_idle = agent_store.advance_usage_tick(
        120,
        now=dt + timedelta(seconds=120),
        mono_now=mono + 120.0,
        idle_seconds=360,
    )
    assert res_idle["is_idle_paused"] is True
    assert res_idle["active_seconds_today"] == 3600
    assert res_idle["used_minutes_today"] == 60

    # Locked by parent must NOT increment usage
    agent_store.set_locked_by_parent(True)
    res_locked = agent_store.advance_usage_tick(
        120,
        now=dt + timedelta(seconds=240),
        mono_now=mono + 240.0,
        idle_seconds=0,
    )
    assert res_locked["active_seconds_today"] == 3600


def test_4_progressive_warnings_10_5_1_and_60s_grace_period(
    agent_store: AgentLocalStore,
) -> None:
    agent_store.save_policy(_make_bundle(weekday_limit=15, weekend_limit=15, grace_seconds=60))
    t0 = datetime(2026, 12, 3, 14, 0, 0, tzinfo=timezone.utc)

    # Used 5m -> 10m remaining -> warning level 10
    w10 = agent_store.advance_usage_tick(300, now=t0, mono_now=100.0, apply_grace=True)
    assert w10["active_warning_level"] == 10
    assert w10["quota_locked"] is False

    # Used 10m -> 5m remaining -> warning level 5
    w5 = agent_store.advance_usage_tick(
        300, now=t0 + timedelta(seconds=300), mono_now=400.0, apply_grace=True
    )
    assert w5["active_warning_level"] == 5

    # Used 14m -> 1m remaining -> warning level 1
    w1 = agent_store.advance_usage_tick(
        240, now=t0 + timedelta(seconds=540), mono_now=640.0, apply_grace=True
    )
    assert w1["active_warning_level"] == 1

    # Hit 15m -> enters 60s save-work grace period (warning level 0, not yet hard locked)
    g_start = agent_store.advance_usage_tick(
        60, now=t0 + timedelta(seconds=600), mono_now=700.0, apply_grace=True
    )
    assert g_start["grace_remaining_seconds"] == 60
    assert g_start["active_warning_level"] == 0
    assert g_start["quota_locked"] is False

    # Midway through grace (after 25s -> 35s left)
    g_mid = agent_store.advance_usage_tick(
        25, now=t0 + timedelta(seconds=625), mono_now=725.0, apply_grace=True
    )
    assert g_mid["grace_remaining_seconds"] == 35
    assert g_mid["quota_locked"] is False

    # Expire remaining 35s -> hard lock triggers
    g_end = agent_store.advance_usage_tick(
        35, now=t0 + timedelta(seconds=660), mono_now=760.0, apply_grace=True
    )
    assert g_end["grace_remaining_seconds"] == 0
    assert g_end["quota_locked"] is True


def test_5_anti_clock_tampering_rollback_3_hours_preserves_quota_and_logs_event(
    agent_store: AgentLocalStore,
) -> None:
    agent_store.save_policy(_make_bundle(weekday_limit=10, weekend_limit=10))
    t0 = datetime(2026, 12, 3, 16, 0, 0, tzinfo=timezone.utc)

    # Consume 9 minutes cleanly
    r1 = agent_store.advance_usage_tick(540, now=t0, mono_now=500.0, apply_grace=False)
    assert r1["used_minutes_today"] == 9
    assert r1["clock_tampered"] is False

    # User rolls OS wall clock backward by 3 hours (-10800s) while monotonic moves +10s
    t_tampered = t0 - timedelta(hours=3)
    r_tamper = agent_store.advance_usage_tick(
        10, now=t_tampered, mono_now=510.0, apply_grace=False
    )
    assert r_tamper["clock_tampered"] is True
    assert r_tamper["clock_tamper_count"] == 1
    assert r_tamper["active_seconds_today"] == 550  # did NOT reset or decrease!
    assert r_tamper["used_minutes_today"] >= 9

    pending = agent_store.fetch_pending_events(limit=20)
    # fetch_pending_events trả về danh sách cặp (idempotencyKey, sự kiện)
    assert any(ev.eventType == "clock_tamper_detected" for _key, ev in pending)

    # Continuing +50s locks on time despite OS clock staying 3h behind
    r_lock = agent_store.advance_usage_tick(
        50, now=t_tampered + timedelta(seconds=50), mono_now=560.0, apply_grace=False
    )
    assert r_lock["quota_locked"] is True


def test_5b_one_clock_change_is_counted_once_not_every_tick(
    agent_store: AgentLocalStore,
) -> None:
    """Phát hiện khi kiểm thử thật: lùi đồng hồ 1 lần mà bộ đếm nhảy lên 96 (mỗi giây +1)."""
    agent_store.save_policy(_make_bundle(weekday_limit=120, weekend_limit=120))
    t0 = datetime(2026, 12, 3, 16, 0, 0, tzinfo=timezone.utc)  # cùng mốc với test_5
    agent_store.advance_usage_tick(60, now=t0, mono_now=1000.0, apply_grace=False)

    # Trẻ lùi đồng hồ Windows 3 giờ (1 lần), rồi để nguyên như vậy thêm 30 giây
    t_back = t0 - timedelta(hours=3)
    first = agent_store.advance_usage_tick(2, now=t_back, mono_now=1002.0, apply_grace=False)
    assert first["clock_tampered"] is True
    assert first["clock_tamper_count"] == 1
    for i in range(1, 16):
        r = agent_store.advance_usage_tick(
            2, now=t_back + timedelta(seconds=2 * i), mono_now=1002.0 + 2 * i, apply_grace=False
        )
        assert r["clock_tampered"] is False  # đồng hồ vẫn lệch nhưng đã biết -> không đếm lại
    assert r["clock_tamper_count"] == 1
    tamper_events = [
        ev for _k, ev in agent_store.fetch_pending_events(limit=200)
        if ev.eventType == "clock_tamper_detected"
    ]
    assert len(tamper_events) == 1  # phụ huynh chỉ nhận 1 cảnh báo, không bị dội

    # Bật lại "Set time automatically": đồng hồ nhảy về đúng giờ -> đếm thêm đúng 1 lần
    t_fixed = t0 + timedelta(seconds=34)
    back = agent_store.advance_usage_tick(2, now=t_fixed, mono_now=1034.0, apply_grace=False)
    assert back["clock_tampered"] is True
    assert back["clock_tamper_count"] == 2
    after = agent_store.advance_usage_tick(
        2, now=t_fixed + timedelta(seconds=2), mono_now=1036.0, apply_grace=False
    )
    assert after["clock_tampered"] is False
    assert after["clock_tamper_count"] == 2
    # Thời gian dùng máy không bị "ăn gian": vẫn tăng đều theo đồng hồ đơn điệu
    assert after["active_seconds_today"] >= 60 + 2 * 18


def test_6_independent_per_category_budgets_study_unlimited_game_45m(
    agent_store: AgentLocalStore,
) -> None:
    agent_store.save_policy(_make_bundle(weekday_limit=300, weekend_limit=300))
    t0 = datetime(2026, 12, 3, 18, 0, 0, tzinfo=timezone.utc)

    # 30 minutes of "Học tập" (unlimited)
    r_study = agent_store.advance_usage_tick(
        1800, now=t0, mono_now=100.0, active_category="Học tập"
    )
    assert r_study["category_seconds"]["Học tập"] == 1800
    assert r_study["category_seconds"].get("Game", 0) == 0

    # 45 minutes of "Game" (45m limit) -> Game locks, Học tập stays open
    r_game = agent_store.advance_usage_tick(
        2700,
        now=t0 + timedelta(seconds=1800),
        mono_now=1900.0,
        active_category="Game",
    )
    assert r_game["category_seconds"]["Game"] == 2700
    assert r_game["category_seconds"]["Học tập"] == 1800

    policy_after = agent_store.get_policy()
    study_budget = next(b for b in policy_after.categoryBudgets if b.category == "Học tập")
    game_budget = next(b for b in policy_after.categoryBudgets if b.category == "Game")
    assert study_budget.dailyLimitMinutes is None
    assert study_budget.locked is False
    assert game_budget.dailyLimitMinutes == 45
    assert game_budget.locked is True
    assert r_game["quota_locked"] is False  # Global device quota still has room for study


def test_7_task_reward_bonus_hours_flow_unlocks_quota_locked_device(
    server_client: TestClient,
    parent_headers: dict[str, str],
) -> None:
    device_id, agent_headers = _pair_test_device(server_client, parent_headers, "taskreward")

    # Set tight 3-minute weekday/weekend limit and simulate device locking at 3m
    server_client.put(
        f"/api/v1/devices/{device_id}/age-profile",
        headers=parent_headers,
        json={
            "ageTier": "9-11",
            "weekdayLimitMinutes": 3,
            "weekendLimitMinutes": 3,
            "bullets": ["3 phút kiểm thử"],
        },
    )
    server_client.post(
        "/api/v1/agent-sync/heartbeat",
        headers=agent_headers,
        json={
            "deviceId": device_id,
            "status": "locked",
            "usedMinutesToday": 3,
            "activeSecondsToday": 180,
            "entertainmentRemaining": 0,
            "policyVersion": 2,
            "quotaLocked": True,
        },
    )

    # 1. Parent assigns +15m reward task
    created_snap = server_client.post(
        f"/api/v1/devices/{device_id}/tasks",
        headers=parent_headers,
        json={
            "title": "Làm xong 5 bài Toán",
            "description": "Chụp vở cho bố mẹ kiểm tra",
            "rewardMinutes": 15,
        },
    ).json()
    assert len(created_snap["tasks"]) == 1
    task_id = created_snap["tasks"][0]["id"]
    assert created_snap["tasks"][0]["status"] == "assigned"

    # 2. Child marks task done
    complete_resp = server_client.post(
        f"/api/v1/agent-sync/tasks/{task_id}/complete",
        headers=agent_headers,
        json={"childNote": "Con đã làm đủ 5 bài rồi ạ"},
    )
    assert complete_resp.status_code == 200
    assert complete_resp.json()["status"] == "submitted"

    # 3. Parent approves -> adds +15 bonus minutes and unlocks quotaLocked device
    approved_snap = server_client.patch(
        f"/api/v1/devices/{device_id}/tasks/{task_id}/review",
        headers=parent_headers,
        json={"decision": "approved"},
    ).json()
    assert approved_snap["bonusMinutes"] == 15
    assert approved_snap["quotaLocked"] is False
    assert approved_snap["tasks"][0]["status"] == "approved"

    # Verify policy bundle delivered to Agent reflects bonus and unlocked status
    policy_res = server_client.get("/api/v1/agent-sync/policy", headers=agent_headers).json()
    assert policy_res["bonusMinutes"] == 15
    assert policy_res["quotaLocked"] is False
    assert policy_res["dailyLimitMinutes"] == 18
