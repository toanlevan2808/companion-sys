from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient

from ogk_agent.config import AgentSettings
from ogk_agent.local_store import AgentLocalStore
from ogk_agent.process_monitor import (
    build_agent_ui_projections,
    scan_and_enforce_processes,
)
from ogk_shared.safety_policy import (
    evaluate_web_access,
    is_protected_executable,
    is_protected_web_target,
)
from ogk_shared.schemas import (
    AgeTierId,
    AppRuleSchema,
    PolicyBundleSchema,
    WebCategoryRuleSchema,
    WebPolicy,
    utc_iso,
)


def test_web_filter_never_blocks_school_111_or_emergency_services() -> None:
    blocked_categories = [
        WebCategoryRuleSchema(
            id="web-adult", name="Nội dung người lớn", policy=WebPolicy.BLOCK
        ),
        WebCategoryRuleSchema(
            id="web-edu", name="Giáo dục & học liệu", policy=WebPolicy.BLOCK
        ),
        WebCategoryRuleSchema(
            id="web-social", name="Mạng xã hội", policy=WebPolicy.BLOCK
        ),
    ]

    must_allow_targets = [
        "https://thpt-chu-van-an.edu.vn/portal",
        "https://moet.gov.vn",
        "https://lms.hcm.edu.vn/login",
        "https://tongdai111.vn",
        "111",
        "112",
        "113",
        "114",
        "115",
        "https://moh.gov.vn/cap-cuu",
        "https://bocongan.gov.vn",
    ]
    for target in must_allow_targets:
        assert is_protected_web_target(target) is not None, f"Expected protected: {target}"
        allowed, reason = evaluate_web_access(
            target, blocked_categories, category_id="web-adult"
        )
        assert allowed is True, f"Target {target} must never be blocked"
        assert "ngoại lệ an toàn" in reason.lower()

    # Non-protected target under a blocked category IS blocked
    allowed_other, _ = evaluate_web_access(
        "https://random-gambling-example.com",
        blocked_categories,
        category_id="web-adult",
    )
    assert allowed_other is False


def test_process_monitor_never_blocks_or_terminates_os_emergency_calls() -> None:
    policy = PolicyBundleSchema(
        deviceId="pc-test",
        policyVersion=1,
        childName="An",
        childAge=11,
        deviceName="PC-Test",
        consentDate="01/01/2026",
        ageTier=AgeTierId.AGE_9_11,
        dailyLimitMinutes=120,
        bonusMinutes=0,
        entertainmentRemaining=15,
        limitPausedToday=False,
        lockedByParent=True,
        safeSearchEnabled=True,
        apps=[
            AppRuleSchema(
                id="app-blocked-test",
                name="App bị tắt",
                verification="test",
                category="Game",
                scheduleText="Đã tắt",
                enabled=False,
                iconType="game",
                executableNames=[
                    "puzzle.exe",
                    "dialer.exe",
                    "emergencycall.exe",
                    "phonelink.exe",
                    "lockapp.exe",
                    "winlogon.exe",
                ],
            )
        ],
        webCategories=[
            WebCategoryRuleSchema(
                id="web-school",
                name="Cổng thông tin trường học",
                policy=WebPolicy.BLOCK,
            ),
            WebCategoryRuleSchema(
                id="web-gambling",
                name="Cờ bạc",
                policy=WebPolicy.BLOCK,
            ),
        ],
        updatedAt=utc_iso(),
    )

    assert is_protected_executable("dialer.exe") is True
    assert is_protected_executable("emergencycall.exe") is True
    assert is_protected_executable("lockapp.exe") is True
    assert is_protected_executable("puzzle.exe") is False

    terminated_names: list[str] = []

    def _make_proc(pid: int, name: str):
        def _terminate() -> None:
            terminated_names.append(name)

        return SimpleNamespace(info={"pid": pid, "name": name}, terminate=_terminate)

    fake_procs = [
        _make_proc(101, "dialer.exe"),
        _make_proc(102, "emergencycall.exe"),
        _make_proc(103, "phonelink.exe"),
        _make_proc(104, "lockapp.exe"),
        _make_proc(105, "winlogon.exe"),
        _make_proc(201, "puzzle.exe"),
    ]

    with patch("ogk_agent.process_monitor.psutil.process_iter", return_value=fake_procs):
        report = scan_and_enforce_processes(
            policy, enforce_strict=True, allow_kill=True
        )

    assert report.blocked_detected == ["puzzle.exe"]
    assert terminated_names == ["puzzle.exe"]
    assert report.terminated_pids == [201]

    _, block_reasons = build_agent_ui_projections(policy, fail_open_active=False)
    blocked_targets = {item.targetName for item in block_reasons}
    assert "Cổng thông tin trường học" not in blocked_targets
    assert "Cờ bạc" in blocked_targets


def test_agent_status_reports_emergency_calls_allowed_when_locked(
    agent_local_client: TestClient,
    agent_settings: AgentSettings,
    agent_store: AgentLocalStore,
) -> None:
    agent_store.set_locked_by_parent(True)

    resp = agent_local_client.get(
        "/api/v1/agent/status",
        headers={"X-OGK-Local-Token": agent_settings.local_token},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["serviceStatus"] == "locked"
    assert data["osEmergencyCallsAllowed"] is True
    ids = {item["id"] for item in data["safetyExceptions"]}
    assert {
        "school_portal",
        "child_helpline_111",
        "emergency_services",
        "os_emergency_calls",
    }.issubset(ids)


def test_parent_block_reasons_and_durations_sync_to_agent_ui(
    server_client: TestClient,
    parent_headers: dict[str, str],
) -> None:
    code_res = server_client.post(
        "/api/v1/enrollment/codes",
        headers=parent_headers,
        json={"deviceName": "PC-Reason", "childName": "An", "childAge": 10},
    ).json()
    paired = server_client.post(
        "/api/v1/enrollment/pair",
        json={
            "code": code_res["code"],
            "deviceFingerprint": "fp-reason-test-001",
            "deviceName": "PC-Reason",
        },
    ).json()
    device_id = paired["deviceId"]

    app_resp = server_client.patch(
        f"/api/v1/devices/{device_id}/apps/app-puzzle",
        headers=parent_headers,
        json={
            "enabled": False,
            "reason": "Con hoàn thành bài Toán rồi mới chơi nhé.",
            "durationLabel": "Trong 1 giờ",
            "durationMinutes": 60,
        },
    )
    assert app_resp.status_code == 200
    puzzle = next(a for a in app_resp.json() if a["id"] == "app-puzzle")
    assert puzzle["blockReason"] == "Con hoàn thành bài Toán rồi mới chơi nhé."
    assert puzzle["blockDurationLabel"] == "Trong 1 giờ"
    assert puzzle["blockUntil"] is not None

    web_resp = server_client.patch(
        f"/api/v1/devices/{device_id}/web-categories/web-social",
        headers=parent_headers,
        json={
            "policy": "limit",
            "reason": "Chỉ mở mạng xã hội sau 19:00 cùng bố mẹ.",
        },
    )
    assert web_resp.status_code == 200
    # Server chuẩn hóa id kiểu cũ "web-social" thành id chuẩn "social" (6 nhóm)
    social = next(c for c in web_resp.json() if c["id"] in ("social", "web-social"))
    assert social["reason"] == "Chỉ mở mạng xã hội sau 19:00 cùng bố mẹ."

    policy = PolicyBundleSchema(
        deviceId=device_id,
        policyVersion=3,
        childName="An",
        childAge=10,
        deviceName="PC-Reason",
        consentDate="03/12/2026",
        ageTier=AgeTierId.AGE_9_11,
        dailyLimitMinutes=120,
        bonusMinutes=0,
        entertainmentRemaining=30,
        limitPausedToday=False,
        lockedByParent=False,
        safeSearchEnabled=True,
        apps=[AppRuleSchema.model_validate(puzzle)],
        webCategories=[WebCategoryRuleSchema.model_validate(social)],
        updatedAt=utc_iso(),
    )
    _, reasons = build_agent_ui_projections(policy, fail_open_active=False)
    app_reason = next(r for r in reasons if r.kind == "app")
    web_reason = next(r for r in reasons if r.kind == "web")
    assert app_reason.reason == "Con hoàn thành bài Toán rồi mới chơi nhé."
    assert app_reason.durationLabel == "Trong 1 giờ"
    assert "Mạng xã hội" in web_reason.targetName
    assert web_reason.reason == "Chỉ mở mạng xã hội sau 19:00 cùng bố mẹ."

