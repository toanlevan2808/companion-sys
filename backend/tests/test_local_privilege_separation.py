"""Kiểm thử phân quyền 2 cấp của Local API (sửa lỗ hổng "trẻ tự gỡ luật").

Kịch bản tấn công: tài khoản của trẻ biết X-OGK-Local-Token (ví dụ đọc được từ giao diện
trình duyệt) rồi tự gọi các endpoint làm yếu luật. Sau khi sửa:
  - /agent/demo/simulate     → 403 trừ khi OGK_DEMO_MODE=true (phòng lab)
  - /agent/enforcement/restore, /agent/wipe → 403 nếu thiếu X-OGK-Admin-Token
  - /agent/enroll khi máy ĐÃ ghép → 403 nếu thiếu X-OGK-Admin-Token
  - Giao diện của trẻ biết demoMode=false để ẩn khung "Mô phỏng kịch bản kiểm thử"
"""
from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient

from ogk_agent.config import AgentSettings
from ogk_agent.local_api import create_agent_local_app
from ogk_agent.local_store import AgentLocalStore

ADMIN_TOKEN = "admin-test-token-should-stay-secret"


def _settings(base: AgentSettings, **overrides: Any) -> AgentSettings:
    data = base.model_dump(by_alias=True)
    data.update(overrides)
    return AgentSettings(**data)


@pytest.fixture()
def child_headers(agent_settings: AgentSettings) -> dict[str, str]:
    return {"X-OGK-Local-Token": agent_settings.local_token}


@pytest.fixture()
def no_real_dns_restore(monkeypatch: pytest.MonkeyPatch) -> list[bool]:
    """Không cho test đụng vào DNS thật của máy chạy test."""
    calls: list[bool] = []

    def fake_restore(self) -> dict[str, Any]:  # noqa: ANN001
        calls.append(True)
        return {"systemDnsEnforced": False, "isElevated": True}

    monkeypatch.setattr(
        "ogk_agent.local_api.SystemDnsAndDohEnforcer.restore", fake_restore
    )
    return calls


def _client(settings: AgentSettings, store: AgentLocalStore) -> TestClient:
    return TestClient(create_agent_local_app(settings=settings, store=store))


def _mark_paired(store: AgentLocalStore) -> None:
    store.save_credentials(
        device_id="dev-test-0001",
        device_fingerprint="fp-test",
        access_token="access-token-from-server",
        refresh_token="refresh-token-from-server",
    )


def test_status_reports_demo_mode_off_by_default(
    agent_local_client: TestClient, child_headers: dict[str, str]
) -> None:
    resp = agent_local_client.get("/api/v1/agent/status", headers=child_headers)
    assert resp.status_code == 200
    assert resp.json()["demoMode"] is False


def test_child_token_cannot_reset_quota_via_demo_simulate(
    agent_local_client: TestClient, child_headers: dict[str, str]
) -> None:
    resp = agent_local_client.post(
        "/api/v1/agent/demo/simulate",
        json={"action": "set_remaining_seconds", "value": 99999},
        headers=child_headers,
    )
    assert resp.status_code == 403


def test_demo_simulate_works_only_when_demo_mode_enabled(
    agent_settings: AgentSettings,
    agent_store: AgentLocalStore,
    child_headers: dict[str, str],
) -> None:
    with _client(_settings(agent_settings, OGK_DEMO_MODE=True), agent_store) as client:
        status_resp = client.get("/api/v1/agent/status", headers=child_headers)
        assert status_resp.json()["demoMode"] is True
        resp = client.post(
            "/api/v1/agent/demo/simulate",
            json={"action": "set_remaining_seconds", "value": 600},
            headers=child_headers,
        )
        assert resp.status_code == 200


def test_child_token_cannot_disable_dns_filtering(
    agent_settings: AgentSettings,
    agent_store: AgentLocalStore,
    child_headers: dict[str, str],
    no_real_dns_restore: list[bool],
) -> None:
    settings = _settings(agent_settings, OGK_ADMIN_TOKEN=ADMIN_TOKEN)
    with _client(settings, agent_store) as client:
        denied = client.post("/api/v1/agent/enforcement/restore", headers=child_headers)
        assert denied.status_code == 403
        wrong = client.post(
            "/api/v1/agent/enforcement/restore",
            headers={**child_headers, "X-OGK-Admin-Token": "doan-bua"},
        )
        assert wrong.status_code == 403
        assert no_real_dns_restore == []  # chưa hề chạm vào DNS

        allowed = client.post(
            "/api/v1/agent/enforcement/restore",
            headers={**child_headers, "X-OGK-Admin-Token": ADMIN_TOKEN},
        )
        assert allowed.status_code == 200
        assert no_real_dns_restore == [True]


def test_empty_admin_token_locks_admin_actions_completely(
    agent_local_client: TestClient,
    child_headers: dict[str, str],
    no_real_dns_restore: list[bool],
) -> None:
    # OGK_ADMIN_TOKEN để trống: gửi header rỗng cũng không được coi là hợp lệ
    resp = agent_local_client.post(
        "/api/v1/agent/enforcement/restore",
        headers={**child_headers, "X-OGK-Admin-Token": ""},
    )
    assert resp.status_code == 403
    assert no_real_dns_restore == []


def test_child_token_cannot_wipe_local_data(
    agent_settings: AgentSettings,
    agent_store: AgentLocalStore,
    child_headers: dict[str, str],
) -> None:
    settings = _settings(agent_settings, OGK_ADMIN_TOKEN=ADMIN_TOKEN)
    with _client(settings, agent_store) as client:
        assert client.post("/api/v1/agent/wipe", headers=child_headers).status_code == 403
        ok = client.post(
            "/api/v1/agent/wipe",
            headers={**child_headers, "X-OGK-Admin-Token": ADMIN_TOKEN},
        )
        assert ok.status_code == 200


def test_child_token_cannot_repair_device_to_another_server(
    agent_settings: AgentSettings,
    agent_store: AgentLocalStore,
    child_headers: dict[str, str],
) -> None:
    _mark_paired(agent_store)
    settings = _settings(agent_settings, OGK_ADMIN_TOKEN=ADMIN_TOKEN)
    with _client(settings, agent_store) as client:
        resp = client.post(
            "/api/v1/agent/enroll",
            json={"code": "ABCD2345", "serverUrl": "https://may-chu-gia.example:8443"},
            headers=child_headers,
        )
        assert resp.status_code == 403
        # Địa chỉ server KHÔNG bị đổi sang máy chủ giả
        assert settings.server_url == agent_settings.server_url
