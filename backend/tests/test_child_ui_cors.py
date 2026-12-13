"""Lỗi I (phát hiện khi test thật trên Windows, 13/12/2026).

Hiện tượng: chạy 2 máy, trang của con mở từ máy phụ huynh
(http://192.168.1.12:3000) báo "Chưa kết nối được tới OGK-Agent Service",
dù agent đang chạy trên chính máy đó. Nguyên nhân: API cục bộ của agent chỉ cho
phép trang localhost gọi tới (CORS), nên trình duyệt chặn.
"""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from ogk_agent.config import AgentSettings
from ogk_agent.local_api import build_local_cors_origins, create_agent_local_app
from ogk_agent.local_store import AgentLocalStore
from ogk_shared.schemas import OfflineGraceMode

CHILD_UI = "http://192.168.1.12:3000"


def test_child_ui_origin_is_added_to_allowed_origins() -> None:
    origins = build_local_cors_origins(CHILD_UI + "/con")
    assert CHILD_UI in origins
    assert "http://localhost:3000" in origins


def test_bad_child_ui_url_adds_nothing() -> None:
    assert build_local_cors_origins("") == build_local_cors_origins(None)
    assert "javascript:" not in " ".join(build_local_cors_origins("javascript:alert(1)"))


def _client(tmp_path: Path) -> tuple[TestClient, AgentLocalStore]:
    settings = AgentSettings(
        OGK_AGENT_HOST="127.0.0.1",
        OGK_AGENT_PORT=17890,
        OGK_LOCAL_TOKEN="local-test-token-12345",
        OGK_AGENT_SERVER_URL="http://testserver",
        OGK_AGENT_DB_PATH=str(tmp_path / "agent_cache.db"),
        OGK_CHILD_UI_URL=CHILD_UI,
        OFFLINE_GRACE_DAYS=3,
        OFFLINE_GRACE_MODE=OfflineGraceMode.FAIL_OPEN,
    )
    store = AgentLocalStore(settings.resolved_db_path)
    app = create_agent_local_app(settings=settings, store=store)
    return TestClient(app), store


def test_browser_preflight_from_child_ui_is_allowed(tmp_path: Path) -> None:
    client, store = _client(tmp_path)
    try:
        with client:
            res = client.options(
                "/api/v1/agent/status",
                headers={
                    "Origin": CHILD_UI,
                    "Access-Control-Request-Method": "GET",
                    "Access-Control-Request-Headers": "x-ogk-local-token",
                    "Access-Control-Request-Private-Network": "true",
                },
            )
        assert res.status_code == 200, res.text
        assert res.headers.get("access-control-allow-origin") == CHILD_UI
        assert res.headers.get("access-control-allow-private-network") == "true"
    finally:
        store.close()


def test_unknown_site_is_still_refused(tmp_path: Path) -> None:
    client, store = _client(tmp_path)
    try:
        with client:
            res = client.options(
                "/api/v1/agent/status",
                headers={
                    "Origin": "http://evil.example",
                    "Access-Control-Request-Method": "GET",
                    "Access-Control-Request-Private-Network": "true",
                },
            )
        # Trang lạ bị từ chối: không có Access-Control-Allow-Origin thì trình duyệt
        # chặn, dù thư viện có kèm header "private network" hay không.
        assert res.status_code == 400
        assert res.headers.get("access-control-allow-origin") is None
    finally:
        store.close()
