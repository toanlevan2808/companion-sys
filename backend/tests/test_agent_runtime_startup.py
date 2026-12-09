from __future__ import annotations

import asyncio
import socket
from pathlib import Path

import httpx
import pytest
import uvicorn

from ogk_agent.config import AgentSettings
from ogk_agent.local_api import create_agent_local_app
from ogk_agent.local_store import AgentLocalStore
from ogk_agent.sync_worker import AgentSyncWorker


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.mark.asyncio
async def test_unpaired_agent_starts_uvicorn_without_starving_event_loop(
    tmp_path: Path,
) -> None:
    port = _free_port()
    settings = AgentSettings(
        OGK_AGENT_HOST="127.0.0.1",
        OGK_AGENT_PORT=port,
        OGK_LOCAL_TOKEN="startup-test-token",
        OGK_AGENT_DB_PATH=str(tmp_path / "agent_startup.db"),
    )
    store = AgentLocalStore(settings.resolved_db_path)
    worker = AgentSyncWorker(store, settings)
    app = create_agent_local_app(settings=settings, store=store, sync_worker=worker)
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    )

    async def _serve_http() -> None:
        try:
            await server.serve()
        finally:
            worker.stop()

    # asyncio.gather() trả về một Future, không phải coroutine, nên phải dùng
    # ensure_future (create_task chỉ nhận coroutine -> TypeError).
    runtime_task = asyncio.ensure_future(
        asyncio.gather(_serve_http(), worker.run_background_loops())
    )
    try:
        async with httpx.AsyncClient(
            base_url=f"http://127.0.0.1:{port}", timeout=2.0
        ) as client:
            health_ok = False
            for _ in range(40):
                try:
                    resp = await client.get("/health")
                    if resp.status_code == 200:
                        health_ok = True
                        break
                except Exception:
                    await asyncio.sleep(0.05)

            assert health_ok is True
            status_resp = await client.get(
                "/api/v1/agent/status",
                headers={"X-OGK-Local-Token": "startup-test-token"},
            )
            assert status_resp.status_code == 200
            assert status_resp.json()["childName"] == "An"
    finally:
        server.should_exit = True
        worker.stop()
        await asyncio.wait_for(runtime_task, timeout=3.0)
        store.close()
