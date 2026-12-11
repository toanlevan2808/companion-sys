"""Lỗi 5 (IPv6), lỗi 8 (thư viện bên thứ ba thừa), Service Recovery.

Lỗi 5: Windows hỏi DNS qua cả IPv4 và IPv6. Trước đây proxy chỉ nghe 127.0.0.1 và chỉ
đổi DNS IPv4 của card mạng -> máy chủ DNS IPv6 do router cấp vẫn trả lời, lọc web bị lách.
"""
from __future__ import annotations

import asyncio
import json
import socket
from pathlib import Path

import pytest

from ogk_agent.dns_proxy import (
    DNS_TYPE_A,
    DnsPolicyConfig,
    LocalDnsProxyServer,
    build_dns_query_packet,
    parse_dns_response_summary,
)

ROOT = Path(__file__).resolve().parents[2]


def _ipv6_loopback_available() -> bool:
    if not socket.has_ipv6:
        return False
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.bind(("::1", 0))
        return True
    except OSError:
        return False


@pytest.mark.skipif(not _ipv6_loopback_available(), reason="máy không có IPv6 loopback")
async def test_dns_proxy_also_filters_over_ipv6_loopback() -> None:
    async def _no_upstream(raw: bytes, qname: str, qtype: int) -> bytes | None:
        return None

    proxy = LocalDnsProxyServer(
        host="127.0.0.1",
        port=0,
        policy_provider=lambda: DnsPolicyConfig(age_tier="9-11"),
        upstream_resolver=_no_upstream,
        listen_ipv6=True,
    )
    await proxy.start()
    try:
        assert proxy.ipv6_listening is True
        assert proxy.get_stats()["ipv6Listening"] is True
        port = int(proxy.bound_port or 0)

        def _ask_over_ipv6() -> dict:
            with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
                s.settimeout(2.0)
                s.sendto(build_dns_query_packet("www.facebook.com", qtype=DNS_TYPE_A), ("::1", port))
                data, _ = s.recvfrom(4096)
            return parse_dns_response_summary(data)

        resp = await asyncio.get_running_loop().run_in_executor(None, _ask_over_ipv6)
        assert resp["rcode"] == 3  # NXDOMAIN: bị chặn cả khi hỏi qua IPv6
    finally:
        await proxy.stop()
    assert proxy.ipv6_listening is False


async def test_ipv6_listener_is_optional_and_off_by_default() -> None:
    proxy = LocalDnsProxyServer(host="127.0.0.1", port=0)
    await proxy.start()
    try:
        assert proxy.ipv6_listening is False
    finally:
        await proxy.stop()


def test_windows_enforcer_sets_both_ipv4_and_ipv6_dns() -> None:
    src = (ROOT / "backend/ogk_agent/system_enforcer.py").read_text(encoding="utf-8")
    assert "@('127.0.0.1', '::1')" in src


def test_frontend_has_no_third_party_ai_or_server_sdk() -> None:
    # Đề bài: "không gửi dữ liệu tới dịch vụ bên thứ ba".
    pkg = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
    deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
    for banned in ("@google/genai", "openai", "@anthropic-ai/sdk", "express", "dotenv"):
        assert banned not in deps, banned
    meta = json.loads((ROOT / "metadata.json").read_text(encoding="utf-8"))
    assert "MAJOR_CAPABILITY_SERVER_SIDE_GEMINI_API" not in meta.get("majorCapabilities", [])


def test_service_recovery_configured_in_installer() -> None:
    script = (ROOT / "backend/scripts/install_child_agent_windows.ps1").read_text(encoding="utf-8")
    assert "sc.exe failure OGKAgentService" in script
    assert "restart/5000" in script


def test_windows_system_services_are_never_blocked_but_lookalikes_are() -> None:
    from ogk_shared.domain_catalog import classify_domain

    for domain in (
        "www.msftconnecttest.com",  # Windows kiểm tra "có Internet không"
        "ctldl.windowsupdate.com",  # Windows Update
        "login.live.com",  # đăng nhập tài khoản Microsoft
        "ocsp.digicert.com",  # kiểm tra chứng chỉ HTTPS
    ):
        result = classify_domain(domain, age_tier="6-8")
        assert result["blocked"] is False, domain
        assert result.get("systemService") is True, domain
    # Tên miền giả mạo đội lốt Microsoft vẫn bị chặn
    assert classify_domain("microsoft.com.evil.example", age_tier="6-8")["blocked"] is True
    assert classify_domain("facebook.com", age_tier="9-11")["blocked"] is True


def test_system_allowlist_keeps_dns_benchmark_passing() -> None:
    from ogk_agent.dns_proxy import DnsPolicyConfig, LocalDnsProxyServer

    for tier in ("6-8", "9-11"):
        proxy = LocalDnsProxyServer(policy_provider=lambda t=tier: DnsPolicyConfig(age_tier=t))
        report = proxy.run_benchmark()
        assert report["blockRatePercent"] >= 95.0
        assert report["eduFalsePositives"] == 0
