"""Lỗi Q (phát hiện khi quay demo 13/12/2026): mở trang của con ở trình duyệt mới thì
báo "Chưa kết nối (HTTP 401)" vì chưa có token cục bộ. Biểu tượng khay giờ mở trang kèm
token cấp trẻ trong phần "#" của địa chỉ (không gửi lên server)."""

from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

from ogk_agent.tray_app import build_child_ui_link


def test_link_carries_child_token_in_fragment_only() -> None:
    link = build_child_ui_link(
        "http://192.168.1.12:3000", "ogk-local-dev-token", "http://127.0.0.1:17890"
    )
    parts = urlsplit(link)
    assert parts.scheme == "http" and parts.netloc == "192.168.1.12:3000"
    assert parts.query == ""  # token KHÔNG nằm trong query (phần gửi lên server)
    frag = parse_qs(parts.fragment)
    assert frag["ogkLocalToken"] == ["ogk-local-dev-token"]
    assert frag["ogkAgentPort"] == ["17890"]
    assert frag["ogkMode"] == ["child"]


def test_existing_fragment_is_replaced() -> None:
    link = build_child_ui_link("http://localhost:3000/#cu", "t", "http://127.0.0.1:18000")
    assert link.startswith("http://localhost:3000/#ogkMode=child")
    assert "ogkAgentPort=18000" in link
