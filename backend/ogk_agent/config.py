from __future__ import annotations

import os
import sys
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from ogk_shared.crypto_utils import (
    build_tls12_ssl_context,
    parse_cert_pins,
    resolve_runtime_key,
    verify_tls_endpoint_pin,
)
from ogk_shared.schemas import OfflineGraceMode


def default_agent_data_dir() -> Path:
    if sys.platform == "win32":
        program_data = Path(os.environ.get("ProgramData", r"C:\ProgramData"))
        candidate = program_data / "OGK-Agent"
        try:
            candidate.mkdir(parents=True, exist_ok=True)
            probe = candidate / ".write_probe"
            probe.touch()
            probe.unlink(missing_ok=True)
            return candidate
        except PermissionError:
            local_app_data = Path(
                os.environ.get(
                    "LOCALAPPDATA", str(Path.home() / "AppData" / "Local")
                )
            )
            fallback = local_app_data / "OGK-Agent"
            fallback.mkdir(parents=True, exist_ok=True)
            return fallback
    return Path.home() / ".local" / "share" / "ogk-agent"


class AgentSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    host: str = Field(default="127.0.0.1", alias="OGK_AGENT_HOST")
    port: int = Field(default=17890, alias="OGK_AGENT_PORT")
    # Token "cấp trẻ": giao diện Máy của Trẻ dùng để xem trạng thái và gửi yêu cầu.
    # Trẻ có thể biết token này, nên nó KHÔNG được mở các thao tác làm yếu luật.
    local_token: str = Field(default="", alias="OGK_LOCAL_TOKEN")
    # Token "cấp quản trị": chỉ phụ huynh/quản trị viên biết, lưu trong tệp chỉ
    # SYSTEM và Administrators đọc được. Cần cho: tắt lọc DNS, xóa dữ liệu cục bộ,
    # ghép đôi lại khi máy đã ghép. Để trống = khóa hẳn các thao tác này qua API.
    admin_token: str = Field(default="", alias="OGK_ADMIN_TOKEN")
    # Chế độ demo phòng lab: bật nút "Mô phỏng kịch bản kiểm thử" và endpoint
    # /agent/demo/simulate. MẶC ĐỊNH TẮT — không bao giờ bật trên máy thật của trẻ.
    demo_mode: bool = Field(default=False, alias="OGK_DEMO_MODE")
    server_url: str = Field(
        default="https://127.0.0.1:8443", alias="OGK_AGENT_SERVER_URL"
    )
    db_path: str = Field(default="", alias="OGK_AGENT_DB_PATH")

    heartbeat_interval_sec: int = Field(
        default=60, alias="OGK_HEARTBEAT_INTERVAL_SEC"
    )
    process_poll_interval_sec: int = Field(
        default=2, alias="OGK_PROCESS_POLL_INTERVAL_SEC"
    )

    offline_grace_days: int = Field(default=3, alias="OFFLINE_GRACE_DAYS")
    offline_grace_mode: OfflineGraceMode = Field(
        default=OfflineGraceMode.FAIL_OPEN,
        alias="OFFLINE_GRACE_MODE",
    )
    retention_days: int = Field(default=90, alias="OGK_RETENTION_DAYS")
    require_visible_indicator: bool = Field(
        default=True, alias="OGK_REQUIRE_VISIBLE_INDICATOR"
    )
    # Biểu tượng khay (Tray UI) — NT1/F5 của đề.
    #   auto    : Windows chạy run-local -> agent tự bật tray; Windows Service -> tray do
    #             Scheduled Task "OGK-Tray" bật; Mac/Linux -> tắt.
    #   spawn | external | off : ép một chế độ cụ thể.
    tray_mode: str = Field(default="auto", alias="OGK_TRAY_MODE")
    tray_startup_timeout_sec: int = Field(
        default=90, alias="OGK_TRAY_STARTUP_TIMEOUT"
    )
    child_ui_url: str = Field(
        default="http://localhost:3000", alias="OGK_CHILD_UI_URL"
    )
    enforce_process_kill: bool = Field(
        default=True, alias="OGK_ENFORCE_PROCESS_KILL"
    )
    native_block_popup: bool = Field(
        default=True, alias="OGK_NATIVE_BLOCK_POPUP"
    )
    system_dns_enforce: bool = Field(
        default=True, alias="OGK_SYSTEM_DNS_ENFORCE"
    )
    block_doh_endpoints: bool = Field(
        default=True, alias="OGK_BLOCK_DOH_ENDPOINTS"
    )
    dns_enabled: bool = Field(default=True, alias="OGK_DNS_ENABLED")
    dns_host: str = Field(default="127.0.0.1", alias="OGK_DNS_HOST")
    dns_port: int = Field(default=53, alias="OGK_DNS_PORT")
    # Lỗi 5: nghe thêm [::1]:53 và đặt DNS IPv6 của card mạng về ::1 để không lách qua IPv6
    dns_listen_ipv6: bool = Field(default=True, alias="OGK_DNS_LISTEN_IPV6")
    upstream_dns: str = Field(default="8.8.8.8", alias="OGK_UPSTREAM_DNS")
    upstream_dns_port: int = Field(default=53, alias="OGK_UPSTREAM_DNS_PORT")
    dns_block_mode: str = Field(default="nxdomain", alias="OGK_DNS_BLOCK_MODE")
    verify_ssl: bool = Field(default=True, alias="OGK_VERIFY_SSL")
    ca_cert_path: str = Field(default="", alias="OGK_CA_CERT_PATH")
    server_cert_sha256: str = Field(default="", alias="OGK_SERVER_CERT_SHA256")

    @property
    def resolved_host(self) -> str:
        # Security invariant: local UI HTTP server MUST bind strictly to loopback
        if self.host not in ("127.0.0.1", "localhost", "::1"):
            return "127.0.0.1"
        return self.host

    @property
    def resolved_dns_host(self) -> str:
        # Security invariant: local DNS proxy MUST bind strictly to 127.0.0.1 (never open resolver)
        if self.dns_host not in ("127.0.0.1", "localhost", "::1"):
            return "127.0.0.1"
        return "127.0.0.1" if self.dns_host == "localhost" else self.dns_host

    @property
    def resolved_db_path(self) -> Path:
        if self.db_path.strip():
            return Path(self.db_path).expanduser().resolve()
        return default_agent_data_dir() / "agent_cache.db"

    @property
    def parsed_cert_pins(self) -> list[str]:
        return parse_cert_pins(self.server_cert_sha256)

    def resolved_local_encryption_key(self) -> bytes:
        return resolve_runtime_key(
            env_var_name="OGK_AGENT_STORAGE_KEY",
            key_file=self.resolved_db_path.parent / ".ogk_agent_key",
            use_dpapi_for_keyfile=True,
        )

    @property
    def httpx_verify(self):
        if not self.verify_ssl:
            return False
        ca_path = (
            str(Path(self.ca_cert_path).expanduser().resolve())
            if self.ca_cert_path.strip()
            else None
        )
        return build_tls12_ssl_context(ca_cert_path=ca_path, verify_ssl=True)

    def build_ws_ssl_context(self):
        ca_path = (
            str(Path(self.ca_cert_path).expanduser().resolve())
            if self.ca_cert_path.strip()
            else None
        )
        return build_tls12_ssl_context(
            ca_cert_path=ca_path,
            verify_ssl=bool(self.verify_ssl),
        )

    def verify_server_pin_if_configured(self) -> None:
        pins = self.parsed_cert_pins
        if not pins:
            return
        from urllib.parse import urlparse

        parsed = urlparse(self.server_url)
        if parsed.scheme.lower() not in ("https", "wss"):
            return
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 443
        ca_path = (
            str(Path(self.ca_cert_path).expanduser().resolve())
            if self.ca_cert_path.strip()
            else None
        )
        verify_tls_endpoint_pin(
            host,
            port,
            pins,
            ca_cert_path=ca_path,
            verify_ssl=bool(self.verify_ssl),
        )


def get_agent_settings() -> AgentSettings:
    return AgentSettings()
