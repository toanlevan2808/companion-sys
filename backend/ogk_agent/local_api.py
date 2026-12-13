from __future__ import annotations

import hmac
import inspect
import uuid
from contextlib import asynccontextmanager
from typing import Annotated, Any
from urllib.parse import urlsplit

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware

from ogk_agent.config import AgentSettings, get_agent_settings
from ogk_agent.dns_proxy import (
    DNS_TYPE_A,
    DNS_TYPE_AAAA,
    DNS_TYPE_CNAME,
    LocalDnsProxyServer,
    build_dns_query_packet,
    parse_dns_response_summary,
)
from ogk_agent.grace_policy import evaluate_offline_grace
from ogk_agent.local_store import (
    AgentLocalStore,
    compute_effective_daily_limit,
    compute_warning_level,
    is_schedule_slot_allowed,
)
from ogk_agent.process_monitor import (
    build_agent_ui_projections,
    get_os_idle_seconds,
    record_user_idle_report,
)
from ogk_agent.sync_worker import AgentSyncWorker, build_dns_policy_from_store
from ogk_agent.system_enforcer import SystemDnsAndDohEnforcer
from ogk_shared.domain_catalog import (
    AGE_TIER_WEB_DEFAULTS,
    DOMAIN_CLASSIFICATION_TABLE,
    WEB_CATEGORIES_6,
)
from ogk_shared.safety_policy import get_default_safety_exceptions
from ogk_shared.schemas import (
    AcknowledgeConsentBody,
    AgentLocalEnrollRequest,
    AgentReportSyncSchema,
    AgentServiceStatus,
    AgentStatusResponseSchema,
    AgeTierId,
    AppCategory,
    ChildRequestSchema,
    CompleteTaskRewardBody,
    DnsProxyStatsSchema,
    DnsTestRequest,
    OgkStateSnapshotSchema,
    SubmitChildRequestBody,
    TaskRewardSchema,
    TrayHeartbeatBody,
    utc_iso,
    utc_now,
)
from ogk_shared.win_asyncio import install_windows_proactor_exception_filter
from ogk_agent.tray_presence import TrayPresence

AGE_TIER_LABELS: dict[AgeTierId, str] = {
    AgeTierId.AGE_6_8: "Chặt chẽ (6–8 tuổi)",
    AgeTierId.AGE_9_11: "Cân bằng (9–11 tuổi)",
    AgeTierId.AGE_12_14: "Nới dần (12–14 tuổi)",
}


_DEV_UI_ORIGINS = (
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
)


def build_local_cors_origins(child_ui_url: str | None) -> list[str]:
    """Các trang web được phép gọi API cục bộ của agent.

    Lỗi I (phát hiện khi test thật): khi chạy 2 máy, trang của con được mở từ máy
    phụ huynh (OGK_CHILD_UI_URL = http://192.168.1.12:3000), nhưng agent chỉ cho
    phép trang localhost → trình duyệt chặn (CORS), trang con báo "Chưa kết nối".
    Ngoài các địa chỉ dev, cho phép thêm đúng nguồn (scheme://host:port) của
    OGK_CHILD_UI_URL. Token cục bộ vẫn bắt buộc như cũ.
    """
    origins = list(_DEV_UI_ORIGINS)
    raw = (child_ui_url or "").strip()
    if raw:
        parsed = urlsplit(raw)
        if parsed.scheme in ("http", "https") and parsed.netloc:
            origin = f"{parsed.scheme}://{parsed.netloc}"
            if origin not in origins:
                origins.append(origin)
    return origins


def create_agent_local_app(
    settings: AgentSettings | None = None,
    store: AgentLocalStore | None = None,
    sync_worker: AgentSyncWorker | None = None,
    dns_proxy: LocalDnsProxyServer | None = None,
    tray_presence: TrayPresence | None = None,
    tray_mode: str = "off",
) -> FastAPI:
    cfg = settings or get_agent_settings()
    presence = tray_presence or TrayPresence()
    local_store = store or AgentLocalStore(cfg.resolved_db_path)
    proxy = dns_proxy or LocalDnsProxyServer(
        host=cfg.resolved_dns_host,
        port=cfg.dns_port,
        upstream_host=cfg.upstream_dns,
        upstream_port=cfg.upstream_dns_port,
        policy_provider=lambda: build_dns_policy_from_store(local_store, cfg),
    )
    worker = sync_worker or AgentSyncWorker(local_store, cfg, dns_proxy=proxy)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        install_windows_proactor_exception_filter()
        yield

    app = FastAPI(
        title="OGK-Agent Local HTTP API",
        version="1.0.0",
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.store = local_store
    app.state.worker = worker
    app.state.dns_proxy = proxy

    cors_kwargs: dict[str, Any] = {
        "allow_origins": build_local_cors_origins(cfg.child_ui_url),
        "allow_credentials": False,
        "allow_methods": ["*"],
        "allow_headers": ["*"],
    }
    # Bản Starlette mới tự kiểm tra câu hỏi "truy cập mạng cục bộ" của Chrome và
    # trả 400 nếu không được bật; bản cũ không có tham số này (khi đó middleware
    # bên dưới tự thêm header trả lời).
    if "allow_private_network" in inspect.signature(CORSMiddleware.__init__).parameters:
        cors_kwargs["allow_private_network"] = True
    app.add_middleware(CORSMiddleware, **cors_kwargs)

    @app.middleware("http")
    async def allow_private_network_preflight(request: Request, call_next):
        # Trang của con được tải từ máy phụ huynh (http://192.168.x.x:3000) nhưng gọi
        # agent ở 127.0.0.1. Chrome coi đây là "truy cập mạng cục bộ" và hỏi thêm
        # trong preflight; phải trả lời đồng ý thì trình duyệt mới cho gọi.
        response = await call_next(request)
        if (
            request.method == "OPTIONS"
            and request.headers.get("access-control-request-private-network") == "true"
            and request.headers.get("origin") in app.state.cors_origins
        ):
            response.headers["Access-Control-Allow-Private-Network"] = "true"
        return response

    app.state.cors_origins = build_local_cors_origins(cfg.child_ui_url)

    def require_loopback_and_local_token(
        request: Request,
        x_ogk_local_token: Annotated[str | None, Header(alias="X-OGK-Local-Token")] = None,
    ) -> None:
        client_host = request.client.host if request.client else "127.0.0.1"
        if client_host not in ("127.0.0.1", "::1", "testclient"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Chỉ cho phép truy cập từ loopback 127.0.0.1.",
            )

        expected = cfg.local_token.strip()
        if not expected:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="OGK_LOCAL_TOKEN chưa được cấu hình trên OGK-Agent.",
            )
        if not x_ogk_local_token or not hmac.compare_digest(
            x_ogk_local_token.strip(), expected
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Header X-OGK-Local-Token không hợp lệ hoặc bị thiếu.",
            )

    # ------------------------------------------------------------------
    # Phân quyền 2 cấp (sửa lỗ hổng "trẻ tự gỡ luật"):
    #   - X-OGK-Local-Token  : cấp trẻ — xem trạng thái, gửi yêu cầu. Trẻ biết cũng không sao.
    #   - X-OGK-Admin-Token  : cấp phụ huynh — tắt lọc, xóa dữ liệu, ghép đôi lại.
    #   - OGK_DEMO_MODE=true : chỉ trong phòng lab, mở thêm công cụ mô phỏng kiểm thử.
    # ------------------------------------------------------------------
    def _admin_token_valid(token: str | None) -> bool:
        expected = cfg.admin_token.strip()
        if not expected or not token:
            return False
        return hmac.compare_digest(token.strip(), expected)

    def require_admin_token_or_demo(
        x_ogk_admin_token: Annotated[str | None, Header(alias="X-OGK-Admin-Token")] = None,
    ) -> None:
        if cfg.demo_mode or _admin_token_valid(x_ogk_admin_token):
            return
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Thao tác này chỉ dành cho phụ huynh/quản trị viên "
                "(cần header X-OGK-Admin-Token hợp lệ)."
            ),
        )

    def require_demo_mode() -> None:
        if not cfg.demo_mode:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    "Công cụ mô phỏng đã bị tắt (OGK_DEMO_MODE=false). "
                    "Chỉ bật trong phòng lab, không bật trên máy thật của trẻ."
                ),
            )

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "ogk-agent-local",
            "bind": f"{cfg.resolved_host}:{cfg.port}",
        }

    @app.get(
        "/api/v1/agent/status",
        response_model=AgentStatusResponseSchema,
        dependencies=[Depends(require_loopback_and_local_token)],
    )
    def get_agent_status() -> AgentStatusResponseSchema:
        grace = evaluate_offline_grace(local_store, cfg)
        policy = local_store.get_policy()
        state = local_store.get_state_row()
        now = utc_now()
        now_local = now.astimezone()
        effective_daily_limit = compute_effective_daily_limit(policy, now_local)
        used = int(state["used_minutes_today"])
        active_seconds = max(
            used * 60, int(state.get("active_seconds_today") or 0)
        )
        locked_by_parent = bool(state["locked_by_parent"])
        paused = bool(policy.limitPausedToday or grace.fail_open_active)
        quota_locked = bool(state.get("quota_locked")) and not paused
        schedule_allowed = is_schedule_slot_allowed(policy.scheduleMatrix, now_local)
        schedule_locked = (not schedule_allowed) and not paused
        grace_remaining = int(state.get("grace_remaining_seconds") or 0)
        override_idle = state.get("idle_seconds_override")
        idle_seconds = int(
            override_idle if override_idle is not None else get_os_idle_seconds()
        )
        is_idle_paused = idle_seconds > 300 or bool(state.get("is_idle_paused"))
        tamper_count = int(state.get("clock_tamper_count") or 0)
        tamper_msg = state.get("last_tamper_message")

        if locked_by_parent:
            service_status = AgentServiceStatus.LOCKED
            service_label = "Đang khóa máy (Vẫn mở gọi khẩn cấp)"
        elif schedule_locked:
            service_status = AgentServiceStatus.LOCKED
            service_label = "Ngoài khung giờ 7×48 — Đang khóa máy (Vẫn mở gọi khẩn cấp)"
        elif quota_locked:
            service_status = AgentServiceStatus.LOCKED
            service_label = "Hết hạn mức hôm nay — Đang khóa máy (Vẫn mở gọi khẩn cấp)"
        elif grace.fail_open_active:
            service_status = AgentServiceStatus.PAUSED
            service_label = f"Ngoại tuyến > {cfg.offline_grace_days} ngày (nới lỏng)"
        elif policy.limitPausedToday:
            service_status = AgentServiceStatus.PAUSED
            service_label = "Tạm dừng giới hạn"
        elif is_idle_paused:
            service_status = AgentServiceStatus.PAUSED
            service_label = "Tạm dừng đếm (Không thao tác > 5 phút)"
        else:
            service_status = AgentServiceStatus.RUNNING
            service_label = "Công khai"

        remaining = (
            0 if quota_locked else max(0, effective_daily_limit - used)
        )
        remaining_seconds = (
            0
            if quota_locked
            else max(0, effective_daily_limit * 60 - active_seconds)
        )
        active_warning_level = compute_warning_level(
            remaining_seconds,
            grace_remaining,
            quota_locked,
            paused or locked_by_parent or schedule_locked,
        )
        allowed_categories, block_reasons = build_agent_ui_projections(
            policy, fail_open_active=grace.fail_open_active
        )

        weekdays = [
            "Thứ Hai",
            "Thứ Ba",
            "Thứ Tư",
            "Thứ Năm",
            "Thứ Sáu",
            "Thứ Bảy",
            "Chủ Nhật",
        ]
        date_label = f"{weekdays[now_local.weekday()]}, {now_local.strftime('%d/%m/%Y')}"

        report_sync = local_store.get_report_sync()
        default_tier_label = AGE_TIER_LABELS.get(
            policy.ageTier, "Cân bằng (9–11 tuổi)"
        )
        profile_label = (
            f"{policy.activePolicyTitle} ({policy.ageTier.value} tuổi)"
            if getattr(policy, "activePolicyTitle", "").strip()
            else default_tier_label
        )

        return AgentStatusResponseSchema(
            childName=policy.childName,
            childAge=policy.childAge,
            deviceName=policy.deviceName,
            dateLabel=date_label,
            usedMinutesToday=used,
            dailyLimitMinutes=effective_daily_limit,
            remainingMinutesToday=remaining,
            remainingSecondsToday=remaining_seconds,
            entertainmentRemaining=policy.entertainmentRemaining,
            limitPausedToday=policy.limitPausedToday or grace.fail_open_active,
            profileTier=policy.ageTier,
            profileLabel=profile_label,
            serviceStatus=service_status,
            serviceStatusLabel=service_label,
            allowedCategories=allowed_categories,
            blockReasons=block_reasons,
            apps=policy.apps,
            remoteNotice=local_store.get_active_notice(),
            syncedAt=utc_iso(now),
            consentDate=report_sync.consentDate or policy.consentDate,
            consentPending=report_sync.consentPending,
            consentChangeSummary=report_sync.consentChangeSummary
            or policy.consentChangeSummary,
            consentAcknowledgedAt=report_sync.consentAcknowledgedAt
            or policy.consentAcknowledgedAt,
            weeklyUsage=report_sync.weeklyUsage,
            reports=report_sync.reports,
            auditLogs=report_sync.auditLogs,
            policyVersion=policy.policyVersion,
            offlineGraceDays=cfg.offline_grace_days,
            offlineGraceMode=cfg.offline_grace_mode,
            graceExpired=grace.grace_expired,
            bufferedEventCount=local_store.count_unsynced_events(),
            paired=bool(state.get("access_token")),
            demoMode=bool(cfg.demo_mode),
            deviceId=str(state.get("device_id") or policy.deviceId),
            childId=str(state.get("child_id") or getattr(policy, "childId", "") or ""),
            serverUrl=cfg.server_url,
            unsyncedRequestCount=len(local_store.list_unsynced_requests()),
            weekdayLimitMinutes=policy.weekdayLimitMinutes,
            weekendLimitMinutes=policy.weekendLimitMinutes,
            quotaLocked=quota_locked,
            activePolicyBullets=list(policy.activePolicyBullets),
            osEmergencyCallsAllowed=True,
            safetyExceptions=get_default_safety_exceptions(),
            scheduleMatrix=policy.scheduleMatrix,
            scheduleLocked=schedule_locked,
            gracePeriodSeconds=policy.gracePeriodSeconds,
            graceRemainingSeconds=grace_remaining,
            activeWarningLevel=active_warning_level,  # type: ignore[arg-type]
            idleSeconds=idle_seconds,
            isIdlePaused=is_idle_paused,
            clockTamperCount=tamper_count,
            lastClockTamperMessage=tamper_msg,
            categoryBudgets=policy.categoryBudgets,
            activeCategory=state.get("active_category"),
            tasks=policy.tasks,
            blockedPopups=local_store.list_blocked_popups(),
            dnsStats=DnsProxyStatsSchema.model_validate(proxy.get_stats()),
            policySignature=str(getattr(policy, "policySignature", "") or ""),
            signatureValid=bool(state.get("policy_signature_valid", 1)),
            visibleIndicatorActive=bool(cfg.require_visible_indicator),
            trayConnected=presence.connected(),
            trayMode=tray_mode,
        )

    @app.post(
        "/api/v1/agent/tray/heartbeat",
        dependencies=[Depends(require_loopback_and_local_token)],
    )
    def tray_heartbeat(body: TrayHeartbeatBody) -> dict[str, Any]:
        # Nhịp tim từ biểu tượng khay (NT1). Chỉ để agent biết icon có đang hiện;
        # KHÔNG có quyền tắt luật nên trẻ gọi giả cũng không gỡ được gì.
        presence.record(body.indicatorVisible, body.pid)
        if body.idleSeconds is not None:
            record_user_idle_report(body.pid, body.idleSeconds)
        return {"ok": True, "trayConnected": presence.connected()}

    @app.get(
        "/api/v1/agent/state",
        response_model=OgkStateSnapshotSchema,
        dependencies=[Depends(require_loopback_and_local_token)],
    )
    def get_agent_state() -> OgkStateSnapshotSchema:
        grace = evaluate_offline_grace(local_store, cfg)
        policy = local_store.get_policy()
        state = local_store.get_state_row()
        now_local = utc_now().astimezone()
        paused = bool(policy.limitPausedToday or grace.fail_open_active)
        schedule_locked = (
            not is_schedule_slot_allowed(policy.scheduleMatrix, now_local)
        ) and not paused
        eff_limit = compute_effective_daily_limit(policy, now_local)
        used = int(state["used_minutes_today"])
        active_sec = max(used * 60, int(state.get("active_seconds_today") or 0))
        quota_locked = bool(state.get("quota_locked")) and not paused
        grace_remaining = int(state.get("grace_remaining_seconds") or 0)
        rem_sec = 0 if quota_locked else max(0, eff_limit * 60 - active_sec)
        override_idle = state.get("idle_seconds_override")
        idle_seconds = int(
            override_idle if override_idle is not None else get_os_idle_seconds()
        )
        is_idle_paused = idle_seconds > 300 or bool(state.get("is_idle_paused"))
        return OgkStateSnapshotSchema(
            apps=policy.apps,
            webCategories=policy.webCategories,
            safeSearchEnabled=policy.safeSearchEnabled,
            requests=local_store.list_local_requests(),
            selectedAgeTier=policy.ageTier,
            usedMinutesToday=used,
            bonusMinutes=policy.bonusMinutes,
            entertainmentRemaining=policy.entertainmentRemaining,
            limitPausedToday=paused,
            remoteNotice=local_store.get_active_notice(),
            agentOnline=not grace.grace_expired,
            policyVersion=policy.policyVersion,
            offlineGraceDays=cfg.offline_grace_days,
            offlineGraceMode=cfg.offline_grace_mode,
            graceExpired=grace.grace_expired,
            lockedByParent=bool(state["locked_by_parent"]),
            quotaLocked=quota_locked,
            weekdayLimitMinutes=policy.weekdayLimitMinutes,
            weekendLimitMinutes=policy.weekendLimitMinutes,
            activePolicyBullets=list(policy.activePolicyBullets),
            osEmergencyCallsAllowed=True,
            safetyExceptions=get_default_safety_exceptions(),
            scheduleMatrix=policy.scheduleMatrix,
            scheduleLocked=schedule_locked,
            gracePeriodSeconds=policy.gracePeriodSeconds,
            graceRemainingSeconds=grace_remaining,
            activeWarningLevel=compute_warning_level(  # type: ignore[arg-type]
                rem_sec,
                grace_remaining,
                quota_locked,
                paused or bool(state["locked_by_parent"]) or schedule_locked,
            ),
            idleSeconds=idle_seconds,
            isIdlePaused=is_idle_paused,
            clockTamperCount=int(state.get("clock_tamper_count") or 0),
            lastClockTamperMessage=state.get("last_tamper_message"),
            categoryBudgets=policy.categoryBudgets,
            activeCategory=state.get("active_category"),
            tasks=policy.tasks,
            blockedPopups=local_store.list_blocked_popups(),
            dnsStats=DnsProxyStatsSchema.model_validate(proxy.get_stats()),
        )

    @app.post(
        "/api/v1/agent/requests",
        response_model=ChildRequestSchema,
        dependencies=[Depends(require_loopback_and_local_token)],
    )
    async def submit_child_request(
        body: SubmitChildRequestBody,
    ) -> ChildRequestSchema:
        policy = local_store.get_policy()
        state = local_store.get_state_row()
        access_token = str(state.get("access_token") or "")

        local_req = ChildRequestSchema(
            id=f"req-{uuid.uuid4().hex[:10]}",
            type=body.type,
            title=body.title,
            reason=body.reason,
            sender=f"Bé {policy.childName}",
            timestamp="Vừa xong",
            status="pending",
            minutesDelta=body.minutesDelta,
            iconType="stopwatch" if body.type == "extra_time" else "puzzle",
        )

        # Try forwarding immediately to OGK-Server; refresh token if 401; if offline, buffer locally
        if access_token:
            try:
                async with httpx.AsyncClient(
                    base_url=cfg.server_url.rstrip("/"),
                    timeout=5.0,
                    verify=cfg.httpx_verify,
                ) as client:
                    resp = await client.post(
                        "/api/v1/agent-sync/requests",
                        headers={"Authorization": f"Bearer {access_token}"},
                        json=body.model_dump(),
                    )
                    if resp.status_code == 401 and await worker.refresh_tokens(
                        client=client
                    ):
                        refreshed_token = str(
                            local_store.get_state_row().get("access_token") or ""
                        )
                        resp = await client.post(
                            "/api/v1/agent-sync/requests",
                            headers={"Authorization": f"Bearer {refreshed_token}"},
                            json=body.model_dump(),
                        )
                    if resp.status_code in (200, 201):
                        server_req = ChildRequestSchema.model_validate(resp.json())
                        local_store.save_local_request(server_req, synced_to_server=True)
                        return server_req
            except httpx.HTTPError:
                pass

        local_store.save_local_request(local_req, synced_to_server=False)
        return local_req

    @app.post(
        "/api/v1/agent/consent/ack",
        response_model=AgentStatusResponseSchema,
        dependencies=[Depends(require_loopback_and_local_token)],
    )
    async def acknowledge_child_consent(
        body: AcknowledgeConsentBody | None = None,
    ) -> AgentStatusResponseSchema:
        note = body.note if body else None
        local_store.acknowledge_consent_locally(note=note)
        state = local_store.get_state_row()
        access_token = str(state.get("access_token") or "")
        if access_token:
            try:
                async with httpx.AsyncClient(
                    base_url=cfg.server_url.rstrip("/"),
                    timeout=5.0,
                    verify=cfg.httpx_verify,
                ) as client:
                    resp = await client.post(
                        "/api/v1/agent-sync/consent",
                        headers={"Authorization": f"Bearer {access_token}"},
                        json={
                            "policyVersion": int(state.get("policy_version") or 1),
                            "note": note,
                        },
                    )
                    if resp.status_code == 401 and await worker.refresh_tokens(
                        client=client
                    ):
                        refreshed_token = str(
                            local_store.get_state_row().get("access_token") or ""
                        )
                        resp = await client.post(
                            "/api/v1/agent-sync/consent",
                            headers={"Authorization": f"Bearer {refreshed_token}"},
                            json={
                                "policyVersion": int(state.get("policy_version") or 1),
                                "note": note,
                            },
                        )
                    if resp.status_code == 200:
                        synced = AgentReportSyncSchema.model_validate(resp.json())
                        local_store.mark_consent_synced(synced)
            except httpx.HTTPError:
                pass
        return get_agent_status()

    @app.post(
        "/api/v1/agent/notices/{notice_id}/ack",
        dependencies=[Depends(require_loopback_and_local_token)],
    )
    def dismiss_notice(notice_id: str) -> dict[str, str]:
        current = local_store.get_active_notice()
        if current and current.id == notice_id:
            local_store.set_active_notice(None)
        return {"status": "ok", "noticeId": notice_id}

    @app.post(
        "/api/v1/agent/enroll",
        dependencies=[Depends(require_loopback_and_local_token)],
    )
    async def trigger_enrollment(
        payload: AgentLocalEnrollRequest,
        x_ogk_admin_token: Annotated[str | None, Header(alias="X-OGK-Admin-Token")] = None,
    ) -> dict[str, Any]:
        # Lần ghép đầu tiên: phụ huynh ngồi trước máy, dùng token cấp trẻ là đủ.
        # Máy ĐÃ ghép rồi: ghép lại sang server khác = gỡ quản lý → cần token quản trị.
        already_paired = bool(local_store.get_state_row().get("access_token"))
        if already_paired and not (cfg.demo_mode or _admin_token_valid(x_ogk_admin_token)):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    "Máy này đã được ghép đôi. Muốn ghép lại cần header "
                    "X-OGK-Admin-Token của phụ huynh/quản trị viên."
                ),
            )
        code = payload.code.strip().upper()
        if len(code) != 8:
            raise HTTPException(
                status_code=400, detail="Mã ghép đôi phải gồm đúng 8 ký tự."
            )
        if payload.serverUrl and payload.serverUrl.strip():
            cfg.server_url = payload.serverUrl.strip().rstrip("/")
        if payload.allowInsecureTls is not None:
            cfg.verify_ssl = not payload.allowInsecureTls

        try:
            paired = await worker.enroll_with_code(
                code,
                device_name=payload.deviceName,
            )
            return paired.model_dump()
        except httpx.HTTPStatusError as exc:
            detail_msg = f"Ghép đôi thất bại (HTTP {exc.response.status_code})."
            try:
                err_json = exc.response.json()
                if isinstance(err_json, dict) and err_json.get("detail"):
                    detail_msg = str(err_json["detail"])
            except Exception:
                pass
            raise HTTPException(status_code=exc.response.status_code, detail=detail_msg)
        except httpx.HTTPError as exc:
            raise HTTPException(
                status_code=502,
                detail=f"Không thể kết nối tới OGK-Server ({cfg.server_url}): {exc}",
            )

    @app.post(
        "/api/v1/agent/tasks/{task_id}/complete",
        response_model=TaskRewardSchema,
        dependencies=[Depends(require_loopback_and_local_token)],
    )
    async def complete_task_reward(
        task_id: str,
        body: CompleteTaskRewardBody | None = None,
    ) -> TaskRewardSchema:
        child_note = body.childNote if body else None
        local_task = local_store.update_local_task_status(
            task_id, "submitted", child_note
        )
        state = local_store.get_state_row()
        access_token = str(state.get("access_token") or "")
        if access_token:
            from urllib.parse import quote

            encoded_task_id = quote(task_id, safe="")
            try:
                async with httpx.AsyncClient(
                    base_url=cfg.server_url.rstrip("/"),
                    timeout=5.0,
                    verify=cfg.httpx_verify,
                ) as client:
                    resp = await client.post(
                        f"/api/v1/agent-sync/tasks/{encoded_task_id}/complete",
                        headers={"Authorization": f"Bearer {access_token}"},
                        json={"childNote": child_note},
                    )
                    if resp.status_code == 401 and await worker.refresh_tokens(
                        client=client
                    ):
                        refreshed_token = str(
                            local_store.get_state_row().get("access_token") or ""
                        )
                        resp = await client.post(
                            f"/api/v1/agent-sync/tasks/{encoded_task_id}/complete",
                            headers={"Authorization": f"Bearer {refreshed_token}"},
                            json={"childNote": child_note},
                        )
                    if resp.status_code == 200:
                        return TaskRewardSchema.model_validate(resp.json())
            except httpx.HTTPError:
                pass
        if local_task is None:
            raise HTTPException(status_code=404, detail="Không tìm thấy nhiệm vụ.")
        return local_task

    @app.post(
        "/api/v1/agent/demo/simulate",
        dependencies=[
            Depends(require_loopback_and_local_token),
            Depends(require_demo_mode),
        ],
    )
    async def simulate_demo(payload: dict[str, Any]) -> dict[str, Any]:
        action = str(payload.get("action") or "")
        value = payload.get("value")
        category = payload.get("category")
        cat_val: AppCategory | None = (
            category
            if category in ("Học tập", "Trình duyệt", "Giải trí", "Game")
            else None
        )
        res = local_store.simulate_demo_state(
            action, value=value, category=cat_val
        )
        try:
            await worker.send_heartbeat_once()
        except Exception:
            pass
        return {"result": res, "status": get_agent_status().model_dump()}

    @app.post(
        "/api/v1/agent/block-popups/{popup_id}/ack",
        dependencies=[Depends(require_loopback_and_local_token)],
    )
    def ack_blocked_popup(popup_id: str) -> dict[str, Any]:
        updated = local_store.acknowledge_blocked_popup(popup_id)
        return {
            "status": "ok",
            "popupId": popup_id,
            "blockedPopups": [p.model_dump() for p in updated],
        }

    @app.get(
        "/api/v1/agent/dns/status",
        response_model=DnsProxyStatsSchema,
        dependencies=[Depends(require_loopback_and_local_token)],
    )
    def get_agent_dns_status() -> DnsProxyStatsSchema:
        stats = proxy.get_stats()
        if not stats.get("systemEnforcement"):
            enforcer = SystemDnsAndDohEnforcer(cfg.resolved_db_path.parent)
            stats["systemEnforcement"] = {
                **enforcer.get_status(),
                "processKillEnabled": bool(cfg.enforce_process_kill),
                "nativeBlockPopupEnabled": bool(cfg.native_block_popup),
                "blockDohEndpoints": bool(cfg.block_doh_endpoints),
            }
        return DnsProxyStatsSchema.model_validate(stats)

    @app.post(
        "/api/v1/agent/enforcement/apply",
        dependencies=[Depends(require_loopback_and_local_token)],
    )
    def apply_agent_system_enforcement() -> dict[str, Any]:
        enforcer = SystemDnsAndDohEnforcer(cfg.resolved_db_path.parent)
        res = enforcer.apply(
            dns_port=proxy.bound_port or cfg.dns_port,
            dns_proxy_running=proxy.running,
        )
        merged = {
            **res,
            "processKillEnabled": bool(cfg.enforce_process_kill),
            "nativeBlockPopupEnabled": bool(cfg.native_block_popup),
            "blockDohEndpoints": bool(cfg.block_doh_endpoints),
        }
        proxy.system_enforcement_status = merged
        return merged

    @app.post(
        "/api/v1/agent/enforcement/restore",
        dependencies=[
            Depends(require_loopback_and_local_token),
            Depends(require_admin_token_or_demo),
        ],
    )
    def restore_agent_system_enforcement() -> dict[str, Any]:
        enforcer = SystemDnsAndDohEnforcer(cfg.resolved_db_path.parent)
        res = enforcer.restore()
        merged = {
            **res,
            "processKillEnabled": bool(cfg.enforce_process_kill),
            "nativeBlockPopupEnabled": bool(cfg.native_block_popup),
            "blockDohEndpoints": bool(cfg.block_doh_endpoints),
        }
        proxy.system_enforcement_status = merged
        return merged

    @app.post(
        "/api/v1/agent/dns/test",
        dependencies=[Depends(require_loopback_and_local_token)],
    )
    async def test_agent_dns_lookup(body: DnsTestRequest) -> dict[str, Any]:
        qtype_map = {"A": DNS_TYPE_A, "AAAA": DNS_TYPE_AAAA, "CNAME": DNS_TYPE_CNAME}
        qtype_int = qtype_map.get(body.qtype, DNS_TYPE_A)
        decision = proxy.evaluate_domain(body.domain, qtype_int)
        query_wire = build_dns_query_packet(body.domain, qtype=qtype_int)
        resp_wire = await proxy.process_wire_query(query_wire)
        wire_summary = parse_dns_response_summary(resp_wire)
        return {
            **decision,
            "wireResponse": wire_summary,
            "dnsStats": proxy.get_stats(),
        }

    @app.post(
        "/api/v1/agent/dns/benchmark",
        dependencies=[Depends(require_loopback_and_local_token)],
    )
    def benchmark_agent_dns() -> dict[str, Any]:
        return proxy.run_benchmark()

    @app.get(
        "/api/v1/agent/domain-catalog",
        dependencies=[Depends(require_loopback_and_local_token)],
    )
    def get_agent_domain_catalog() -> dict[str, Any]:
        return {
            "totalCount": len(DOMAIN_CLASSIFICATION_TABLE),
            "categories": [
                {
                    "id": spec.id,
                    "name": spec.name,
                    "description": spec.description,
                }
                for spec in WEB_CATEGORIES_6
            ],
            "ageDefaults": AGE_TIER_WEB_DEFAULTS,
            "entries": DOMAIN_CLASSIFICATION_TABLE,
        }

    @app.post(
        "/api/v1/agent/wipe",
        dependencies=[
            Depends(require_loopback_and_local_token),
            Depends(require_admin_token_or_demo),
        ],
    )
    def wipe_agent_local_cache() -> dict[str, Any]:
        stats = local_store.wipe_child_data()
        return {"ok": True, **stats}

    return app


def create_default_local_app() -> FastAPI:
    return create_agent_local_app()
