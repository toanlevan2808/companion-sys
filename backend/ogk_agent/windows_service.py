from __future__ import annotations

import asyncio
import logging
import os
import signal
import sys
import threading
import traceback
from pathlib import Path

# Lỗi K (phát hiện khi cài Windows Service thật 13/12/2026): Windows bật dịch vụ bằng
# pythonservice.exe, đứng ở C:\Windows\System32 và chỉ thêm thư mục ogk_agent\ vào
# sys.path → không tìm thấy gói "ogk_agent", không đọc được backend\.env. Thêm thư mục
# backend vào sys.path trước mọi lệnh import của dự án.
BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import uvicorn  # noqa: E402

from ogk_agent.event_throttle import BlockedEventThrottle  # noqa: E402
from ogk_agent.config import AgentSettings, get_agent_settings
from ogk_agent.dns_proxy import LocalDnsProxyServer
from ogk_agent.local_api import create_agent_local_app
from ogk_agent.local_store import AgentLocalStore, new_idempotency_key
from ogk_agent.process_monitor import scan_and_enforce_processes  # noqa: F401
from ogk_agent.sync_worker import AgentSyncWorker, build_dns_policy_from_store
from ogk_agent.system_enforcer import SystemDnsAndDohEnforcer
from ogk_agent.tray_presence import (
    TrayIndicatorUnavailable,
    TrayPresence,
    resolve_tray_mode,
    supervise_tray,
)
from ogk_shared.activity_events import extract_second_level_domain
from ogk_shared.schemas import TelemetryEventInput, utc_iso
from ogk_shared.win_asyncio import (
    disable_windows_console_quick_edit,
    enable_windows_vt_console,
    install_windows_proactor_exception_filter,
)

logger = logging.getLogger("ogk_agent.service")

FORBIDDEN_STEALTH_FLAGS = frozenset(
    {"--stealth", "--hidden", "--silent-hide", "--no-indicator", "--hide-tray"}
)


def enforce_anti_stealth_and_privileges(
    settings: AgentSettings,
    *,
    argv: list[str] | None = None,
    indicator_available: bool = True,
) -> None:
    """Anti-abuse & local privilege guard: never allow stealth mode; self-halt if indicator unavailable."""
    args = [a.strip().lower() for a in (argv if argv is not None else sys.argv)]
    for flag in FORBIDDEN_STEALTH_FLAGS:
        if any(a == flag or a.startswith(f"{flag}=") for a in args):
            raise SystemExit(
                f"Từ chối khởi động OGK-Agent: cờ '{flag}' vi phạm chính sách chống lạm dụng (không hỗ trợ chế độ ẩn)."
            )

    if not settings.require_visible_indicator or not indicator_available:
        raise SystemExit(
            "Tự dừng OGK-Agent: không thể hiển thị biểu tượng/chỉ báo công khai cho người dùng."
        )

    data_dir = settings.resolved_db_path.parent
    data_dir.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        try:
            mode = data_dir.stat().st_mode & 0o777
            if mode & 0o022:
                data_dir.chmod(0o700)
        except OSError:
            pass


def _create_dns_proxy(store: AgentLocalStore, settings) -> LocalDnsProxyServer:
    # Lỗi U: mỗi tên miền chỉ ghi 1 sự kiện chặn mỗi phút, tránh làm kẹt hàng đợi.
    blocked_throttle = BlockedEventThrottle(window_sec=60.0)

    def _on_blocked_domain(event: dict) -> None:
        raw_domain = str(event.get("domain") or event.get("categoryId") or "unknown")
        sld = extract_second_level_domain(raw_domain)
        if not blocked_throttle.should_record(sld):
            return
        store.enqueue_event(
            TelemetryEventInput(
                idempotencyKey=new_idempotency_key("dns-blk"),
                eventType="web_blocked",
                occurredAt=str(event.get("timestamp") or utc_iso()),
                subject=sld,
                domainCategory=str(event.get("categoryName") or "Lọc web"),
                details={
                    "categoryId": event.get("categoryId"),
                    "domain": sld,
                    "summary": f"DNS Proxy 127.0.0.1:53 chặn {sld} ({event.get('categoryName')})",
                },
            )
        )

    def _on_domain_query(event: dict) -> None:
        raw_domain = str(event.get("domain") or "unknown")
        sld = extract_second_level_domain(raw_domain)
        store.enqueue_activity_event(
            event_type="domain_query",
            subject=sld,
            duration_sec=0,
            occurred_at=str(event.get("timestamp") or utc_iso()),
        )

    return LocalDnsProxyServer(
        host=settings.resolved_dns_host,
        port=settings.dns_port,
        upstream_host=settings.upstream_dns,
        upstream_port=settings.upstream_dns_port,
        policy_provider=lambda: build_dns_policy_from_store(store, settings),
        on_blocked_domain=_on_blocked_domain,
        on_domain_query=_on_domain_query,
        listen_ipv6=bool(settings.dns_listen_ipv6),
    )


async def _run_agent_runtime() -> None:
    install_windows_proactor_exception_filter()
    settings = get_agent_settings()
    enforce_anti_stealth_and_privileges(settings)
    store = AgentLocalStore(
        settings.resolved_db_path,
        encryption_key=settings.resolved_local_encryption_key(),
    )
    dns_proxy = _create_dns_proxy(store, settings)
    worker = AgentSyncWorker(store, settings, dns_proxy=dns_proxy)
    tray_presence = TrayPresence()
    tray_mode = resolve_tray_mode(settings.tray_mode, running_as_service=False)
    app = create_agent_local_app(
        settings=settings,
        store=store,
        sync_worker=worker,
        dns_proxy=dns_proxy,
        tray_presence=tray_presence,
        tray_mode=tray_mode,
    )

    enforcer = SystemDnsAndDohEnforcer(settings.resolved_db_path.parent)
    if settings.dns_enabled:
        await dns_proxy.start()
        if settings.system_dns_enforce:
            sys_status = enforcer.apply(
                dns_port=dns_proxy.bound_port or settings.dns_port,
                dns_proxy_running=dns_proxy.running,
            )
            dns_proxy.system_enforcement_status = {
                **sys_status,
                "processKillEnabled": bool(settings.enforce_process_kill),
                "nativeBlockPopupEnabled": bool(settings.native_block_popup),
                "blockDohEndpoints": bool(settings.block_doh_endpoints),
            }

    uvicorn_config = uvicorn.Config(
        app,
        host=settings.resolved_host,
        port=settings.port,
        log_level="info",
    )
    server = uvicorn.Server(uvicorn_config)

    async def _serve_http() -> None:
        try:
            await server.serve()
        finally:
            worker.stop()

    try:
        _export_tray_env(settings)
        await asyncio.gather(
            _serve_http(),
            worker.run_background_loops(),
            supervise_tray(
                tray_presence,
                mode=tray_mode,
                require_visible=bool(settings.require_visible_indicator),
                startup_timeout_sec=float(settings.tray_startup_timeout_sec),
            ),
        )
    finally:
        # Đang dọn dẹp: bỏ qua các lần Ctrl+C tiếp theo, nếu không bước trả DNS về
        # như cũ bị cắt ngang và máy trẻ mất mạng (phát hiện khi kiểm thử thật).
        _ignore_further_ctrl_c()
        worker.stop()
        server.should_exit = True
        if dns_proxy.system_enforcement_status.get("systemDnsEnforced"):
            logger.warning("Đang trả DNS của Windows về như cũ — vui lòng đợi vài giây, đừng tắt cửa sổ…")
            enforcer.restore()
            logger.warning("Đã trả DNS về như cũ. Có thể đóng cửa sổ.")
        await dns_proxy.stop()
        store.close()


def setup_service_file_logging() -> Path:
    """Dịch vụ không có cửa sổ: ghi nhật ký vào ProgramData\\OGK-Agent\\service.log."""
    base = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "OGK-Agent"
    try:
        base.mkdir(parents=True, exist_ok=True)
        log_file = base / "service.log"
        handler: logging.Handler = logging.FileHandler(log_file, encoding="utf-8")
    except OSError:
        log_file = BACKEND_DIR / "service.log"
        handler = logging.FileHandler(log_file, encoding="utf-8")
    handler.setFormatter(
        logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    )
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    if not any(
        isinstance(h, logging.FileHandler)
        and getattr(h, "baseFilename", "") == str(log_file)
        for h in root.handlers
    ):
        root.addHandler(handler)
    return log_file


def _ignore_further_ctrl_c() -> None:
    try:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
    except (ValueError, OSError):  # không ở luồng chính (vd. trong Windows Service)
        pass


def _export_tray_env(settings) -> None:
    """Truyền cấu hình cần thiết cho tiến trình tray do agent bật (chế độ spawn)."""
    os.environ.setdefault("OGK_LOCAL_TOKEN", settings.local_token)
    os.environ.setdefault("OGK_AGENT_PORT", str(settings.port))
    os.environ.setdefault("OGK_CHILD_UI_URL", settings.child_ui_url)


def run_foreground() -> None:
    enable_windows_vt_console()
    # Click chuột vào cửa sổ không còn làm agent "đóng băng" (QuickEdit)
    disable_windows_console_quick_edit()
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    try:
        asyncio.run(_run_agent_runtime())
    except KeyboardInterrupt:
        pass
    except TrayIndicatorUnavailable as exc:
        logger.error("%s", exc)
        raise SystemExit(str(exc)) from None


if sys.platform == "win32":
    import servicemanager  # type: ignore[import-not-found]
    import win32event  # type: ignore[import-not-found]
    import win32service  # type: ignore[import-not-found]
    import win32serviceutil  # type: ignore[import-not-found]

    class OgkAgentWindowsService(win32serviceutil.ServiceFramework):
        _svc_name_ = "OGKAgentService"
        _svc_display_name_ = "Nguoi Ban Dong Hanh (OGK-Agent)"
        _svc_description_ = (
            "Dich vu nen chay duoi quyen SYSTEM bao ve chinh sach thoi gian, "
            "loc ung dung/DNS 127.0.0.1:53 va cung cap API cuc bo cho giao dien Tre."
        )

        def __init__(self, args):
            super().__init__(args)
            self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)
            self._loop: asyncio.AbstractEventLoop | None = None
            self._worker: AgentSyncWorker | None = None
            self._dns_proxy: LocalDnsProxyServer | None = None
            self._uvicorn_server: uvicorn.Server | None = None
            self._enforcer: SystemDnsAndDohEnforcer | None = None
            self._dns_restored = False

        def SvcStop(self) -> None:
            # Lỗi P (phát hiện 13/12/2026): Stop-Service xong nhưng DNS của Windows vẫn là
            # 127.0.0.1 → máy mất mạng. Bước trả DNS nằm cuối luồng chạy nền và bị cắt ngang
            # khi tiến trình thoát. Giờ trả DNS NGAY TẠI ĐÂY, trước khi báo "đã dừng".
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, waitHint=60000)
            if self._worker:
                self._worker.stop()
            if self._uvicorn_server:
                self._uvicorn_server.should_exit = True
            self._restore_system_dns_once()
            win32event.SetEvent(self.hWaitStop)

        def _restore_system_dns_once(self) -> None:
            if self._dns_restored or self._enforcer is None:
                return
            try:
                status = (
                    self._dns_proxy.system_enforcement_status if self._dns_proxy else {}
                ) or {}
                if status.get("systemDnsEnforced"):
                    logger.warning("Đang trả DNS của Windows về như cũ trước khi dừng dịch vụ…")
                    self._enforcer.restore()
                    logger.warning("Đã trả DNS về như cũ.")
                self._dns_restored = True
            except Exception:  # noqa: BLE001
                logger.error("Không trả được DNS về như cũ:\n%s", traceback.format_exc())

        def SvcDoRun(self) -> None:
            servicemanager.LogMsg(
                servicemanager.EVENTLOG_INFORMATION_TYPE,
                servicemanager.PYS_SERVICE_STARTED,
                (self._svc_name_, ""),
            )
            self._run_service_loop()

        def _run_service_loop(self) -> None:
            # Đọc đúng backend\.env và ghi nhật ký ra file để biết vì sao dịch vụ dừng.
            os.chdir(BACKEND_DIR)
            log_file = setup_service_file_logging()
            # Dịch vụ không có cửa sổ: thư viện nào lỡ in ra màn hình cũng không được làm sập.
            if sys.stdout is None:
                sys.stdout = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115
            if sys.stderr is None:
                sys.stderr = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115
            logger.info("OGKAgentService khởi động (python=%s, log=%s)", sys.executable, log_file)
            settings = get_agent_settings()
            enforce_anti_stealth_and_privileges(settings)
            store = AgentLocalStore(
                settings.resolved_db_path,
                encryption_key=settings.resolved_local_encryption_key(),
            )
            self._dns_proxy = _create_dns_proxy(store, settings)
            self._worker = AgentSyncWorker(store, settings, dns_proxy=self._dns_proxy)
            tray_presence = TrayPresence()
            # Service chạy ở session 0 (không có màn hình) -> tray do Scheduled Task
            # "OGK-Tray" bật trong phiên của trẻ; service chỉ theo dõi nhịp tim.
            tray_mode = resolve_tray_mode(settings.tray_mode, running_as_service=True)
            app = create_agent_local_app(
                settings=settings,
                store=store,
                sync_worker=self._worker,
                dns_proxy=self._dns_proxy,
                tray_presence=tray_presence,
                tray_mode=tray_mode,
            )
            config = uvicorn.Config(
                app,
                host=settings.resolved_host,
                port=settings.port,
                log_level="info",
                # Lỗi K (3): dịch vụ không có màn hình (sys.stdout = None) nên kiểu nhật ký
                # tô màu mặc định của uvicorn làm sập ngay lúc khởi động
                # ("Unable to configure formatter 'default'"). Dùng nhật ký file ở trên.
                log_config=None,
                access_log=False,
            )
            self._uvicorn_server = uvicorn.Server(config)
            self._uvicorn_server.install_signal_handlers = lambda: None  # type: ignore[method-assign]

            async def _serve_service_http() -> None:
                assert self._uvicorn_server is not None
                assert self._worker is not None
                try:
                    await self._uvicorn_server.serve()
                finally:
                    self._worker.stop()

            async def _service_main() -> None:
                assert self._worker is not None
                enforcer = SystemDnsAndDohEnforcer(settings.resolved_db_path.parent)
                self._enforcer = enforcer
                if settings.dns_enabled and self._dns_proxy is not None:
                    await self._dns_proxy.start()
                    if settings.system_dns_enforce:
                        sys_status = enforcer.apply(
                            dns_port=self._dns_proxy.bound_port or settings.dns_port,
                            dns_proxy_running=self._dns_proxy.running,
                        )
                        self._dns_proxy.system_enforcement_status = {
                            **sys_status,
                            "processKillEnabled": bool(settings.enforce_process_kill),
                            "nativeBlockPopupEnabled": bool(settings.native_block_popup),
                            "blockDohEndpoints": bool(settings.block_doh_endpoints),
                        }
                try:
                    await asyncio.gather(
                        _serve_service_http(),
                        self._worker.run_background_loops(),
                        supervise_tray(
                            tray_presence,
                            mode=tray_mode,
                            require_visible=bool(settings.require_visible_indicator),
                            startup_timeout_sec=float(settings.tray_startup_timeout_sec),
                        ),
                    )
                finally:
                    self._worker.stop()
                    if self._uvicorn_server is not None:
                        self._uvicorn_server.should_exit = True
                    self._restore_system_dns_once()
                    if self._dns_proxy is not None:
                        await self._dns_proxy.stop()

            def _runner() -> None:
                self._loop = asyncio.new_event_loop()
                asyncio.set_event_loop(self._loop)
                install_windows_proactor_exception_filter(self._loop)
                try:
                    self._loop.run_until_complete(_service_main())
                except TrayIndicatorUnavailable as exc:
                    logger.error("%s", exc)
                    servicemanager.LogErrorMsg(str(exc))
                except BaseException:  # noqa: BLE001
                    # Trước đây lỗi ở luồng này bị nuốt mất: dịch vụ "treo" im lặng,
                    # không phục vụ API, không ghi gì. Giờ ghi rõ nguyên nhân rồi tự dừng
                    # để Windows (Service Recovery) khởi động lại.
                    detail = traceback.format_exc()
                    logger.error("OGKAgentService gặp lỗi và sẽ dừng:\n%s", detail)
                    try:
                        servicemanager.LogErrorMsg(f"OGKAgentService lỗi:\n{detail}")
                    except Exception:  # noqa: BLE001
                        pass
                finally:
                    win32event.SetEvent(self.hWaitStop)  # luồng chính hết chờ → dịch vụ dừng
                    logger.info("OGKAgentService đã dừng.")
                    self._loop.close()
                    store.close()

            thread = threading.Thread(target=_runner, daemon=True)
            thread.start()
            win32event.WaitForSingleObject(self.hWaitStop, win32event.INFINITE)
            thread.join(timeout=30.0)


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] == "run-local":
        run_foreground()
        return

    if sys.platform == "win32":
        import win32serviceutil  # type: ignore[import-not-found]

        if len(sys.argv) == 1:
            import servicemanager  # type: ignore[import-not-found]

            servicemanager.Initialize()
            servicemanager.PrepareToHostSingle(OgkAgentWindowsService)
            servicemanager.StartServiceCtrlDispatcher()
        else:
            win32serviceutil.HandleCommandLine(OgkAgentWindowsService)
    else:
        print(
            "Non-Windows environment detected; starting OGK-Agent in foreground mode (127.0.0.1)."
        )
        run_foreground()


if __name__ == "__main__":
    main()
