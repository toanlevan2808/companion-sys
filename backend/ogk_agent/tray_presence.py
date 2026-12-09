"""Theo dõi biểu tượng khay (Tray UI) và giữ cho nó luôn chạy.

Yêu cầu của đề:
  * NT1  — biểu tượng khay luôn hiển thị khi agent chạy.
  * F5   — "Sản phẩm không được có chế độ ẩn. Nếu không thể hiển thị biểu tượng,
           agent phải tự dừng."

Cách làm:
  1. Tray gửi nhịp tim (POST /api/v1/agent/tray/heartbeat) mỗi 5 giây.
  2. Lúc khởi động (chế độ run-local), agent chờ tối đa OGK_TRAY_STARTUP_TIMEOUT giây.
     Nếu chưa từng thấy biểu tượng hiển thị, hoặc tray báo không hiện được -> agent
     TỰ DỪNG. (Chế độ Service: chờ tới khi trẻ đăng nhập và tray báo về.)
  3. Sau khi đã chạy, nếu trẻ tắt tray, agent KHÔNG dừng (nếu dừng thì trẻ chỉ cần
     tắt icon là gỡ được luật). Thay vào đó:
       - chế độ "spawn" (chạy run-local trong phiên người dùng): agent bật lại tray sau vài giây;
       - chế độ "external" (Windows Service): Scheduled Task "OGK-Tray" bật lại tray;
     và trạng thái trayConnected=false được báo cho giao diện.
"""

from __future__ import annotations

import asyncio
import logging
import os
import subprocess
import sys
import threading
import time
from typing import Callable

logger = logging.getLogger(__name__)

TRAY_STALE_SECONDS = 15.0


class TrayIndicatorUnavailable(RuntimeError):
    """Không hiển thị được biểu tượng khay -> agent phải tự dừng (đề bài F5)."""


class TrayPresence:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._last_seen: float | None = None
        self._last_visible = False
        self._ever_visible = False
        self._reported_unavailable = False
        self.pid: int | None = None

    def record(self, indicator_visible: bool, pid: int | None = None) -> None:
        with self._lock:
            self._last_seen = self._clock()
            self._last_visible = bool(indicator_visible)
            self.pid = pid
            if indicator_visible:
                self._ever_visible = True
            else:
                self._reported_unavailable = True

    @property
    def ever_visible(self) -> bool:
        with self._lock:
            return self._ever_visible

    @property
    def reported_unavailable(self) -> bool:
        with self._lock:
            return self._reported_unavailable and not self._ever_visible

    def connected(self, stale_after: float = TRAY_STALE_SECONDS) -> bool:
        with self._lock:
            if self._last_seen is None or not self._last_visible:
                return False
            return (self._clock() - self._last_seen) <= stale_after

    def seconds_since_seen(self) -> float | None:
        with self._lock:
            if self._last_seen is None:
                return None
            return max(0.0, self._clock() - self._last_seen)


def resolve_tray_mode(configured: str, *, running_as_service: bool) -> str:
    """auto -> spawn (run-local trên Windows) | external (Windows Service) | off (Mac/Linux)."""
    mode = (configured or "auto").strip().lower()
    if mode in ("spawn", "external", "off"):
        return mode
    if sys.platform != "win32":
        return "off"
    return "external" if running_as_service else "spawn"


async def wait_for_visible_indicator(
    presence: TrayPresence,
    timeout_sec: float | None,
    poll_sec: float = 0.5,
) -> bool:
    """True nếu biểu tượng đã hiện; False nếu quá hạn hoặc tray báo không hiện được.

    timeout_sec=None: chờ không giới hạn (Windows Service khởi động lúc chưa ai đăng
    nhập — chưa có màn hình nào để hiện icon, cũng chưa có ai để "theo dõi lén").
    """
    deadline = None if timeout_sec is None else time.monotonic() + max(0.0, timeout_sec)
    while True:
        if presence.ever_visible:
            return True
        if presence.reported_unavailable:
            return False
        if deadline is not None and time.monotonic() >= deadline:
            return False
        await asyncio.sleep(poll_sec)


def _spawn_tray_process() -> subprocess.Popen:
    exe = sys.executable
    if sys.platform == "win32":
        # pythonw.exe: không bật thêm cửa sổ đen; biểu tượng khay vẫn hiện bình thường
        candidate = os.path.join(os.path.dirname(exe), "pythonw.exe")
        if os.path.exists(candidate):
            exe = candidate
    return subprocess.Popen(
        [exe, "-m", "ogk_agent.tray_app"],
        env=os.environ.copy(),  # mang theo OGK_LOCAL_TOKEN, OGK_AGENT_PORT, OGK_CHILD_UI_URL
    )


async def supervise_tray(
    presence: TrayPresence,
    *,
    mode: str,
    require_visible: bool,
    startup_timeout_sec: float,
    restart_delay_sec: float = 3.0,
    spawn: Callable[[], subprocess.Popen] = _spawn_tray_process,
) -> None:
    """Chạy song song với agent. Ném TrayIndicatorUnavailable nếu không có biểu tượng."""
    if mode == "off":
        logger.info("Tray UI: tắt (OGK_TRAY_MODE=off hoặc không phải Windows).")
        return

    proc: subprocess.Popen | None = None
    if mode == "spawn":
        proc = spawn()
        logger.info("Đã bật biểu tượng khay (pid=%s).", proc.pid)

    if require_visible:
        ok = await wait_for_visible_indicator(
            presence, startup_timeout_sec if mode == "spawn" else None
        )
        if not ok:
            if proc is not None and proc.poll() is None:
                proc.terminate()
            raise TrayIndicatorUnavailable(
                "Tự dừng OGK-Agent: không hiển thị được biểu tượng khay cho trẻ "
                f"trong {int(startup_timeout_sec)} giây (đề bài F5: không có chế độ ẩn)."
            )
        logger.info("Biểu tượng khay đã hiển thị — agent tiếp tục chạy công khai.")

    warned_missing = False
    try:
        while True:
            await asyncio.sleep(1.0)
            if mode == "spawn" and proc is not None and proc.poll() is not None:
                logger.warning(
                    "Biểu tượng khay đã bị tắt (mã thoát %s) — bật lại sau %.0f giây.",
                    proc.returncode,
                    restart_delay_sec,
                )
                await asyncio.sleep(restart_delay_sec)
                proc = spawn()
            if not presence.connected():
                if not warned_missing:
                    logger.warning("Không nhận được nhịp tim từ biểu tượng khay.")
                    warned_missing = True
            else:
                warned_missing = False
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
