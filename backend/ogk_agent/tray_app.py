"""OGK Tray — biểu tượng khay hệ thống chạy trong PHIÊN NGƯỜI DÙNG của trẻ.

Vì sao cần chương trình riêng này (theo đúng sơ đồ mục 2.1–2.2 của đề):
  * OGK-Agent khi cài thành Windows Service chạy dưới SYSTEM ở "session 0" — một
    phiên tách biệt, KHÔNG có màn hình. Từ đó không thể hiện icon, không thể hiện
    thông báo và gọi LockWorkStation() cũng không khóa được màn hình của trẻ.
  * Tray UI chạy dưới quyền của chính tài khoản trẻ, trong phiên đang hiển thị:
      - NT1: biểu tượng khay LUÔN hiển thị + thông báo khi agent khởi động;
      - F1 : khóa máy THẬT bằng LockWorkStation khi hết giờ / ngoài lịch / phụ huynh khóa;
      - F1 : cảnh báo trước 10, 5, 1 phút và báo khoảng ân hạn 60 giây;
      - NT3: nút "Xin thêm giờ";
      - NT4: báo lý do khi một ứng dụng bị chặn.
  * Tray nói chuyện với agent qua HTTP 127.0.0.1:17890 kèm X-OGK-Local-Token
    (đúng ghi chú kỹ thuật của đề) và gửi "nhịp tim" để agent biết icon đang hiện.

Chạy:  python -m ogk_agent.tray_app [--config đường_dẫn.json]
Cấu hình (biến môi trường hoặc file JSON cùng tên khóa):
  OGK_LOCAL_TOKEN, OGK_AGENT_PORT (17890), OGK_CHILD_UI_URL, OGK_TRAY_RELOCK_SECONDS (15)
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from dataclasses import dataclass, field
from typing import Any, Callable

logger = logging.getLogger("ogk_tray")

APP_TITLE = "Người Bạn Đồng Hành"

# Màu icon theo trạng thái (dễ nhìn cho trẻ)
ICON_COLORS: dict[str, tuple[int, int, int]] = {
    "ok": (34, 160, 90),  # xanh lá: đang trong giờ cho phép
    "warn": (235, 150, 20),  # cam: sắp hết giờ
    "locked": (210, 50, 50),  # đỏ: đang khóa
    "paused": (60, 120, 220),  # xanh dương: phụ huynh tạm bỏ giới hạn hôm nay
    "offline": (130, 130, 130),  # xám: không liên lạc được với agent
}

WARNING_MESSAGES: dict[int, str] = {
    10: "Còn 10 phút sử dụng máy hôm nay. Con sắp xếp việc đang làm nhé!",
    5: "Còn 5 phút. Con nhớ lưu bài đang làm nha.",
    1: "Còn 1 phút! Con lưu bài ngay nhé.",
    0: "Đã hết giờ. Con có 60 giây ân hạn để lưu bài trước khi máy khóa.",
}


# ----------------------------------------------------------------------
# 1) Phần LOGIC THUẦN: nhận trạng thái từ agent -> quyết định làm gì.
#    Không phụ thuộc Windows/pystray nên kiểm thử được trên mọi máy.
# ----------------------------------------------------------------------
@dataclass
class TrayDecision:
    icon_state: str
    tooltip: str
    notifications: list[tuple[str, str]] = field(default_factory=list)
    lock_now: bool = False


class TrayController:
    def __init__(self, relock_seconds: float = 15.0) -> None:
        self.relock_seconds = max(3.0, float(relock_seconds))
        self._started_notified = False
        self._last_warning: int | None = None
        self._was_locked = False
        self._last_lock_at: float | None = None
        self._seen_popups: set[str] = set()
        self._was_offline = False
        # NT4 cho web: nhớ lần cuối đã báo cho từng tên miền để không báo dồn dập
        # (trình duyệt hỏi DNS cùng một trang nhiều lần liên tiếp).
        self._seen_dns_events: set[str] = set()
        self._domain_last_notified: dict[str, float] = {}
        self._dns_primed = False
        self.domain_cooldown_seconds = 60.0

    @staticmethod
    def _should_lock(status: dict[str, Any]) -> bool:
        # Lỗi S (phát hiện khi quay demo 13/12/2026): phụ huynh bấm "Khóa ngay" nhưng máy
        # không khóa vì hôm đó đang "Tạm dừng giới hạn" (tray bỏ qua mọi lệnh khóa khi tạm
        # dừng). Agent đã tự bỏ khóa theo quota/lịch khi tạm dừng, nên "locked" lúc này chỉ
        # có thể là lệnh khẩn của phụ huynh → phải khóa.
        return str(status.get("serviceStatus") or "") == "locked"

    def step(self, status: dict[str, Any] | None, now: float) -> TrayDecision:
        notes: list[tuple[str, str]] = []

        if not self._started_notified:
            self._started_notified = True
            notes.append(
                (
                    APP_TITLE,
                    "Người Bạn Đồng Hành đang chạy trên máy này theo thỏa thuận của gia đình. "
                    "Bấm vào biểu tượng ở góc màn hình để xem thời gian còn lại.",
                )
            )

        if status is None:
            if not self._was_offline:
                self._was_offline = True
            return TrayDecision(
                icon_state="offline",
                tooltip=f"{APP_TITLE} — đang kết nối lại với dịch vụ…",
                notifications=notes,
            )
        self._was_offline = False

        # NT4: ứng dụng vừa bị chặn -> báo lý do (mỗi lần chặn chỉ báo 1 lần)
        for popup in status.get("blockedPopups") or []:
            pid = str(popup.get("id") or "")
            if not pid or pid in self._seen_popups:
                continue
            self._seen_popups.add(pid)
            notes.append(
                (
                    f"Đã tạm dừng {popup.get('appName') or 'ứng dụng'}",
                    f"Lý do từ bố mẹ: {popup.get('reason') or 'theo thỏa thuận gia đình'}",
                )
            )

        # NT4 (web): DNS chỉ trả "không tìm thấy" nên trình duyệt trông như lỗi mạng.
        # Khay báo rõ: trang nào bị chặn, thuộc nhóm nào, do luật của bố mẹ.
        notes.extend(self._web_block_notes(status, now))

        # F1: cảnh báo 10 / 5 / 1 phút và ân hạn (mỗi mốc báo 1 lần)
        level = status.get("activeWarningLevel")
        if level is not None:
            level = int(level)
            if level != self._last_warning and level in WARNING_MESSAGES:
                notes.append((APP_TITLE, WARNING_MESSAGES[level]))
        self._last_warning = level

        # F1/F4: khóa máy thật
        locked = self._should_lock(status)
        lock_now = False
        if locked:
            if not self._was_locked:
                lock_now = True
                notes.append(
                    (
                        "Máy đang được khóa",
                        "Máy khóa theo thỏa thuận của gia đình. Nếu cần thêm giờ cho việc học, "
                        "con bấm biểu tượng khay → 'Xin thêm giờ'.",
                    )
                )
            elif (
                self._last_lock_at is None
                or now - self._last_lock_at >= self.relock_seconds
            ):
                # Trẻ đăng nhập lại khi vẫn đang khóa: cho một khoảng ngắn để bấm
                # "Xin thêm giờ" rồi khóa lại.
                lock_now = True
            if lock_now:
                self._last_lock_at = now
        else:
            if self._was_locked:
                notes.append((APP_TITLE, "Máy đã được mở khóa. Chúc con học vui!"))
            self._last_lock_at = None
        self._was_locked = locked

        # Biểu tượng + chú thích khi rê chuột
        remaining_min = int(status.get("remainingMinutesToday") or 0)
        if locked:
            icon_state = "locked"
            tooltip = f"{APP_TITLE} — đang khóa: {status.get('serviceStatusLabel') or 'theo thỏa thuận'}"
        elif status.get("limitPausedToday"):
            icon_state = "paused"
            tooltip = f"{APP_TITLE} — hôm nay không giới hạn thời gian"
        elif level is not None:
            icon_state = "warn"
            tooltip = f"{APP_TITLE} — còn {remaining_min} phút"
        else:
            icon_state = "ok"
            tooltip = f"{APP_TITLE} — còn {remaining_min} phút hôm nay"

        return TrayDecision(
            icon_state=icon_state,
            tooltip=tooltip[:120],  # Windows giới hạn tooltip ~128 ký tự
            notifications=notes,
            lock_now=lock_now,
        )


    @staticmethod
    def _short_domain(domain: str) -> str:
        parts = [p for p in domain.strip(".").lower().split(".") if p]
        if len(parts) >= 3 and parts[-2] in ("com", "edu", "gov", "net", "org") and len(parts[-1]) == 2:
            return ".".join(parts[-3:])  # vd: abc.com.vn
        return ".".join(parts[-2:]) if len(parts) >= 2 else domain

    @classmethod
    def _pick_main_site(cls, evs: list[dict[str, Any]]) -> dict[str, Any]:
        """Trang trẻ vừa gõ: ưu tiên dạng www.<tên>, rồi tên ngắn nhất (ít tầng nhất)."""
        def rank(ev: dict[str, Any]) -> tuple[int, int, int]:
            d = str(ev.get("domain") or "").lower().strip(".")
            return (0 if d.startswith("www.") else 1, d.count("."), len(d))

        return min(evs, key=rank)

    # Nhóm mà trẻ chủ động mở (bị chặn vì luật của bố mẹ) -> luôn giải thích.
    CHILD_FACING_CATEGORIES = frozenset({"social", "games", "entertainment", "inappropriate"})

    @classmethod
    def _looks_like_child_visit(cls, ev: dict[str, Any]) -> bool:
        """Phân biệt trẻ mở trang với truy vấn chạy ngầm.

        - Tên miền thuộc nhóm mạng xã hội / game / giải trí / không phù hợp: trẻ mở -> báo.
        - Tên miền "chưa phân loại": hàng trăm truy vấn nền của Windows và ứng dụng rơi vào
          nhóm này. Chỉ báo khi có dạng www.<tên> — dạng trình duyệt dùng khi trẻ gõ địa chỉ.
        """
        cat = str(ev.get("categoryId") or "")
        if cat in cls.CHILD_FACING_CATEGORIES:
            return True
        domain = str(ev.get("domain") or "").lower()
        return cat == "uncategorized" and domain.startswith("www.")

    def _web_block_notes(self, status: dict[str, Any], now: float) -> list[tuple[str, str]]:
        events = (status.get("dnsStats") or {}).get("recentEvents") or []
        notes: list[tuple[str, str]] = []
        fresh: list[dict[str, Any]] = []
        for ev in events:
            key = f"{ev.get('timestamp')}|{ev.get('domain')}|{ev.get('qtype')}"
            if key in self._seen_dns_events:
                continue
            self._seen_dns_events.add(key)
            fresh.append(ev)
        if len(self._seen_dns_events) > 500:
            self._seen_dns_events = set(list(self._seen_dns_events)[-200:])
        if not self._dns_primed:
            # Lần đầu khay mở: các lần chặn cũ đã xảy ra trước đó -> không báo lại.
            self._dns_primed = True
            return notes
        # Lỗi R (phát hiện khi quay demo 13/12/2026): mở facebook.com thì trình duyệt hỏi DNS
        # hàng loạt tên miền phụ (static.xx.fbcdn.net, edge-chat.facebook.com, …) → góc màn
        # hình hiện nhiều thông báo với tên lạ, rối mắt. Gộp các lần chặn cùng nhóm trong một
        # lượt thành MỘT thông báo, đặt tên theo trang chính trẻ vừa mở; mỗi nhóm tối đa
        # 1 thông báo / 60 giây.
        groups: dict[str, list[dict[str, Any]]] = {}
        order: list[str] = []
        for ev in reversed(fresh):  # recentEvents mới nhất đứng đầu -> xét theo thứ tự thời gian
            if ev.get("action") != "block":
                continue
            if ev.get("categoryId") == "doh" or ev.get("dohBypassDetected"):
                continue  # trình duyệt tự gọi DoH ngầm, không phải trẻ mở trang -> không làm phiền
            if not self._looks_like_child_visit(ev):
                continue  # truy vấn nền của Windows/ứng dụng -> chặn im lặng, không làm phiền trẻ
            cat_key = str(ev.get("categoryId") or ev.get("categoryName") or "")
            if cat_key not in groups:
                groups[cat_key] = []
                order.append(cat_key)
            groups[cat_key].append(ev)

        for cat_key in order:
            evs = groups[cat_key]
            main = self._pick_main_site(evs)
            site = self._short_domain(str(main.get("domain") or ""))
            others = {
                self._short_domain(str(e.get("domain") or "")) for e in evs
            } - {site}
            last_site = self._domain_last_notified.get(site)
            last_cat = self._domain_last_notified.get(f"cat:{cat_key}")
            if last_site is not None and now - last_site < self.domain_cooldown_seconds:
                continue
            if (
                last_cat is not None
                and now - last_cat < self.domain_cooldown_seconds
                and not str(main.get("domain") or "").lower().startswith("www.")
            ):
                continue  # chỉ là tên miền phụ của trang vừa báo -> im lặng
            self._domain_last_notified[site] = now
            self._domain_last_notified[f"cat:{cat_key}"] = now
            extra = f" (và {len(others)} tên miền liên quan)" if others else ""
            notes.append(
                (
                    f"Trang {site} đang bị chặn",
                    f"Lý do: thuộc nhóm “{main.get('categoryName') or 'chưa phân loại'}”{extra} theo luật "
                    "bố mẹ đặt cho máy này — không phải lỗi mạng. Nếu cần cho việc học, con bấm biểu "
                    "tượng khay → 'Hôm nay em đã dùng gì' → 'Xin mở trang'.",
                )
            )
        return notes


# ----------------------------------------------------------------------
# 2) Kết nối tới Local API của agent (chỉ dùng thư viện chuẩn).
# ----------------------------------------------------------------------
class AgentLocalClient:
    def __init__(self, base_url: str, local_token: str, timeout: float = 3.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.local_token = local_token
        self.timeout = timeout

    def _request(self, method: str, path: str, body: dict | None = None) -> Any:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            method=method,
            headers={
                "X-OGK-Local-Token": self.local_token,
                "Content-Type": "application/json",
            },
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            raw = resp.read()
        return json.loads(raw.decode("utf-8")) if raw else None

    def get_status(self) -> dict[str, Any] | None:
        try:
            return self._request("GET", "/api/v1/agent/status")
        except (urllib.error.URLError, OSError, ValueError):
            return None

    def heartbeat(self, indicator_visible: bool) -> bool:
        try:
            self._request(
                "POST",
                "/api/v1/agent/tray/heartbeat",
                {
                    "indicatorVisible": bool(indicator_visible),
                    "pid": os.getpid(),
                    "idleSeconds": user_session_idle_seconds(),
                },
            )
            return True
        except (urllib.error.URLError, OSError, ValueError):
            return False

    def request_extra_time(self, minutes: int = 15) -> bool:
        try:
            self._request(
                "POST",
                "/api/v1/agent/requests",
                {
                    "type": "extra_time",
                    "title": f"Xin thêm {minutes} phút",
                    "reason": "Con gửi từ biểu tượng khay hệ thống.",
                    "minutesDelta": minutes,
                },
            )
            return True
        except (urllib.error.URLError, OSError, ValueError):
            return False


SESSION_LOCKED_IDLE_SECONDS = 86_400


def user_session_idle_seconds() -> int:
    """Số giây trẻ chưa đụng chuột/phím, đo NGAY TRONG phiên của trẻ (lỗi O).

    Màn hình đang khóa → coi như rất lâu để agent dừng đếm ngay (lỗi J).
    """
    if sys.platform != "win32":
        return 0
    try:
        import ctypes

        user32 = ctypes.windll.user32
        desktop = user32.OpenInputDesktop(0, False, 0x0100)  # DESKTOP_SWITCHDESKTOP
        if not desktop:
            return SESSION_LOCKED_IDLE_SECONDS  # đang ở màn hình khóa / đăng nhập
        # Lỗi V: trên Windows 11, OpenInputDesktop vẫn thành công khi máy khóa.
        # SwitchDesktop về màn hình đang nhập thì thất bại khi máy khóa → đó mới là
        # dấu hiệu đáng tin (khi không khóa, lệnh này không đổi gì).
        can_switch = bool(user32.SwitchDesktop(desktop))
        user32.CloseDesktop(desktop)
        if not can_switch:
            return SESSION_LOCKED_IDLE_SECONDS

        class LASTINPUTINFO(ctypes.Structure):
            _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]

        lii = LASTINPUTINFO()
        lii.cbSize = ctypes.sizeof(LASTINPUTINFO)
        if user32.GetLastInputInfo(ctypes.byref(lii)):
            elapsed_ms = (ctypes.windll.kernel32.GetTickCount() - lii.dwTime) & 0xFFFFFFFF
            return max(0, int(elapsed_ms // 1000))
    except Exception:  # noqa: BLE001
        pass
    return 0


def lock_workstation() -> bool:
    """Khóa màn hình Windows thật (giống Win+L). Chỉ có tác dụng trong phiên người dùng."""
    if sys.platform != "win32":
        logger.info("[mô phỏng] LockWorkStation() — chỉ khóa thật trên Windows.")
        return False
    import ctypes

    return bool(ctypes.windll.user32.LockWorkStation())


# ----------------------------------------------------------------------
# 3) Cấu hình
# ----------------------------------------------------------------------
def build_child_ui_link(child_ui_url: str, local_token: str, agent_url: str) -> str:
    """Lỗi Q (phát hiện khi quay demo 13/12/2026): trẻ mở "Hôm nay em đã dùng gì" ở trình
    duyệt mới thì trang báo "Chưa kết nối (HTTP 401)" vì chưa có token cục bộ, phải nhập
    tay. Biểu tượng khay gửi kèm token CẤP TRẺ (chỉ xem trạng thái, xin thêm giờ) và cổng
    agent trong phần "#..." của địa chỉ — phần này không bao giờ gửi lên server; trang
    đọc xong thì xóa khỏi thanh địa chỉ.
    """
    from urllib.parse import urlencode, urlsplit

    port = urlsplit(agent_url).port or 17890
    fragment = urlencode(
        {"ogkMode": "child", "ogkLocalToken": local_token, "ogkAgentPort": str(port)}
    )
    return f"{child_ui_url.split('#', 1)[0]}#{fragment}"


@dataclass
class TrayConfig:
    local_token: str
    agent_url: str
    child_ui_url: str
    relock_seconds: float
    poll_seconds: float = 1.0
    heartbeat_seconds: float = 5.0


def load_tray_config(config_path: str | None = None) -> TrayConfig:
    values: dict[str, Any] = {}
    if config_path:
        with open(config_path, encoding="utf-8-sig") as fh:
            values = json.load(fh)

    def pick(key: str, default: str) -> str:
        return str(os.environ.get(key) or values.get(key) or default)

    port = pick("OGK_AGENT_PORT", "17890")
    return TrayConfig(
        local_token=pick("OGK_LOCAL_TOKEN", ""),
        agent_url=pick("OGK_TRAY_AGENT_URL", f"http://127.0.0.1:{port}"),
        child_ui_url=pick("OGK_CHILD_UI_URL", "http://localhost:3000"),
        relock_seconds=float(pick("OGK_TRAY_RELOCK_SECONDS", "15")),
    )


# ----------------------------------------------------------------------
# 4) Giao diện khay (pystray) — chỉ chạy trên máy có màn hình
# ----------------------------------------------------------------------
def _make_icon_image(state: str):
    from PIL import Image, ImageDraw

    size = 64
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    color = ICON_COLORS.get(state, ICON_COLORS["offline"])
    draw.ellipse((2, 2, size - 2, size - 2), fill=color + (255,))
    # Chữ "B" (Bạn đồng hành) vẽ bằng khối đơn giản để không phụ thuộc font
    w = (255, 255, 255, 255)
    draw.rectangle((22, 16, 28, 48), fill=w)
    draw.rectangle((22, 16, 40, 22), fill=w)
    draw.rectangle((22, 29, 40, 35), fill=w)
    draw.rectangle((22, 42, 42, 48), fill=w)
    draw.rectangle((38, 16, 44, 33), fill=w)
    draw.rectangle((40, 33, 46, 48), fill=w)
    return img


def run_tray(cfg: TrayConfig) -> int:
    client = AgentLocalClient(cfg.agent_url, cfg.local_token)

    try:
        import pystray  # type: ignore[import-not-found]
    except Exception as exc:  # noqa: BLE001
        # F5: không hiện được biểu tượng -> báo agent để agent tự dừng (không chạy ẩn)
        logger.error("Không tải được pystray (%s). Báo agent: không có chỉ báo công khai.", exc)
        client.heartbeat(indicator_visible=False)
        return 2

    controller = TrayController(relock_seconds=cfg.relock_seconds)
    stop = threading.Event()
    last_status: dict[str, Any] = {}

    def _remaining_label(_item=None) -> str:
        if not last_status:
            return "Đang kết nối…"
        if last_status.get("limitPausedToday"):
            return "Hôm nay: không giới hạn"
        return f"Còn lại hôm nay: {int(last_status.get('remainingMinutesToday') or 0)} phút"

    def _open_child_ui(icon, _item) -> None:
        webbrowser.open(build_child_ui_link(cfg.child_ui_url, cfg.local_token, cfg.agent_url))

    def _ask_more_time(icon, _item) -> None:
        ok = client.request_extra_time(15)
        icon.notify(
            "Đã gửi lời xin thêm 15 phút tới bố mẹ." if ok else "Chưa gửi được, con thử lại sau nhé.",
            APP_TITLE,
        )

    def _why_icon(icon, _item) -> None:
        icon.notify(
            "Biểu tượng này cho con biết máy đang có Người Bạn Đồng Hành. "
            "Con xem được mọi luật và nhật ký thay đổi của bố mẹ trong 'Hôm nay em đã dùng gì'.",
            APP_TITLE,
        )

    menu = pystray.Menu(
        pystray.MenuItem(_remaining_label, None, enabled=False),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Hôm nay em đã dùng gì", _open_child_ui, default=True),
        pystray.MenuItem("Xin thêm 15 phút", _ask_more_time),
        pystray.MenuItem("Vì sao có biểu tượng này?", _why_icon),
        # Cố ý KHÔNG có mục "Thoát": sản phẩm không được có chế độ ẩn.
    )
    icon = pystray.Icon("ogk_tray", _make_icon_image("offline"), APP_TITLE, menu)

    def _worker() -> None:
        current_state = "offline"
        last_hb = 0.0
        # Chờ icon thực sự hiện lên rồi mới báo "đang hiển thị"
        for _ in range(50):
            if getattr(icon, "visible", False) or stop.is_set():
                break
            time.sleep(0.1)
        while not stop.is_set():
            now = time.monotonic()
            if now - last_hb >= cfg.heartbeat_seconds:
                client.heartbeat(indicator_visible=bool(getattr(icon, "visible", True)))
                last_hb = now
            status = client.get_status()
            last_status.clear()
            if status:
                last_status.update(status)
            decision = controller.step(status, now)
            if decision.icon_state != current_state:
                icon.icon = _make_icon_image(decision.icon_state)
                current_state = decision.icon_state
            icon.title = decision.tooltip
            for title, message in decision.notifications:
                try:
                    icon.notify(message, title)
                except Exception:  # noqa: BLE001
                    pass
            if decision.lock_now:
                lock_workstation()
            try:
                icon.update_menu()
            except Exception:  # noqa: BLE001
                pass
            stop.wait(cfg.poll_seconds)

    def _setup(ic) -> None:
        ic.visible = True
        threading.Thread(target=_worker, daemon=True).start()

    try:
        icon.run(setup=_setup)
    except Exception as exc:  # noqa: BLE001
        logger.error("Không thể hiển thị biểu tượng khay: %s", exc)
        client.heartbeat(indicator_visible=False)
        return 2
    finally:
        stop.set()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OGK Tray UI (biểu tượng khay cho trẻ)")
    parser.add_argument("--config", help="File JSON chứa OGK_LOCAL_TOKEN, OGK_AGENT_PORT…")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [tray] %(message)s")
    cfg = load_tray_config(args.config)
    if not cfg.local_token:
        logger.error("Thiếu OGK_LOCAL_TOKEN — khay không thể nói chuyện với agent.")
        return 2
    return run_tray(cfg)


if __name__ == "__main__":
    sys.exit(main())
