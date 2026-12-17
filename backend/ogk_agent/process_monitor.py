from __future__ import annotations

import hashlib
import platform
import sys
import uuid
from dataclasses import dataclass, field
import threading
import time
from typing import Any, Callable

import psutil

from ogk_shared.binary_hash import (
    compute_file_sha256,
    is_protected_process,
    match_executable_against_rules,
)
from ogk_shared.safety_policy import (
    is_protected_app_rule,
    is_protected_executable,
    is_protected_web_category,
)
from ogk_shared.schemas import (
    AgentAllowedCategorySchema,
    AgentBlockReasonSchema,
    AppCategory,
    AppRuleSchema,
    PolicyBundleSchema,
    WebPolicy,
)


def compute_device_fingerprint() -> str:
    """Builds a deterministic machine fingerprint from hostname, OS, and MAC address."""
    raw = f"{platform.node()}|{platform.system()}|{platform.machine()}|{uuid.getnode()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


# Khi màn hình đang khóa, coi như máy "không có ai dùng" rất lâu để dừng đếm ngay.
LOCKED_SCREEN_IDLE_SECONDS = 86_400


def is_workstation_locked() -> bool:
    """True khi Windows đang ở màn hình khóa / đăng nhập.

    Lỗi J (phát hiện khi test thật 13/12/2026): trẻ nhấn Win+L khóa máy 3 phút
    nhưng cả 3 phút vẫn bị trừ vào quota, vì agent chỉ biết "bao lâu chưa đụng
    chuột/phím" (phải quá 5 phút mới dừng đếm), không biết máy đang khóa.
    Khi máy khóa, Windows chạy tiến trình LogonUI.exe để vẽ màn hình khóa; cách
    kiểm tra này chạy được cả trong cửa sổ Admin lẫn dưới dạng Windows Service.
    """
    if sys.platform != "win32":
        return False
    try:
        for proc in psutil.process_iter(["name"]):
            name = (proc.info.get("name") or "").lower()
            if name == "logonui.exe":
                return True
    except Exception:
        return False
    return False


# Lỗi O (phát hiện khi chạy dạng Windows Service 13/12/2026): dịch vụ chạy ở session 0,
# GetLastInputInfo ở đó không thấy chuột/phím của trẻ → agent tưởng không ai dùng máy và
# KHÔNG BAO GIỜ trừ quota. Biểu tượng khay (chạy trong phiên của trẻ) báo số giây chưa
# thao tác qua nhịp tim mỗi 5 giây; agent ưu tiên con số này khi còn mới.
USER_IDLE_REPORT_MAX_AGE_SEC = 20.0
_user_idle_reports: dict[int, tuple[float, int]] = {}
_user_idle_lock = threading.Lock()


def record_user_idle_report(pid: int | None, idle_seconds: int, now: float | None = None) -> None:
    ts = time.monotonic() if now is None else now
    with _user_idle_lock:
        _user_idle_reports[int(pid or 0)] = (ts, max(0, int(idle_seconds)))


def reported_user_idle_seconds(now: float | None = None) -> int | None:
    """Số giây chưa thao tác do biểu tượng khay báo (lấy phiên đang dùng nhiều nhất)."""
    ts_now = time.monotonic() if now is None else now
    with _user_idle_lock:
        fresh = [
            idle
            for ts, idle in _user_idle_reports.values()
            if ts_now - ts <= USER_IDLE_REPORT_MAX_AGE_SEC
        ]
        for key in [k for k, (ts, _) in _user_idle_reports.items() if ts_now - ts > 300]:
            _user_idle_reports.pop(key, None)
    return min(fresh) if fresh else None


def clear_user_idle_reports() -> None:
    with _user_idle_lock:
        _user_idle_reports.clear()


def get_os_idle_seconds() -> int:
    """Returns seconds since last keyboard/mouse input on Windows; 0 fallback on Linux/macOS.

    Màn hình đang khóa → trả về LOCKED_SCREEN_IDLE_SECONDS để bộ đếm dừng ngay
    (đề F1: không tính thời gian khi máy khóa).
    """
    if sys.platform != "win32":
        return 0
    # Lỗi V (phát hiện khi chạy dạng Windows Service 17/12/2026): máy đang khóa
    # (LogonUI.exe chạy) nhưng biểu tượng khay vẫn báo "mới thao tác 4-50 giây",
    # và con số đó được ưu tiên → cả thời gian khóa máy vẫn bị trừ. Kiểm tra khóa
    # máy PHẢI đứng trước số liệu khay báo.
    if is_workstation_locked():
        return LOCKED_SCREEN_IDLE_SECONDS
    reported = reported_user_idle_seconds()
    if reported is not None:
        return reported
    try:
        import ctypes

        class LASTINPUTINFO(ctypes.Structure):
            _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]

        lii = LASTINPUTINFO()
        lii.cbSize = ctypes.sizeof(LASTINPUTINFO)
        if ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):
            tick_now = ctypes.windll.kernel32.GetTickCount()
            elapsed_ms = (tick_now - lii.dwTime) & 0xFFFFFFFF
            return max(0, int(elapsed_ms // 1000))
    except Exception:
        pass
    return 0


def detect_active_category(
    policy: PolicyBundleSchema, running_executables: list[str] | None = None
) -> AppCategory | None:
    """Detects active AppCategory from running processes, prioritizing metered categories."""
    running_lower: set[str]
    if running_executables is not None:
        running_lower = {exe.lower() for exe in running_executables}
    else:
        running_lower = set()
        try:
            for proc in psutil.process_iter(["name"]):
                name = (proc.info.get("name") or "").strip().lower()
                if name:
                    running_lower.add(name)
        except Exception:
            return None

    matched_categories: set[AppCategory] = set()
    for app in policy.apps:
        if not app.enabled:
            continue
        for exe in app.executableNames:
            if exe.lower() in running_lower:
                matched_categories.add(app.category)
                break

    for priority in ("Game", "Giải trí", "Trình duyệt", "Học tập"):
        if priority in matched_categories:
            return priority  # type: ignore[return-value]
    return None


@dataclass
class ProcessEnforcementReport:
    running_executables: list[str]
    blocked_detected: list[str]
    terminated_pids: list[int]
    matched_events: list[dict[str, Any]] = field(default_factory=list)


def show_native_block_dialog(
    *,
    app_name: str,
    process_name: str,
    reason: str,
    matched_by: str,
    matched_sha256: str | None = None,
    duration_label: str | None = None,
) -> None:
    """
    Non-silent OS notification dialog when a blocked process is terminated on Windows/macOS/Linux.
    Runs asynchronously on a daemon thread so process monitoring never blocks.
    """
    title = f"Người Bạn Đồng Hành — Đã tạm dừng {app_name}"
    hash_line = (
        f"\nNhận diện SHA-256: {matched_sha256[:16]}... (chống đổi tên tệp)"
        if matched_by == "sha256" and matched_sha256
        else ""
    )
    dur_line = f"\nThời gian áp dụng: {duration_label}" if duration_label else ""
    body = (
        f"Ứng dụng “{app_name}” (tiến trình: {process_name}) vừa được đóng theo thỏa thuận gia đình.\n\n"
        f"Lý do từ bố mẹ: {reason}"
        f"{dur_line}{hash_line}\n\n"
        "Con có thể mở ứng dụng Người Bạn Đồng Hành để gửi lời xin bố mẹ mở nếu cần cho việc học."
    )

    def _display() -> None:
        try:
            if sys.platform == "win32":
                import ctypes

                # MB_OK (0x0) | MB_ICONINFORMATION (0x40) | MB_TOPMOST (0x40000)
                ctypes.windll.user32.MessageBoxW(None, body, title, 0x00040040)
            elif sys.platform == "darwin":
                import subprocess

                escaped_body = body.replace('"', '\\"').replace("\n", "\\n")
                escaped_title = title.replace('"', '\\"')
                subprocess.run(
                    [
                        "osascript",
                        "-e",
                        f'display dialog "{escaped_body}" with title "{escaped_title}" buttons {{"Đã hiểu"}} default button 1',
                    ],
                    timeout=10.0,
                    check=False,
                )
            elif sys.platform.startswith("linux"):
                import os
                import shutil
                import subprocess

                if os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
                    if shutil.which("zenity"):
                        subprocess.run(
                            ["zenity", "--info", "--title", title, "--text", body, "--width=420"],
                            timeout=10.0,
                            check=False,
                        )
                    elif shutil.which("notify-send"):
                        subprocess.run(
                            ["notify-send", "-u", "critical", title, body],
                            timeout=5.0,
                            check=False,
                        )
        except Exception:
            pass

    threading.Thread(target=_display, daemon=True).start()


def scan_and_enforce_processes(
    policy: PolicyBundleSchema,
    *,
    enforce_strict: bool,
    allow_kill: bool = False,
    locked_categories: set[str] | frozenset[str] | None = None,
    device_locked: bool = False,
    process_iter_fn: Callable[[list[str]], Any] | None = None,
) -> ProcessEnforcementReport:
    """
    Inspects running processes using BOTH process name AND computed executable SHA-256 hash.
    Renaming a blocked executable (e.g. `notepad.exe` -> `game.exe`) is still detected via
    binary SHA-256 fingerprint, terminated when `allow_kill=True`, and emits explicit
    non-silent explanation payloads for the Child explanation dialog.
    When `device_locked=True` (quota/schedule/parent lock), all non-study apps are also enforced.
    """
    locked_cats = set(locked_categories or set())
    for b in getattr(policy, "categoryBudgets", []) or []:
        if b.locked:
            locked_cats.add(b.category)
    if device_locked:
        locked_cats.update({"Trình duyệt", "Giải trí", "Game"})

    running: list[str] = []
    blocked_detected: list[str] = []
    terminated_pids: list[int] = []
    matched_events: list[dict[str, Any]] = []

    iterator = process_iter_fn or psutil.process_iter
    try:
        for proc in iterator(["pid", "name", "exe"]):
            info = getattr(proc, "info", {}) or {}
            pid_val = info.get("pid")
            name = (info.get("name") or "").strip()
            exe_path = (info.get("exe") or "").strip() or None
            if not name:
                continue
            running.append(name)
            if is_protected_process(name) or is_protected_executable(name):
                continue
            if not enforce_strict:
                continue

            exe_sha = compute_file_sha256(exe_path) if exe_path else None
            match = match_executable_against_rules(
                process_name=name,
                executable_path=exe_path,
                sha256_hex=exe_sha,
                app_rules=list(policy.apps),
                locked_categories=locked_cats,
            )
            if match is None:
                continue

            blocked_detected.append(name)
            was_terminated = False
            if allow_kill:
                try:
                    proc.terminate()
                    try:
                        proc.wait(timeout=0.15)
                    except Exception:
                        pass
                    if hasattr(proc, "is_running") and proc.is_running():
                        proc.kill()
                    was_terminated = True
                    if pid_val is not None:
                        terminated_pids.append(int(pid_val))
                except Exception:
                    pass

            matched_events.append(
                {
                    "appId": match.rule_id,
                    "appName": match.rule_name,
                    "category": match.category,
                    "processName": name,
                    "executablePath": exe_path,
                    "matchedBy": match.matched_by,
                    "matchedSha256": match.matched_sha256,
                    "pid": int(pid_val) if pid_val is not None else None,
                    "reason": match.reason,
                    "durationLabel": match.duration_label,
                    "terminated": was_terminated,
                }
            )
    except Exception:
        pass

    return ProcessEnforcementReport(
        running_executables=sorted(set(running))[:50],
        blocked_detected=blocked_detected,
        terminated_pids=terminated_pids,
        matched_events=matched_events,
    )


def build_agent_ui_projections(
    policy: PolicyBundleSchema,
    *,
    fail_open_active: bool,
) -> tuple[list[AgentAllowedCategorySchema], list[AgentBlockReasonSchema]]:
    """Generates allowedCategories and blockReasons matching ChildAgent.tsx."""
    math_app = next((a for a in policy.apps if a.id == "app-math"), None)
    game_app = next((a for a in policy.apps if a.id == "app-puzzle"), None)
    budgets = {b.category: b for b in getattr(policy, "categoryBudgets", []) or []}

    if fail_open_active:
        allowed = [
            AgentAllowedCategorySchema(
                id="cat-edu",
                name="Phần mềm học tập",
                subtitle="Nới lỏng ngoại tuyến (quá 3 ngày mất kết nối)",
                statusLabel="Đang mở",
                statusTone="open",
                iconType="math",
            ),
            AgentAllowedCategorySchema(
                id="cat-entertainment",
                name="Giải trí",
                subtitle="Tạm nới lỏng kiểm soát ngoại tuyến",
                statusLabel="Đang mở",
                statusTone="open",
                iconType="video",
            ),
            AgentAllowedCategorySchema(
                id="cat-game",
                name="Game",
                subtitle="Đang nới lỏng theo chính sách fail-open",
                statusLabel="Tạm mở",
                statusTone="warning",
                iconType="game",
            ),
        ]
        return allowed, []

    edu_budget = budgets.get("Học tập")
    ent_budget = budgets.get("Giải trí")
    game_budget = budgets.get("Game")

    edu_sub = (
        "Không giới hạn thời gian"
        if (edu_budget is None or edu_budget.dailyLimitMinutes is None)
        else f"Đã dùng {edu_budget.usedMinutesToday}/{edu_budget.dailyLimitMinutes} phút"
    )
    edu_open = (math_app is None or math_app.enabled) and not (edu_budget and edu_budget.locked)

    ent_rem = (
        max(0, ent_budget.dailyLimitMinutes - ent_budget.usedMinutesToday)
        if (ent_budget and ent_budget.dailyLimitMinutes is not None)
        else policy.entertainmentRemaining
    )
    ent_locked = bool(ent_budget and ent_budget.locked) and not policy.limitPausedToday

    game_rem = (
        max(0, game_budget.dailyLimitMinutes - game_budget.usedMinutesToday)
        if (game_budget and game_budget.dailyLimitMinutes is not None)
        else None
    )
    game_locked = bool(game_budget and game_budget.locked) and not policy.limitPausedToday

    allowed = [
        AgentAllowedCategorySchema(
            id="cat-edu",
            name="Phần mềm học tập",
            subtitle=edu_sub,
            statusLabel="Không giới hạn"
            if (edu_open and (edu_budget is None or edu_budget.dailyLimitMinutes is None))
            else "Đang mở"
            if edu_open
            else "Đang đóng",
            statusTone="open" if edu_open else "closed",
            iconType="math",
        ),
        AgentAllowedCategorySchema(
            id="cat-entertainment",
            name="Giải trí",
            subtitle=(
                "Tạm dừng giới hạn hôm nay"
                if policy.limitPausedToday
                else "Không giới hạn hôm nay"
                if (ent_budget and ent_budget.dailyLimitMinutes is None)
                else f"Đã dùng {ent_budget.usedMinutesToday}/{ent_budget.dailyLimitMinutes} phút"
                if ent_budget and ent_budget.dailyLimitMinutes is not None
                else f"Còn {ent_rem} phút hôm nay"
            ),
            statusLabel=(
                "Đang mở"
                if policy.limitPausedToday
                else "Hết ngân sách"
                if ent_locked
                else "Sắp hết"
                if ent_rem <= 15
                else "Đang mở"
            ),
            statusTone=(
                "open"
                if policy.limitPausedToday
                else "closed"
                if ent_locked
                else "warning"
                if ent_rem <= 15
                else "open"
            ),
            iconType="video",
        ),
        AgentAllowedCategorySchema(
            id="cat-game",
            name="Game",
            subtitle=(
                f"Đã dùng {game_budget.usedMinutesToday}/{game_budget.dailyLimitMinutes} phút hôm nay"
                if game_budget and game_budget.dailyLimitMinutes is not None
                else (game_app.scheduleText if game_app else "Không giới hạn")
            ),
            statusLabel=(
                "Hết ngân sách"
                if game_locked
                else "Đang đóng"
                if not (game_app and game_app.enabled)
                else f"Còn {game_rem}p"
                if game_rem is not None
                else "Đang mở"
            ),
            statusTone=(
                "closed"
                if (game_locked or not (game_app and game_app.enabled))
                else "warning"
                if (game_rem is not None and game_rem <= 10)
                else "open"
            ),
            iconType="game",
        ),
    ]

    block_reasons: list[AgentBlockReasonSchema] = []
    for b in budgets.values():
        if b.locked and b.dailyLimitMinutes is not None and not policy.limitPausedToday:
            block_reasons.append(
                AgentBlockReasonSchema(
                    kind="app",
                    targetName=f"Nhóm {b.category}",
                    reason=f"Đã hết ngân sách riêng {b.dailyLimitMinutes} phút/ngày cho nhóm {b.category} (các nhóm khác vẫn hoạt động độc lập).",
                    durationLabel="Hết hạn mức nhóm hôm nay",
                    unlockHint="Con vẫn có thể dùng nhóm Học tập hoặc hoàn thành nhiệm vụ để được cộng giờ.",
                )
            )

    for app in policy.apps:
        if not app.enabled and not is_protected_app_rule(app.id, app.name):
            custom_reason = (app.blockReason or "").strip()
            custom_duration = (app.blockDurationLabel or "").strip()
            display_reason = custom_reason or (
                f"Phụ huynh tạm tắt quyền mở ứng dụng này (lịch: {app.scheduleText})."
            )
            block_reasons.append(
                AgentBlockReasonSchema(
                    kind="app",
                    targetName=app.name,
                    reason=display_reason,
                    durationLabel=custom_duration or None,
                    unlockHint="Con có thể bấm “Xin thêm giờ” hoặc xin mở ứng dụng kèm lý do.",
                )
            )
    for cat in policy.webCategories:
        if is_protected_web_category(cat.id, cat.name):
            continue
        custom_web_reason = (cat.reason or "").strip()
        if cat.policy == WebPolicy.BLOCK:
            block_reasons.append(
                AgentBlockReasonSchema(
                    kind="web",
                    targetName=cat.name,
                    reason=custom_web_reason
                    or f"Danh mục web “{cat.name}” đang bị chặn theo thỏa thuận gia đình.",
                )
            )
        elif cat.policy == WebPolicy.LIMIT and custom_web_reason:
            block_reasons.append(
                AgentBlockReasonSchema(
                    kind="web",
                    targetName=f"{cat.name} (Hạn chế)",
                    reason=custom_web_reason,
                )
            )

    return allowed, block_reasons

