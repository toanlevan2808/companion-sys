from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ogk_server.config import ServerSettings
from ogk_server.models import (
    ActivityEventModel,
    AuditLogModel,
    ChildProfileModel,
    ChildRequestModel,
    Device,
    DeviceRefreshToken,
    ParentSessionModel,
    ParentUser,
    RemoteCommandModel,
    RevokedDeviceModel,
    TaskRewardModel,
)
from ogk_server.security import decrypt_server_field, derive_device_hmac_key, encrypt_server_field
from ogk_server.seed import DEFAULT_AGE_PROFILES
from ogk_shared.activity_events import (
    extract_second_level_domain,
    normalize_activity_subject,
)
from ogk_shared.binary_hash import normalize_sha256_list
from ogk_shared.crypto_utils import sign_policy_payload
from ogk_shared.domain_catalog import (
    LEGACY_WEB_CATEGORY_MAP,
    WEB_CATEGORIES_6,
    classify_domain,
    get_default_web_categories_for_age,
)
from ogk_shared.safety_policy import get_default_safety_exceptions
from ogk_shared.schemas import (
    AgeProfileOptionSchema,
    AgeTierId,
    AppRuleSchema,
    AuditLogEntrySchema,
    BatchSyncRequest,
    BatchSyncResponse,
    CategoryBudgetRuleSchema,
    CategoryDistributionItemSchema,
    ChildRequestSchema,
    DeviceSummaryInfoSchema,
    OgkStateSnapshotSchema,
    ParentReportSummarySchema,
    PolicyBundleSchema,
    RemoteCommandNoticeSchema,
    RemoteCommandType,
    TaskRewardSchema,
    TopDomainItemSchema,
    TopWeeklyAppItemSchema,
    WebCategoryRuleSchema,
    WebPolicy,
    WeeklyUsageDaySchema,
    WipeChildDataResponse,
    default_category_budgets,
    default_schedule_matrix,
    normalize_schedule_matrix,
    utc_iso,
    utc_now,
)


def _format_last_seen(dt: datetime | None) -> str:
    if not dt:
        return "Chưa đồng bộ"
    now = utc_now()
    ref = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    diff_sec = max(0, int((now - ref).total_seconds()))
    if diff_sec < 60:
        return "Vừa xong"
    mins = diff_sec // 60
    if mins < 60:
        return f"{mins} phút trước"
    hours = mins // 60
    if hours < 24:
        return f"{hours} giờ trước"
    return f"{hours // 24} ngày trước"


def load_custom_age_profiles(device: Device) -> dict[str, dict[str, object]]:
    raw = getattr(device, "custom_age_profiles_json", None)
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def resolve_device_age_profiles(
    device: Device, now_local: datetime | None = None
) -> list[AgeProfileOptionSchema]:
    current = now_local or utc_now().astimezone()
    is_weekend = current.weekday() >= 5
    overrides = load_custom_age_profiles(device)

    resolved: list[AgeProfileOptionSchema] = []
    for default_opt in DEFAULT_AGE_PROFILES:
        tier_key = default_opt.id.value
        custom = overrides.get(tier_key)
        custom_dict = custom if isinstance(custom, dict) else {}

        weekday_limit = default_opt.weekdayLimitMinutes
        weekend_limit = default_opt.weekendLimitMinutes
        if isinstance(custom_dict.get("weekdayLimitMinutes"), int):
            weekday_limit = max(1, min(720, int(custom_dict["weekdayLimitMinutes"])))
        if isinstance(custom_dict.get("weekendLimitMinutes"), int):
            weekend_limit = max(1, min(720, int(custom_dict["weekendLimitMinutes"])))

        if tier_key == device.age_tier:
            if getattr(device, "weekday_limit_minutes", None) is not None:
                weekday_limit = max(1, min(720, int(device.weekday_limit_minutes)))
            if getattr(device, "weekend_limit_minutes", None) is not None:
                weekend_limit = max(1, min(720, int(device.weekend_limit_minutes)))

        title = (
            str(custom_dict.get("title")).strip()
            if isinstance(custom_dict.get("title"), str)
            and str(custom_dict.get("title")).strip()
            else default_opt.title
        )
        raw_bullets = custom_dict.get("bullets")
        if isinstance(raw_bullets, list):
            bullets = [str(b).strip() for b in raw_bullets if str(b).strip()]
            if not bullets:
                bullets = list(default_opt.bullets)
        else:
            bullets = list(default_opt.bullets)

        today_limit = weekend_limit if is_weekend else weekday_limit
        resolved.append(
            AgeProfileOptionSchema(
                id=default_opt.id,
                ageRange=default_opt.ageRange,
                title=title,
                dailyLimitMinutes=today_limit,
                weekdayLimitMinutes=weekday_limit,
                weekendLimitMinutes=weekend_limit,
                bullets=bullets,
            )
        )
    return resolved


def resolve_effective_limits(
    device: Device, now_local: datetime | None = None
) -> tuple[AgeProfileOptionSchema, int, int, int]:
    current = now_local or utc_now().astimezone()
    is_weekend = current.weekday() >= 5
    profiles = resolve_device_age_profiles(device, current)
    active = next(
        (p for p in profiles if p.id.value == device.age_tier),
        profiles[1] if len(profiles) > 1 else profiles[0],
    )
    today_base = active.weekendLimitMinutes if is_weekend else active.weekdayLimitMinutes
    return active, active.weekdayLimitMinutes, active.weekendLimitMinutes, today_base


def reevaluate_device_quota_lock(
    device: Device, now_local: datetime | None = None
) -> bool:
    _, _, _, today_base = resolve_effective_limits(device, now_local)
    effective_limit = today_base + max(0, int(device.bonus_minutes))
    if device.limit_paused_today:
        device.quota_locked = False
    else:
        device.quota_locked = int(device.used_minutes_today) >= effective_limit
    return bool(device.quota_locked)


def roll_over_device_day(device: Device, now_local: datetime | None = None) -> bool:
    """Đặt lại các bộ đếm "trong ngày" của thiết bị khi đã sang ngày mới.

    Lỗi H (phát hiện khi test thật): server không bao giờ tự đặt lại
    `used_minutes_today`, nên sáng hôm sau agent vừa tự về 0 thì lại nhận
    con số của hôm qua từ server (heartbeat và chính sách đều lấy max của hai
    bên) và khóa máy oan cả ngày. Hàm này được gọi ở mọi chỗ server đọc hoặc
    gửi bộ đếm cho agent và phụ huynh.

    Trả về True nếu vừa đặt lại.
    """
    current = now_local or utc_now().astimezone()
    today = current.strftime("%Y-%m-%d")
    stored = str(getattr(device, "usage_date", "") or "")

    if not stored:
        # Bản ghi cũ chưa có cột usage_date: suy ra ngày từ lần cuối agent liên lạc.
        last_seen = getattr(device, "last_seen_at", None)
        if last_seen is not None:
            if last_seen.tzinfo is None:
                last_seen = last_seen.replace(tzinfo=timezone.utc)
            stored = last_seen.astimezone(current.tzinfo).strftime("%Y-%m-%d")
        else:
            stored = today

    if stored == today:
        if device.usage_date != today:
            device.usage_date = today
        return False

    device.usage_date = today
    device.used_minutes_today = 0
    device.bonus_minutes = 0
    device.limit_paused_today = False
    device.quota_locked = False
    device.grace_remaining_seconds = 0
    device.active_warning_level = None
    device.category_usage_seconds_json = "{}"
    return True


def is_stale_usage_event(device: Device, occurred_at: str | None) -> bool:
    """Lỗi U: sự kiện cộng giờ đến server muộn thì không được cộng vào hôm nay nữa.

    Thấy trên máy thật: hàng đợi sự kiện của máy con bị kẹt (mỗi lần chỉ gửi 100
    sự kiện, trong khi mỗi phút có ~100 sự kiện chặn web), nên các sự kiện
    "đã dùng thêm 1 phút" của lần quay TRƯỚC tới server SAU khi phụ huynh đặt lại
    về 0. Server cộng chúng vào, máy con nhận lại số lớn hơn và nhảy thẳng sang
    hết giờ. Sự kiện xảy ra trước lần "Đặt lại" gần nhất, hoặc thuộc ngày khác
    với ngày đang đếm, bị bỏ qua.
    """
    if not occurred_at:
        return False
    try:
        occurred = datetime.fromisoformat(str(occurred_at).replace("Z", "+00:00"))
    except ValueError:
        return False
    if occurred.tzinfo is None:
        occurred = occurred.replace(tzinfo=timezone.utc)
    reset_raw = str(getattr(device, "usage_reset_at", "") or "")
    if reset_raw:
        try:
            reset_at = datetime.fromisoformat(reset_raw.replace("Z", "+00:00"))
            if reset_at.tzinfo is None:
                reset_at = reset_at.replace(tzinfo=timezone.utc)
            if occurred < reset_at:
                return True
        except ValueError:
            pass
    usage_date = str(getattr(device, "usage_date", "") or "")
    if usage_date and occurred.astimezone().strftime("%Y-%m-%d") != usage_date:
        return True
    return False


def _daily_limit_for_tier(tier: str) -> int:
    for p in DEFAULT_AGE_PROFILES:
        if p.id.value == tier:
            return p.dailyLimitMinutes
    return 120


def _format_duration_vi(total_minutes: int) -> str:
    mins = max(0, int(total_minutes))
    hours = mins // 60
    rem = mins % 60
    if hours == 0:
        return f"{rem}p"
    if rem == 0:
        return f"{hours}g"
    return f"{hours}g {rem:02d}p"


def _parse_event_dt(raw: str | None, fallback: datetime) -> datetime:
    if raw:
        try:
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except Exception:
            pass
    return fallback if fallback.tzinfo else fallback.replace(tzinfo=timezone.utc)


def _infer_icon_type(category: str, app_name: str) -> str:
    lower = f"{category} {app_name}".lower()
    if "trình duyệt" in lower or "chrome" in lower or "edge" in lower or "firefox" in lower:
        return "browser"
    if "game" in lower or "xếp hình" in lower or "roblox" in lower:
        return "game"
    if "video" in lower or "giải trí" in lower or "vlc" in lower or "youtube" in lower:
        return "video"
    if "chat" in lower or "discord" in lower:
        return "chat"
    return "math"


def _infer_app_category(device: Device, app_subject: str) -> str:
    lower_sub = (app_subject or "").strip().lower()
    for rule in getattr(device, "apps", []) or []:
        if rule.name.lower() == lower_sub or lower_sub in rule.name.lower():
            return rule.category
        try:
            exes = json.loads(rule.executables_json or "[]")
            if any(lower_sub == str(e).lower() for e in exes):
                return rule.category
        except Exception:
            pass
    if any(k in lower_sub for k in ("toán", "math", "học", "edu")):
        return "Học tập"
    if any(k in lower_sub for k in ("chrome", "edge", "firefox", "trình duyệt", "browser")):
        return "Trình duyệt"
    if any(k in lower_sub for k in ("game", "roblox", "puzzle", "xếp hình")):
        return "Game"
    if any(k in lower_sub for k in ("video", "vlc", "player", "chat", "discord", "giải trí")):
        return "Giải trí"
    return "Học tập"


def build_weekly_usage_and_reports(
    db: Session, device: Device
) -> tuple[list[WeeklyUsageDaySchema], ParentReportSummarySchema]:
    now_local = utc_now().astimezone()
    monday_date = (now_local - timedelta(days=now_local.weekday())).date()
    today_idx = now_local.weekday()
    weekday_labels = ["T2", "T3", "T4", "T5", "T6", "T7", "CN"]
    _, weekday_limit, weekend_limit, _ = resolve_effective_limits(device, now_local)

    day_seconds = [0] * 7
    app_seconds: dict[tuple[str, str], int] = {}
    category_seconds: dict[str, int] = {}
    domain_stats: dict[str, dict[str, int]] = {}
    blocked_apps_count = 0
    blocked_domains_count = 0

    rows = (
        db.query(ActivityEventModel)
        .filter(ActivityEventModel.device_id == device.id)
        .all()
    )

    for row in rows:
        ev_local = _parse_event_dt(row.ts, now_local).astimezone()
        delta_days = (ev_local.date() - monday_date).days
        in_current_week = 0 <= delta_days < 7

        if row.type in ("app_start", "app_stop"):
            secs = max(0, int(row.duration_sec or 0))
            if secs > 0 and in_current_week:
                day_seconds[delta_days] += secs
                app_name = (row.subject or "Ứng dụng khác").strip() or "Ứng dụng khác"
                cat_name = _infer_app_category(device, app_name)
                app_seconds[(app_name, cat_name)] = (
                    app_seconds.get((app_name, cat_name), 0) + secs
                )
                category_seconds[cat_name] = category_seconds.get(cat_name, 0) + secs
        elif row.type == "blocked_app":
            if in_current_week:
                blocked_apps_count += 1
        elif row.type in ("domain_query", "blocked_domain"):
            if in_current_week:
                sld = extract_second_level_domain(row.subject)
                bucket = domain_stats.setdefault(sld, {"queries": 0, "blocked": 0})
                bucket["queries"] += 1
                if row.type == "blocked_domain":
                    bucket["blocked"] += 1
                    blocked_domains_count += 1

    day_totals = [secs // 60 for secs in day_seconds]
    if device.used_minutes_today > day_totals[today_idx]:
        day_totals[today_idx] = device.used_minutes_today

    weekly_usage = [
        WeeklyUsageDaySchema(
            day=weekday_labels[idx],
            minutes=mins,
            overLimit=mins
            > (
                (weekend_limit if idx >= 5 else weekday_limit)
                + (device.bonus_minutes if idx == today_idx else 0)
            ),
        )
        for idx, mins in enumerate(day_totals)
    ]

    weekly_total_minutes = sum(day_totals)
    daily_minutes = day_totals[today_idx]
    sorted_apps = sorted(app_seconds.items(), key=lambda item: item[1], reverse=True)[:10]
    top_weekly_apps = [
        TopWeeklyAppItemSchema(
            id=f"top-{idx + 1}",
            name=app_name,
            category=cat_name,
            duration=_format_duration_vi(max(1, round(secs / 60))),
            iconType=_infer_icon_type(cat_name, app_name),  # type: ignore[arg-type]
        )
        for idx, ((app_name, cat_name), secs) in enumerate(sorted_apps)
    ]

    sorted_domains = sorted(
        domain_stats.items(),
        key=lambda item: (item[1]["queries"], item[1]["blocked"]),
        reverse=True,
    )[:10]
    top_domains: list[TopDomainItemSchema] = []
    for idx, (sld, counts) in enumerate(sorted_domains):
        classified = classify_domain(sld)
        top_domains.append(
            TopDomainItemSchema(
                id=f"dom-{idx + 1}",
                domain=sld,
                category=classified["categoryName"],
                queryCount=counts["queries"],
                blockedCount=counts["blocked"],
            )
        )

    cat_colors = {
        "Học tập": "#0D9488",
        "Trình duyệt": "#0284C7",
        "Giải trí": "#F59E0B",
        "Game": "#6366F1",
    }
    total_cat_secs = sum(category_seconds.values())
    category_distribution: list[CategoryDistributionItemSchema] = []
    if total_cat_secs > 0:
        sorted_cats = sorted(category_seconds.items(), key=lambda item: item[1], reverse=True)
        running_pct = 0
        for idx, (cat_name, secs) in enumerate(sorted_cats):
            if idx == len(sorted_cats) - 1:
                pct = max(0, 100 - running_pct)
            else:
                pct = round((secs / total_cat_secs) * 100)
                running_pct += pct
            category_distribution.append(
                CategoryDistributionItemSchema(
                    name=cat_name,
                    percent=pct,
                    color=cat_colors.get(cat_name, "#64748B"),
                )
            )

    reports = ParentReportSummarySchema(
        weeklyTotalDuration=_format_duration_vi(weekly_total_minutes),
        dailyDurationMinutes=daily_minutes,
        dailyDurationLabel=_format_duration_vi(daily_minutes),
        topWeeklyApps=top_weekly_apps,
        topDomains=top_domains,
        blockedAppsCount=blocked_apps_count,
        blockedDomainsCount=blocked_domains_count,
        totalBlockedCount=blocked_apps_count + blocked_domains_count,
        categoryDistribution=category_distribution,
    )
    return weekly_usage, reports


def record_audit_log(
    db: Session,
    *,
    device_id: str,
    actor: str,
    action: str,
    details: dict[str, object] | None = None,
    actor_ip: str | None = None,
    old_value: Any = None,
    new_value: Any = None,
) -> AuditLogModel:
    merged_details = dict(details or {})
    if old_value is None and "before" in merged_details:
        old_value = merged_details.get("before")
    if new_value is None and "after" in merged_details:
        new_value = merged_details.get("after")

    entry = AuditLogModel(
        id=f"aud-{uuid.uuid4().hex[:12]}",
        device_id=device_id,
        actor=actor,
        actor_ip=actor_ip,
        action=action,
        old_value_json=(
            json.dumps(old_value, ensure_ascii=False) if old_value is not None else None
        ),
        new_value_json=(
            json.dumps(new_value, ensure_ascii=False) if new_value is not None else None
        ),
        details_json=json.dumps(merged_details, ensure_ascii=False),
    )
    db.add(entry)
    return entry


def _default_audit_summary(action: str, details: dict[str, object]) -> str:
    explicit = str(details.get("summary") or "").strip()
    if explicit:
        return explicit
    if action == "app_rule_toggled":
        app_id = str(details.get("appId") or "ứng dụng")
        enabled = bool(details.get("enabled", True))
        return (
            f"Mở lại quyền sử dụng {app_id}."
            if enabled
            else f"Tạm chặn {app_id} ({details.get('blockDurationLabel') or 'đến khi mở lại'})."
        )
    if action == "web_category_updated":
        cat_id = str(details.get("categoryId") or "danh mục web")
        pol = str(details.get("policy") or "block")
        label = {"block": "Chặn", "limit": "Hạn chế", "allow": "Cho phép"}.get(pol, pol)
        return f"Cập nhật lọc web {cat_id}: {label}."
    if action.startswith("remote_command:"):
        cmd = action.split(":", 1)[1]
        return f"Gửi lệnh điều khiển từ xa ({cmd})."
    if action == "device_enrolled":
        return f"Ghép đôi thiết bị {details.get('deviceName') or ''} thành công."
    if action == "child_consent_acknowledged":
        return "Con đã xem thay đổi và xác nhận đồng thuận."
    if action in ("age_profile_updated", "device_profile_updated"):
        return "Cập nhật hồ sơ & chế độ độ tuổi."
    if action == "quota_limit_reached":
        return "Đã hết hạn mức thời gian hôm nay — máy tự động khóa."
    if action == "clock_tamper_detected":
        return "Phát hiện chỉnh đồng hồ hệ thống — đã bảo vệ hạn mức."
    if action == "schedule_matrix_updated":
        return "Cập nhật lịch tuần 7×48 (bước 30 phút)."
    if action == "category_budgets_updated":
        return "Cập nhật ngân sách riêng theo nhóm ứng dụng."
    if action == "task_reward_created":
        return f"Giao nhiệm vụ thưởng giờ: {details.get('title') or ''}."
    if action == "task_reward_submitted":
        return f"Con đã hoàn thành nhiệm vụ: {details.get('title') or ''}."
    if action == "task_reward_approved":
        return f"Duyệt nhiệm vụ & thưởng +{details.get('rewardMinutes') or 0} phút."
    if action == "child_data_wiped":
        return "Phụ huynh đã xóa toàn bộ dữ liệu hoạt động của con trên server & agent."
    if action == "device_revoked":
        return "Gỡ bỏ và thu hồi chứng chỉ định danh thiết bị."
    return action


def serialize_audit_logs(
    db: Session, device_id: str, limit: int = 50
) -> list[AuditLogEntrySchema]:
    rows = (
        db.query(AuditLogModel)
        .filter(AuditLogModel.device_id == device_id)
        .order_by(AuditLogModel.created_at.desc())
        .limit(limit)
        .all()
    )
    result: list[AuditLogEntrySchema] = []
    for row in rows:
        try:
            details = json.loads(row.details_json or "{}")
            if not isinstance(details, dict):
                details = {}
        except Exception:
            details = {}
        old_val = None
        new_val = None
        if getattr(row, "old_value_json", None):
            try:
                old_val = json.loads(row.old_value_json or "null")
            except Exception:
                old_val = row.old_value_json
        if getattr(row, "new_value_json", None):
            try:
                new_val = json.loads(row.new_value_json or "null")
            except Exception:
                new_val = row.new_value_json
        dt = row.created_at
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        ts_label = dt.astimezone().strftime("%H:%M · %d/%m/%Y")
        result.append(
            AuditLogEntrySchema(
                id=row.id,
                deviceId=row.device_id,
                actor=row.actor,
                actorIp=getattr(row, "actor_ip", None),
                action=row.action,
                summary=_default_audit_summary(row.action, details),
                timestampLabel=ts_label,
                oldValue=old_val,
                newValue=new_val,
                details=details,
                createdAt=utc_iso(dt),
            )
        )
    return result


def get_device_or_404(db: Session, device_id: str) -> Device:
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Không tìm thấy thiết bị '{device_id}'.",
        )
    return device


def get_owned_device_or_404(
    db: Session, device_id: str, actor: ParentUser
) -> Device:
    """Enforces ownership & RBAC strictly at the DB query layer (Anti-IDOR)."""
    role = getattr(actor, "role", "parent") or "parent"
    if role == "admin":
        return get_device_or_404(db, device_id)
    if role == "child-view":
        query = db.query(Device).filter(Device.id == device_id)
        if getattr(actor, "child_id", None):
            query = query.filter(Device.child_id == actor.child_id)
        else:
            query = query.filter(Device.parent_id == actor.id)
        device = query.first()
        if not device:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Không tìm thấy thiết bị trong phạm vi xem của trẻ.",
            )
        return device

    device = (
        db.query(Device)
        .filter(Device.id == device_id, Device.parent_id == actor.id)
        .first()
    )
    if not device:
        # Return 404/403 without leaking existence of other parents' devices
        exists = db.query(Device.id).filter(Device.id == device_id).first()
        if exists:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Không có quyền truy cập thiết bị thuộc tài khoản khác.",
            )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Không tìm thấy thiết bị '{device_id}'.",
        )
    return device


def get_owned_child_or_404(
    db: Session, child_id: str, actor: ParentUser
) -> ChildProfileModel:
    role = getattr(actor, "role", "parent") or "parent"
    query = db.query(ChildProfileModel).filter(ChildProfileModel.id == child_id)
    if role == "parent":
        query = query.filter(ChildProfileModel.parent_id == actor.id)
    elif role == "child-view" and getattr(actor, "child_id", None):
        if actor.child_id != child_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Không có quyền xem hồ sơ trẻ khác.",
            )
    child = query.first()
    if not child:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Không tìm thấy hồ sơ trẻ '{child_id}'.",
        )
    return child


def is_device_revoked(db: Session, device_id: str) -> bool:
    return (
        db.query(RevokedDeviceModel.device_id)
        .filter(RevokedDeviceModel.device_id == device_id)
        .first()
        is not None
    )


def ensure_device_child_profile(
    db: Session,
    *,
    parent_id: str,
    child_name: str,
    child_age: int,
    age_tier: str = "9-11",
    child_id: str | None = None,
) -> ChildProfileModel:
    if child_id:
        existing = (
            db.query(ChildProfileModel)
            .filter(
                ChildProfileModel.id == child_id,
                ChildProfileModel.parent_id == parent_id,
            )
            .first()
        )
        if existing:
            return existing

    clean_name = (child_name or "An").strip() or "An"
    matched = (
        db.query(ChildProfileModel)
        .filter(
            ChildProfileModel.parent_id == parent_id,
            ChildProfileModel.name == clean_name,
        )
        .first()
    )
    if matched:
        return matched

    created = ChildProfileModel(
        id=f"child-{uuid.uuid4().hex[:10]}",
        parent_id=parent_id,
        name=clean_name,
        age=int(child_age or 11),
        age_tier=age_tier or "9-11",
    )
    db.add(created)
    db.flush()
    return created


def resolve_device_hmac_key(
    db: Session | None,
    device: Device,
    settings: ServerSettings,
) -> str:
    enc = getattr(device, "policy_hmac_key_enc", None)
    if enc:
        decrypted = decrypt_server_field(enc, settings)
        if decrypted:
            return decrypted
    derived = derive_device_hmac_key(device.id, settings)
    if db is not None:
        device.policy_hmac_key_enc = encrypt_server_field(derived, settings)
    return derived


def is_device_paired(db: Session, device: Device) -> bool:
    if (
        device.device_fingerprint
        and device.device_fingerprint != "seed-pc-phong-hoc-fingerprint"
    ):
        return True
    return (
        db.query(DeviceRefreshToken.id)
        .filter(DeviceRefreshToken.device_id == device.id)
        .first()
        is not None
    )


def serialize_apps(device: Device) -> list[AppRuleSchema]:
    ordered = sorted(device.apps, key=lambda a: a.pk)
    result: list[AppRuleSchema] = []
    for a in ordered:
        try:
            executables = json.loads(a.executables_json or "[]")
        except Exception:
            executables = []
        try:
            sha256_hashes = normalize_sha256_list(
                json.loads(getattr(a, "sha256_hashes_json", "[]") or "[]")
            )
        except Exception:
            sha256_hashes = []
        result.append(
            AppRuleSchema(
                id=a.app_id,
                name=a.name,
                verification=a.verification,
                category=a.category,  # type: ignore[arg-type]
                scheduleText=a.schedule_text,
                enabled=a.enabled,
                iconType=a.icon_type,  # type: ignore[arg-type]
                executableNames=executables,
                sha256Hashes=sha256_hashes,
                blockReason=a.block_reason,
                blockDurationLabel=a.block_duration_label,
                blockUntil=utc_iso(a.block_until) if a.block_until else None,
            )
        )
    return result


def serialize_web_categories(device: Device) -> list[WebCategoryRuleSchema]:
    defaults = get_default_web_categories_for_age(getattr(device, "age_tier", "9-11") or "9-11")
    by_id: dict[str, WebCategoryRuleSchema] = {}
    ordered = sorted(device.web_categories, key=lambda c: c.pk)
    for c in ordered:
        canonical = LEGACY_WEB_CATEGORY_MAP.get(c.category_id, c.category_id)
        if canonical not in by_id:
            spec = next((d for d in defaults if d["id"] == canonical), None)
            by_id[canonical] = WebCategoryRuleSchema(
                id=canonical,
                name=spec["name"] if spec else c.name,
                policy=WebPolicy(c.policy),
                reason=c.reason,
            )
    result: list[WebCategoryRuleSchema] = []
    for item in defaults:
        cid = str(item["id"])
        if cid in by_id:
            result.append(by_id[cid])
        else:
            result.append(
                WebCategoryRuleSchema(
                    id=cid,
                    name=str(item["name"]),
                    policy=WebPolicy(str(item["policy"])),
                    reason=item["reason"],  # type: ignore[arg-type]
                )
            )
    return result


def serialize_requests(db: Session, device_id: str) -> list[ChildRequestSchema]:
    rows = (
        db.query(ChildRequestModel)
        .filter(ChildRequestModel.device_id == device_id)
        .order_by(ChildRequestModel.created_at.desc())
        .all()
    )
    return [
        ChildRequestSchema(
            id=r.id,
            type=r.req_type,  # type: ignore[arg-type]
            title=r.title,
            reason=r.reason,
            sender=r.sender,
            timestamp=r.timestamp_label,
            status=r.status,  # type: ignore[arg-type]
            minutesDelta=r.minutes_delta,
            iconType=r.icon_type,  # type: ignore[arg-type]
        )
        for r in rows
    ]


def get_latest_remote_notice(
    db: Session, device_id: str
) -> RemoteCommandNoticeSchema | None:
    cmd = (
        db.query(RemoteCommandModel)
        .filter(
            RemoteCommandModel.device_id == device_id,
            RemoteCommandModel.cmd_type.in_(
                ["break_15", "pause_today", "lock_now", "unlock"]
            ),
        )
        .order_by(RemoteCommandModel.created_at.desc())
        .first()
    )
    if not cmd:
        return None
    return RemoteCommandNoticeSchema(
        id=cmd.id,
        type=cmd.cmd_type,  # type: ignore[arg-type]
        title=cmd.title,
        message=cmd.message,
        sentAt=cmd.sent_at,
    )


def load_schedule_matrix(device: Device) -> list[list[bool]]:
    raw = getattr(device, "schedule_matrix_json", None)
    if not raw:
        return default_schedule_matrix(True)
    try:
        return normalize_schedule_matrix(json.loads(raw))
    except Exception:
        return default_schedule_matrix(True)


def load_category_budgets(device: Device) -> list[CategoryBudgetRuleSchema]:
    defaults = default_category_budgets()
    raw_budgets = getattr(device, "category_budgets_json", None)
    raw_usage = getattr(device, "category_usage_seconds_json", None)

    budget_map: dict[str, int | None] = {
        b.category: b.dailyLimitMinutes for b in defaults
    }
    if raw_budgets:
        try:
            parsed = json.loads(raw_budgets)
            if isinstance(parsed, dict):
                for k, v in parsed.items():
                    if k in budget_map:
                        budget_map[k] = None if v is None else max(1, min(720, int(v)))
        except Exception:
            pass

    usage_map: dict[str, int] = {}
    if raw_usage:
        try:
            parsed_u = json.loads(raw_usage)
            if isinstance(parsed_u, dict):
                for k, v in parsed_u.items():
                    usage_map[str(k)] = max(0, int(v or 0))
        except Exception:
            pass

    result: list[CategoryBudgetRuleSchema] = []
    for base in defaults:
        limit_mins = budget_map.get(base.category, base.dailyLimitMinutes)
        used_sec = usage_map.get(base.category, 0)
        locked = limit_mins is not None and used_sec >= int(limit_mins) * 60
        result.append(
            CategoryBudgetRuleSchema(
                category=base.category,
                dailyLimitMinutes=limit_mins,
                usedSecondsToday=used_sec,
                usedMinutesToday=used_sec // 60,
                locked=locked,
            )
        )
    return result


def serialize_tasks(db: Session, device_id: str) -> list[TaskRewardSchema]:
    rows = (
        db.query(TaskRewardModel)
        .filter(TaskRewardModel.device_id == device_id)
        .order_by(TaskRewardModel.created_at.desc())
        .all()
    )
    return [
        TaskRewardSchema(
            id=r.id,
            deviceId=r.device_id,
            title=r.title,
            description=r.description or "",
            rewardMinutes=int(r.reward_minutes),
            status=r.status,  # type: ignore[arg-type]
            childNote=r.child_note,
            createdAt=utc_iso(r.created_at),
            completedAt=utc_iso(r.completed_at) if r.completed_at else None,
            approvedAt=utc_iso(r.approved_at) if r.approved_at else None,
        )
        for r in rows
    ]


def build_state_snapshot(
    db: Session, device: Device, settings: ServerSettings
) -> OgkStateSnapshotSchema:
    if roll_over_device_day(device):
        db.commit()
        db.refresh(device)
    paired = is_device_paired(db, device)
    effective_online = bool(device.online and paired)
    weekly_usage, reports = build_weekly_usage_and_reports(db, device)
    audit_logs = serialize_audit_logs(db, device.id, limit=50)
    profiles = resolve_device_age_profiles(device)
    active_profile, weekday_limit, weekend_limit, _ = resolve_effective_limits(device)
    schedule_matrix = load_schedule_matrix(device)
    category_budgets = load_category_budgets(device)
    tasks = serialize_tasks(db, device.id)
    snapshot = OgkStateSnapshotSchema(
        deviceId=device.id,
        childId=getattr(device, "child_id", None) or "",
        apps=serialize_apps(device),
        webCategories=serialize_web_categories(device),
        safeSearchEnabled=device.safe_search_enabled,
        requests=serialize_requests(db, device.id),
        selectedAgeTier=AgeTierId(device.age_tier),
        usedMinutesToday=device.used_minutes_today,
        bonusMinutes=device.bonus_minutes,
        entertainmentRemaining=device.entertainment_remaining,
        limitPausedToday=device.limit_paused_today,
        remoteNotice=get_latest_remote_notice(db, device.id),
        agentOnline=effective_online,
        agentPaired=paired,
        deviceInfo=DeviceSummaryInfoSchema(
            childName=device.child_name,
            childAge=device.child_age,
            deviceName=device.device_name,
            online=effective_online,
            paired=paired,
            lastSyncedText=(
                _format_last_seen(device.last_seen_at)
                if paired
                else "Chưa ghép đôi"
            ),
            consentDate=device.consent_date,
            consentPending=bool(device.consent_pending),
            consentChangeSummary=device.consent_change_summary,
            consentAcknowledgedAt=device.consent_acknowledged_at,
        ),
        weeklyUsage=weekly_usage,
        reports=reports,
        ageProfiles=profiles,
        auditLogs=audit_logs,
        policyVersion=device.policy_version,
        offlineGraceDays=settings.offline_grace_days,
        offlineGraceMode=settings.offline_grace_mode,
        graceExpired=device.grace_expired,
        lockedByParent=device.locked_by_parent,
        quotaLocked=bool(getattr(device, "quota_locked", False)),
        weekdayLimitMinutes=weekday_limit,
        weekendLimitMinutes=weekend_limit,
        activePolicyBullets=list(active_profile.bullets),
        osEmergencyCallsAllowed=True,
        safetyExceptions=get_default_safety_exceptions(),
        scheduleMatrix=schedule_matrix,
        scheduleLocked=bool(getattr(device, "schedule_locked", False)),
        gracePeriodSeconds=int(getattr(device, "grace_period_seconds", 60) or 60),
        graceRemainingSeconds=int(getattr(device, "grace_remaining_seconds", 0) or 0),
        activeWarningLevel=getattr(device, "active_warning_level", None),  # type: ignore[arg-type]
        idleSeconds=int(getattr(device, "idle_seconds", 0) or 0),
        isIdlePaused=bool(getattr(device, "is_idle_paused", False)),
        clockTamperCount=int(getattr(device, "clock_tamper_count", 0) or 0),
        lastClockTamperMessage=getattr(device, "last_clock_tamper_message", None),
        categoryBudgets=category_budgets,
        activeCategory=getattr(device, "active_category", None),  # type: ignore[arg-type]
        tasks=tasks,
    )
    hmac_key = resolve_device_hmac_key(None, device, settings)
    signed_at = utc_iso()
    snapshot.signedAt = signed_at
    snapshot.policySignature = sign_policy_payload(snapshot.model_dump(), hmac_key)
    return snapshot


def build_policy_bundle(
    device: Device,
    settings: ServerSettings,
    db: Session | None = None,
) -> PolicyBundleSchema:
    active_profile, weekday_limit, weekend_limit, base_limit = resolve_effective_limits(
        device
    )
    weekly_usage: list[WeeklyUsageDaySchema] = []
    reports: ParentReportSummarySchema | None = None
    audit_logs: list[AuditLogEntrySchema] = []
    tasks: list[TaskRewardSchema] = []
    if db is not None:
        weekly_usage, reports = build_weekly_usage_and_reports(db, device)
        audit_logs = serialize_audit_logs(db, device.id, limit=50)
        tasks = serialize_tasks(db, device.id)

    now_iso = utc_iso()
    policy_id = f"pol-{device.id}-v{device.policy_version}"
    bundle = PolicyBundleSchema(
        deviceId=device.id,
        childId=getattr(device, "child_id", None) or "",
        policyId=policy_id,
        policyVersion=device.policy_version,
        childName=device.child_name,
        childAge=device.child_age,
        deviceName=device.device_name,
        consentDate=device.consent_date,
        consentPending=bool(device.consent_pending),
        consentChangeSummary=device.consent_change_summary,
        consentAcknowledgedAt=device.consent_acknowledged_at,
        ageTier=AgeTierId(device.age_tier),
        dailyLimitMinutes=base_limit + device.bonus_minutes,
        weekdayLimitMinutes=weekday_limit,
        weekendLimitMinutes=weekend_limit,
        bonusMinutes=device.bonus_minutes,
        usedMinutesToday=device.used_minutes_today,
        usageResetSeq=int(getattr(device, "usage_reset_seq", 0)),
        entertainmentRemaining=device.entertainment_remaining,
        limitPausedToday=device.limit_paused_today,
        lockedByParent=device.locked_by_parent,
        quotaLocked=bool(getattr(device, "quota_locked", False)),
        activePolicyTitle=active_profile.title,
        activePolicyBullets=list(active_profile.bullets),
        safeSearchEnabled=device.safe_search_enabled,
        offlineGraceDays=settings.offline_grace_days,
        offlineGraceMode=settings.offline_grace_mode,
        apps=serialize_apps(device),
        webCategories=serialize_web_categories(device),
        weeklyUsage=weekly_usage,
        reports=reports,
        auditLogs=audit_logs,
        osEmergencyCallsAllowed=True,
        safetyExceptions=get_default_safety_exceptions(),
        scheduleMatrix=load_schedule_matrix(device),
        gracePeriodSeconds=int(getattr(device, "grace_period_seconds", 60) or 60),
        categoryBudgets=load_category_budgets(device),
        tasks=tasks,
        updatedAt=now_iso,
        signatureAlg="HMAC-SHA256",
        signedAt=now_iso,
    )
    hmac_key = resolve_device_hmac_key(db, device, settings)
    bundle.policySignature = sign_policy_payload(bundle.model_dump(), hmac_key)
    return bundle


def apply_remote_command_to_device(
    db: Session,
    device: Device,
    cmd_type: RemoteCommandType,
    actor: str = "parent",
    *,
    actor_ip: str | None = None,
    reason: str | None = None,
    duration_label: str | None = None,
    duration_minutes: int | None = None,
) -> RemoteCommandModel:
    now = utc_now()
    time_label = now.astimezone().strftime("%H:%M")

    cleaned_reason = (reason or "").strip()
    cleaned_duration = (duration_label or "").strip()
    if not cleaned_duration and duration_minutes:
        cleaned_duration = f"{duration_minutes} phút"

    lock_default_message = (
        "Phụ huynh yêu cầu khóa máy sau 60 giây — con hãy lưu bài đang làm nhé. "
        "Cuộc gọi khẩn cấp của hệ điều hành (111, 112, 113, 114, 115) không bao giờ bị chặn."
    )
    if cleaned_reason or cleaned_duration:
        duration_part = f" ({cleaned_duration})" if cleaned_duration else ""
        reason_part = f" Lý do: {cleaned_reason}." if cleaned_reason else ""
        lock_custom_message = (
            f"Phụ huynh tạm khóa máy{duration_part}.{reason_part} "
            "Con hãy lưu bài đang làm nhé. Cuộc gọi khẩn cấp của hệ điều hành (111, 112, 113, 114, 115) không bao giờ bị chặn."
        )
    else:
        lock_custom_message = lock_default_message

    command_meta: dict[RemoteCommandType, tuple[str, str]] = {
        "break_15": (
            "Cho nghỉ 15 phút",
            "Phụ huynh tạm dừng đồng hồ giới hạn 15 phút để con nghỉ ngơi mắt.",
        ),
        "pause_today": (
            "Tạm dừng giới hạn hôm nay",
            "Phụ huynh đã bỏ giới hạn thời gian cho riêng hôm nay.",
        ),
        "lock_now": (
            "Khóa máy ngay",
            lock_custom_message,
        ),
        "unlock": (
            "Mở khóa máy",
            f"Phụ huynh đã mở khóa máy từ xa. Lý do: {cleaned_reason}"
            if cleaned_reason
            else "Phụ huynh đã mở khóa máy từ xa để con tiếp tục học tập.",
        ),
        "add_minutes_15": (
            "Cộng thêm 15 phút",
            "Phụ huynh vừa cộng thêm 15 phút sử dụng máy hôm nay.",
        ),
    }

    title, message = command_meta[cmd_type]
    old_val = {
        "lockedByParent": bool(device.locked_by_parent),
        "quotaLocked": bool(getattr(device, "quota_locked", False)),
        "limitPausedToday": bool(device.limit_paused_today),
        "bonusMinutes": int(device.bonus_minutes),
    }

    if cmd_type == "pause_today":
        device.limit_paused_today = True
        device.quota_locked = False
        device.policy_version += 1
    elif cmd_type == "lock_now":
        device.locked_by_parent = True
        device.policy_version += 1
    elif cmd_type == "unlock":
        device.locked_by_parent = False
        if getattr(device, "quota_locked", False):
            device.quota_locked = False
            device.limit_paused_today = True
        device.policy_version += 1
    elif cmd_type == "add_minutes_15":
        device.bonus_minutes += 15
        device.entertainment_remaining += 15
        reevaluate_device_quota_lock(device)
        device.policy_version += 1
    elif cmd_type == "break_15":
        device.policy_version += 1

    new_val = {
        "lockedByParent": bool(device.locked_by_parent),
        "quotaLocked": bool(getattr(device, "quota_locked", False)),
        "limitPausedToday": bool(device.limit_paused_today),
        "bonusMinutes": int(device.bonus_minutes),
    }

    cmd = RemoteCommandModel(
        id=f"cmd-{uuid.uuid4().hex[:10]}",
        device_id=device.id,
        cmd_type=cmd_type,
        title=title,
        message=message,
        sent_at=time_label,
        status="pending",
    )
    db.add(cmd)
    record_audit_log(
        db,
        device_id=device.id,
        actor=actor,
        actor_ip=actor_ip,
        action=f"remote_command:{cmd_type}",
        old_value=old_val,
        new_value=new_val,
        details={
            "commandId": cmd.id,
            "reason": cleaned_reason or None,
            "policyVersion": device.policy_version,
        },
    )
    return cmd


def _map_telemetry_to_strict_type(event_type: str) -> str:
    mapping = {
        "usage_tick": "app_start",
        "app_start": "app_start",
        "app_stop": "app_stop",
        "domain_query": "domain_query",
        "app_blocked": "blocked_app",
        "process_renamed_detected": "blocked_app",
        "web_blocked": "blocked_domain",
        "safesearch_enforced": "blocked_domain",
        "quota_warning": "quota_warning",
        "grace_started": "quota_warning",
        "clock_tamper_detected": "quota_warning",
        "quota_locked": "locked",
        "schedule_locked": "locked",
        "grace_expired": "locked",
        "category_locked": "locked",
        "unlock_request": "unlock_request",
        "quota_unlocked": "override_granted",
        "schedule_unlocked": "override_granted",
        "override_granted": "override_granted",
        "grace_recovered": "override_granted",
        "grace_fail_open": "override_granted",
        "command_ack": "override_granted",
    }
    return mapping.get(event_type, "app_start")


def ingest_telemetry_batch(
    db: Session,
    device: Device,
    batch: BatchSyncRequest,
) -> BatchSyncResponse:
    accepted_keys: list[str] = []
    duplicate_keys: list[str] = []
    child_id = getattr(device, "child_id", None) or device.id
    default_policy_id = f"pol-{device.id}-v{device.policy_version}"

    for act in batch.activityEvents:
        idem = f"act-{act.ts}-{act.type}-{act.subject[:32]}-{act.duration_sec}"
        existing = (
            db.query(ActivityEventModel.pk)
            .filter(
                ActivityEventModel.device_id == device.id,
                ActivityEventModel.idempotency_key == idem,
            )
            .first()
        )
        if existing:
            duplicate_keys.append(idem)
            continue

        clean_subject = normalize_activity_subject(act.subject, act.type)
        row = ActivityEventModel(
            idempotency_key=idem,
            ts=act.ts,
            device_id=device.id,
            child_id=act.child_id or child_id,
            type=act.type,
            subject=clean_subject,
            duration_sec=max(0, int(act.duration_sec)),
            policy_id=act.policy_id or default_policy_id,
        )
        try:
            with db.begin_nested():
                db.add(row)
                db.flush()
            accepted_keys.append(idem)
        except IntegrityError:
            duplicate_keys.append(idem)

    for ev in batch.events:
        existing = (
            db.query(ActivityEventModel.pk)
            .filter(
                ActivityEventModel.device_id == device.id,
                ActivityEventModel.idempotency_key == ev.idempotencyKey,
            )
            .first()
        )
        if existing:
            duplicate_keys.append(ev.idempotencyKey)
            continue

        mapped_type = _map_telemetry_to_strict_type(ev.eventType)
        raw_subject = (
            ev.subject
            or ev.details.get("domain")
            or ev.appName
            or ev.details.get("processName")
            or ev.domainCategory
            or ev.eventType
        )
        clean_subject = normalize_activity_subject(str(raw_subject), mapped_type)
        duration_sec = (
            max(0, int(ev.durationSec))
            if ev.durationSec is not None
            else max(0, int(ev.durationMinutes)) * 60
        )
        row = ActivityEventModel(
            idempotency_key=ev.idempotencyKey,
            ts=ev.occurredAt,
            device_id=device.id,
            child_id=child_id,
            type=mapped_type,
            subject=clean_subject,
            duration_sec=duration_sec,
            policy_id=ev.policyId or default_policy_id,
        )
        try:
            with db.begin_nested():
                db.add(row)
                db.flush()
        except IntegrityError:
            duplicate_keys.append(ev.idempotencyKey)
            continue

        accepted_keys.append(ev.idempotencyKey)
        stale_usage = is_stale_usage_event(device, ev.occurredAt)
        if ev.eventType == "usage_tick" and ev.durationMinutes > 0 and not stale_usage:
            device.used_minutes_today += ev.durationMinutes
            if ev.domainCategory in ("Giải trí", "Game"):
                device.entertainment_remaining = max(
                    0, device.entertainment_remaining - ev.durationMinutes
                )
            cat_sec_map = ev.details.get("categorySeconds")
            if isinstance(cat_sec_map, dict):
                device.category_usage_seconds_json = json.dumps(
                    cat_sec_map, ensure_ascii=False
                )
        elif ev.eventType == "quota_locked" and stale_usage:
            # Khóa của lần trước (trước khi phụ huynh đặt lại) đến muộn: không khóa lại.
            pass
        elif ev.eventType == "quota_locked":
            device.quota_locked = True
            device.grace_remaining_seconds = 0
            if ev.durationMinutes > device.used_minutes_today:
                device.used_minutes_today = ev.durationMinutes
            record_audit_log(
                db,
                device_id=device.id,
                actor="agent",
                action="quota_limit_reached",
                details={
                    "summary": "Đã hết hạn mức thời gian hôm nay — máy tự động khóa theo lịch.",
                    "idempotencyKey": ev.idempotencyKey,
                    "occurredAt": ev.occurredAt,
                },
            )
        elif ev.eventType == "quota_unlocked":
            device.quota_locked = False
        elif ev.eventType == "clock_tamper_detected":
            device.clock_tamper_count = max(
                int(getattr(device, "clock_tamper_count", 0) or 0) + 1,
                int(ev.details.get("tamperCount") or 1),
            )
            summary_msg = str(
                ev.details.get("summary")
                or "Phát hiện chỉnh đồng hồ hệ thống để kéo dài thời gian — hạn mức vẫn giữ nguyên."
            )
            device.last_clock_tamper_message = summary_msg
            record_audit_log(
                db,
                device_id=device.id,
                actor="agent",
                action="clock_tamper_detected",
                details={
                    "summary": summary_msg,
                    "idempotencyKey": ev.idempotencyKey,
                    "occurredAt": ev.occurredAt,
                },
            )
        elif ev.eventType == "schedule_locked":
            device.schedule_locked = True
            record_audit_log(
                db,
                device_id=device.id,
                actor="agent",
                action="schedule_locked",
                details={
                    "summary": f"Khóa máy do ngoài khung giờ cho phép ({ev.details.get('timeLabel') or ''}).",
                    "idempotencyKey": ev.idempotencyKey,
                },
            )
        elif ev.eventType == "schedule_unlocked":
            device.schedule_locked = False
        elif ev.eventType == "grace_started":
            device.grace_remaining_seconds = int(ev.details.get("graceSeconds") or 60)
        elif ev.eventType == "grace_expired":
            device.grace_remaining_seconds = 0
            device.quota_locked = True
        elif ev.eventType == "category_locked":
            record_audit_log(
                db,
                device_id=device.id,
                actor="agent",
                action="category_budget_locked",
                details={
                    "summary": f"Hết ngân sách nhóm {ev.details.get('category') or ''} ({ev.details.get('limitMinutes') or 0}p/ngày).",
                    "idempotencyKey": ev.idempotencyKey,
                },
            )
        elif ev.eventType == "grace_fail_open":
            device.grace_expired = True
            record_audit_log(
                db,
                device_id=device.id,
                actor="agent",
                action="offline_grace_fail_open_reported",
                details={
                    "idempotencyKey": ev.idempotencyKey,
                    "occurredAt": ev.occurredAt,
                },
            )
        elif ev.eventType in ("app_blocked", "process_renamed_detected"):
            summary_msg = str(
                ev.details.get("summary")
                or f"Đã chặn tiến trình {clean_subject} theo chính sách phụ huynh."
            )
            record_audit_log(
                db,
                device_id=device.id,
                actor="agent",
                action=ev.eventType,
                details={
                    "summary": summary_msg,
                    "subject": clean_subject,
                    "idempotencyKey": ev.idempotencyKey,
                    "occurredAt": ev.occurredAt,
                },
            )
        elif ev.eventType in ("web_blocked", "safesearch_enforced"):
            summary_msg = str(
                ev.details.get("summary")
                or f"DNS Proxy 127.0.0.1:53 chặn {clean_subject} ({ev.domainCategory or 'lọc web'})."
            )
            record_audit_log(
                db,
                device_id=device.id,
                actor="agent",
                action=ev.eventType,
                details={
                    "summary": summary_msg,
                    "domain": clean_subject,
                    "idempotencyKey": ev.idempotencyKey,
                    "occurredAt": ev.occurredAt,
                },
            )
        elif ev.eventType == "grace_recovered":
            device.grace_expired = False
            record_audit_log(
                db,
                device_id=device.id,
                actor="agent",
                action="offline_grace_recovered",
                details={"idempotencyKey": ev.idempotencyKey},
            )

    device.last_seen_at = utc_now()
    device.online = True
    reevaluate_device_quota_lock(device)
    db.commit()

    return BatchSyncResponse(
        acceptedCount=len(accepted_keys),
        duplicateCount=len(duplicate_keys),
        acceptedKeys=accepted_keys,
        duplicateKeys=duplicate_keys,
        totalUsedMinutesToday=device.used_minutes_today,
    )


def purge_expired_server_records(
    db: Session, retention_days: int = 90
) -> dict[str, int]:
    """Enforces 90-day retention across ActivityEventModel, AuditLogModel, requests, commands, and expired sessions."""
    cutoff_dt = utc_now() - timedelta(days=max(1, int(retention_days)))
    cutoff_iso = utc_iso(cutoff_dt)

    deleted_events = (
        db.query(ActivityEventModel)
        .filter(ActivityEventModel.ts < cutoff_iso)
        .delete(synchronize_session=False)
    )
    deleted_audits = (
        db.query(AuditLogModel)
        .filter(AuditLogModel.created_at < cutoff_dt)
        .delete(synchronize_session=False)
    )
    deleted_requests = (
        db.query(ChildRequestModel)
        .filter(ChildRequestModel.created_at < cutoff_dt)
        .delete(synchronize_session=False)
    )
    deleted_commands = (
        db.query(RemoteCommandModel)
        .filter(RemoteCommandModel.created_at < cutoff_dt)
        .delete(synchronize_session=False)
    )
    deleted_sessions = (
        db.query(ParentSessionModel)
        .filter(ParentSessionModel.expires_at < cutoff_dt)
        .delete(synchronize_session=False)
    )
    db.commit()
    return {
        "deletedActivityEvents": int(deleted_events or 0),
        "deletedAuditLogs": int(deleted_audits or 0),
        "deletedRequests": int(deleted_requests or 0),
        "deletedCommands": int(deleted_commands or 0),
        "deletedSessions": int(deleted_sessions or 0),
    }


def wipe_child_and_devices_data(
    db: Session,
    *,
    child_id: str,
    devices: list[Device],
    actor: str,
    actor_ip: str | None = None,
) -> tuple[WipeChildDataResponse, list[RemoteCommandModel]]:
    device_ids = [d.id for d in devices]
    deleted_events = 0
    deleted_audits = 0
    deleted_requests = 0
    deleted_tasks = 0

    if device_ids:
        deleted_events = int(
            db.query(ActivityEventModel)
            .filter(
                (ActivityEventModel.child_id == child_id)
                | (ActivityEventModel.device_id.in_(device_ids))
            )
            .delete(synchronize_session=False)
            or 0
        )
        deleted_audits = int(
            db.query(AuditLogModel)
            .filter(AuditLogModel.device_id.in_(device_ids))
            .delete(synchronize_session=False)
            or 0
        )
        deleted_requests = int(
            db.query(ChildRequestModel)
            .filter(ChildRequestModel.device_id.in_(device_ids))
            .delete(synchronize_session=False)
            or 0
        )
        deleted_tasks = int(
            db.query(TaskRewardModel)
            .filter(TaskRewardModel.device_id.in_(device_ids))
            .delete(synchronize_session=False)
            or 0
        )
        db.query(RemoteCommandModel).filter(
            RemoteCommandModel.device_id.in_(device_ids)
        ).delete(synchronize_session=False)

    wipe_cmds: list[RemoteCommandModel] = []
    time_label = utc_now().astimezone().strftime("%H:%M")
    for dev in devices:
        dev.used_minutes_today = 0
        dev.bonus_minutes = 0
        dev.quota_locked = False
        dev.grace_remaining_seconds = 0
        dev.active_warning_level = None
        dev.category_usage_seconds_json = "{}"
        dev.usage_reset_seq = int(getattr(dev, "usage_reset_seq", 0)) + 1
        dev.usage_reset_at = utc_iso()
        dev.policy_version += 1

        cmd = RemoteCommandModel(
            id=f"cmd-wipe-{uuid.uuid4().hex[:10]}",
            device_id=dev.id,
            cmd_type="wipe_child_data",
            title="Xóa dữ liệu hoạt động",
            message="Phụ huynh đã yêu cầu xóa toàn bộ dữ liệu hoạt động và nhật ký của con.",
            sent_at=time_label,
            status="pending",
        )
        db.add(cmd)
        wipe_cmds.append(cmd)
        record_audit_log(
            db,
            device_id=dev.id,
            actor=actor,
            actor_ip=actor_ip,
            action="child_data_wiped",
            old_value={"eventsCount": deleted_events, "auditLogsCount": deleted_audits},
            new_value={"eventsCount": 0, "auditLogsCount": 0},
            details={
                "childId": child_id,
                "summary": f"Đã xóa {deleted_events} sự kiện, {deleted_audits} nhật ký & gửi lệnh xóa bộ đệm tới thiết bị.",
            },
        )

    db.commit()
    res = WipeChildDataResponse(
        childId=child_id,
        deviceIds=device_ids,
        deletedActivityEvents=deleted_events,
        deletedAuditLogs=deleted_audits,
        deletedRequests=deleted_requests,
        deletedTasks=deleted_tasks,
        agentWipeDispatched=bool(wipe_cmds),
        summary=f"Đã xóa toàn bộ dữ liệu của con ({deleted_events} sự kiện, {deleted_audits} nhật ký, {deleted_requests} yêu cầu) trên máy chủ và đồng bộ xóa bộ đệm tới {len(device_ids)} thiết bị.",
    )
    return res, wipe_cmds
