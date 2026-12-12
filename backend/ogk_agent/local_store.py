from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from ogk_server.seed import DEFAULT_APPS_TEMPLATE, DEFAULT_WEB_CATEGORIES_TEMPLATE
from ogk_shared.activity_events import (
    build_strict_activity_event,
    extract_second_level_domain,
    normalize_activity_subject,
)
from ogk_shared.crypto_utils import (
    decrypt_sensitive_field,
    encrypt_sensitive_field,
    hash_device_secret,
    resolve_runtime_key,
)
from ogk_shared.schemas import (
    ActivityEventSchema,
    AgentReportSyncSchema,
    AgeTierId,
    AppCategory,
    AppRuleSchema,
    AuditLogEntrySchema,
    BlockedProcessPopupSchema,
    CategoryBudgetRuleSchema,
    ChildRequestSchema,
    OfflineGraceMode,
    ParentReportSummarySchema,
    PolicyBundleSchema,
    RemoteCommandNoticeSchema,
    TaskRewardSchema,
    TelemetryEventInput,
    WebCategoryRuleSchema,
    WebPolicy,
    WeeklyUsageDaySchema,
    default_category_budgets,
    default_schedule_matrix,
    normalize_schedule_matrix,
    utc_iso,
    utc_now,
)


def _default_policy_bundle(device_id: str = "pc-phong-hoc") -> PolicyBundleSchema:
    apps = [
        AppRuleSchema(
            id=item["app_id"],
            name=item["name"],
            verification=item["verification"],
            category=item["category"],
            scheduleText=item["schedule_text"],
            enabled=item["enabled"],
            iconType=item["icon_type"],
            executableNames=item["executables"],
            sha256Hashes=item.get("sha256_hashes", []),
        )
        for item in DEFAULT_APPS_TEMPLATE
    ]
    cats = [
        WebCategoryRuleSchema(
            id=cat["category_id"],
            name=cat["name"],
            policy=WebPolicy(cat["policy"]),
            reason=cat.get("reason"),
        )
        for cat in DEFAULT_WEB_CATEGORIES_TEMPLATE
    ]
    return PolicyBundleSchema(
        deviceId=device_id,
        policyVersion=1,
        childName="An",
        childAge=11,
        deviceName="PC-Phòng-học",
        consentDate="02/06/2026",
        ageTier=AgeTierId.AGE_9_11,
        dailyLimitMinutes=120,
        weekdayLimitMinutes=120,
        weekendLimitMinutes=120,
        bonusMinutes=0,
        usedMinutesToday=0,
        usageResetSeq=0,
        entertainmentRemaining=15,
        limitPausedToday=False,
        lockedByParent=False,
        quotaLocked=False,
        activePolicyTitle="Cân bằng",
        activePolicyBullets=[
            "Học tập + giải trí có hạn",
            "Game cuối tuần",
            "Lọc web theo danh mục",
            "120 phút/ngày",
        ],
        safeSearchEnabled=True,
        offlineGraceDays=3,
        offlineGraceMode=OfflineGraceMode.FAIL_OPEN,
        apps=apps,
        webCategories=cats,
        scheduleMatrix=default_schedule_matrix(True),
        gracePeriodSeconds=60,
        categoryBudgets=default_category_budgets(),
        tasks=[],
        updatedAt=utc_iso(),
    )


def compute_effective_daily_limit(
    policy: PolicyBundleSchema, now_local: datetime | None = None
) -> int:
    current = now_local or utc_now().astimezone()
    is_weekend = current.weekday() >= 5
    wd = int(getattr(policy, "weekdayLimitMinutes", 0) or 0)
    we = int(getattr(policy, "weekendLimitMinutes", 0) or 0)
    if wd > 0 and we > 0:
        base = we if is_weekend else wd
        return max(1, base + max(0, int(policy.bonusMinutes)))
    return max(1, int(policy.dailyLimitMinutes))


def is_schedule_slot_allowed(
    matrix: list[list[bool]] | None, local_now: datetime | None = None
) -> bool:
    current = local_now or utc_now().astimezone()
    norm = normalize_schedule_matrix(matrix)
    day_idx = current.weekday()  # 0 = Mon .. 6 = Sun
    slot_idx = current.hour * 2 + (1 if current.minute >= 30 else 0)
    return bool(norm[day_idx][slot_idx])


def compute_warning_level(
    remaining_seconds: int,
    grace_remaining_seconds: int,
    quota_locked: bool,
    paused: bool,
) -> int | None:
    if paused or quota_locked:
        return None
    if grace_remaining_seconds > 0:
        return 0
    if 0 < remaining_seconds <= 60:
        return 1
    if 60 < remaining_seconds <= 300:
        return 5
    if 300 < remaining_seconds <= 600:
        return 10
    return None


def sync_category_budgets(
    policy: PolicyBundleSchema, category_seconds: dict[str, int]
) -> list[CategoryBudgetRuleSchema]:
    budgets = (
        list(policy.categoryBudgets)
        if getattr(policy, "categoryBudgets", None)
        else default_category_budgets()
    )
    updated: list[CategoryBudgetRuleSchema] = []
    for item in budgets:
        sec = max(0, int(category_seconds.get(item.category, item.usedSecondsToday) or 0))
        mins = sec // 60
        is_locked = (
            item.dailyLimitMinutes is not None and sec >= int(item.dailyLimitMinutes) * 60
        )
        updated.append(
            CategoryBudgetRuleSchema(
                category=item.category,
                dailyLimitMinutes=item.dailyLimitMinutes,
                usedSecondsToday=sec,
                usedMinutesToday=mins,
                locked=is_locked,
            )
        )
    policy.categoryBudgets = updated
    return updated


class AgentLocalStore:
    """Thread-safe SQLite WAL cache located in ProgramData (Windows) or user data dir."""

    def __init__(self, db_path: Path, encryption_key: bytes | None = None) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._encryption_key = encryption_key or resolve_runtime_key(
            env_var_name="OGK_AGENT_STORAGE_KEY",
            key_file=self.db_path.parent / ".ogk_agent_key",
            use_dpapi_for_keyfile=True,
        )
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            timeout=30.0,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.execute("PRAGMA busy_timeout=5000;")

            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS agent_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    device_id TEXT NOT NULL DEFAULT 'pc-phong-hoc',
                    child_id TEXT NOT NULL DEFAULT '',
                    device_fingerprint TEXT NOT NULL DEFAULT '',
                    device_fingerprint_hash TEXT NOT NULL DEFAULT '',
                    access_token TEXT NOT NULL DEFAULT '',
                    refresh_token TEXT NOT NULL DEFAULT '',
                    policy_hmac_key TEXT NOT NULL DEFAULT '',
                    policy_signature_valid INTEGER NOT NULL DEFAULT 1,
                    policy_version INTEGER NOT NULL DEFAULT 1,
                    used_minutes_today INTEGER NOT NULL DEFAULT 0,
                    active_seconds_today INTEGER NOT NULL DEFAULT 0,
                    usage_date TEXT NOT NULL DEFAULT '',
                    usage_reset_seq INTEGER NOT NULL DEFAULT 0,
                    entertainment_remaining INTEGER NOT NULL DEFAULT 60,
                    locked_by_parent INTEGER NOT NULL DEFAULT 0,
                    quota_locked INTEGER NOT NULL DEFAULT 0,
                    grace_expired INTEGER NOT NULL DEFAULT 0,
                    last_server_contact_at TEXT NOT NULL,
                    policy_json TEXT NOT NULL,
                    active_notice_json TEXT NULL,
                    report_sync_json TEXT NULL,
                    pending_consent_ack INTEGER NOT NULL DEFAULT 0,
                    schedule_locked INTEGER NOT NULL DEFAULT 0,
                    grace_remaining_seconds INTEGER NOT NULL DEFAULT 0,
                    grace_reason TEXT NOT NULL DEFAULT '',
                    active_warning_level INTEGER NULL,
                    warned_levels_json TEXT NOT NULL DEFAULT '[]',
                    last_wall_epoch REAL NOT NULL DEFAULT 0,
                    last_monotonic_sec REAL NOT NULL DEFAULT 0,
                    clock_offset_sec REAL NOT NULL DEFAULT 0,
                    clock_tamper_count INTEGER NOT NULL DEFAULT 0,
                    last_tamper_message TEXT NULL,
                    category_seconds_json TEXT NOT NULL DEFAULT '{}',
                    active_category TEXT NULL,
                    idle_seconds_override INTEGER NULL,
                    is_idle_paused INTEGER NOT NULL DEFAULT 0,
                    blocked_popups_json TEXT NOT NULL DEFAULT '[]',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS buffered_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    event_type TEXT NOT NULL,
                    occurred_at TEXT NOT NULL,
                    duration_minutes INTEGER NOT NULL DEFAULT 0,
                    app_name TEXT NULL,
                    domain_category TEXT NULL,
                    details_json TEXT NOT NULL DEFAULT '{}',
                    synced_at TEXT NULL
                );

                CREATE TABLE IF NOT EXISTS activity_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    ts TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    child_id TEXT NOT NULL,
                    type TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    duration_sec INTEGER NOT NULL DEFAULT 0,
                    policy_id TEXT NOT NULL,
                    synced_at TEXT NULL
                );

                CREATE TABLE IF NOT EXISTS local_requests (
                    id TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    synced_to_server INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );
                """
            )

            existing_cols = {
                row["name"]
                for row in cur.execute("PRAGMA table_info(agent_state)").fetchall()
            }
            migrations = [
                ("child_id", "TEXT NOT NULL DEFAULT ''"),
                ("device_fingerprint_hash", "TEXT NOT NULL DEFAULT ''"),
                ("policy_hmac_key", "TEXT NOT NULL DEFAULT ''"),
                ("policy_signature_valid", "INTEGER NOT NULL DEFAULT 1"),
                ("report_sync_json", "TEXT NULL"),
                ("pending_consent_ack", "INTEGER NOT NULL DEFAULT 0"),
                ("active_seconds_today", "INTEGER NOT NULL DEFAULT 0"),
                ("usage_date", "TEXT NOT NULL DEFAULT ''"),
                ("usage_reset_seq", "INTEGER NOT NULL DEFAULT 0"),
                ("quota_locked", "INTEGER NOT NULL DEFAULT 0"),
                ("schedule_locked", "INTEGER NOT NULL DEFAULT 0"),
                ("grace_remaining_seconds", "INTEGER NOT NULL DEFAULT 0"),
                ("grace_reason", "TEXT NOT NULL DEFAULT ''"),
                ("active_warning_level", "INTEGER NULL"),
                ("warned_levels_json", "TEXT NOT NULL DEFAULT '[]'"),
                ("last_wall_epoch", "REAL NOT NULL DEFAULT 0"),
                ("last_monotonic_sec", "REAL NOT NULL DEFAULT 0"),
                ("clock_offset_sec", "REAL NOT NULL DEFAULT 0"),
                ("clock_tamper_count", "INTEGER NOT NULL DEFAULT 0"),
                ("last_tamper_message", "TEXT NULL"),
                ("category_seconds_json", "TEXT NOT NULL DEFAULT '{}'"),
                ("active_category", "TEXT NULL"),
                ("idle_seconds_override", "INTEGER NULL"),
                ("is_idle_paused", "INTEGER NOT NULL DEFAULT 0"),
                ("blocked_popups_json", "TEXT NOT NULL DEFAULT '[]'"),
            ]
            for col_name, col_def in migrations:
                if col_name not in existing_cols:
                    cur.execute(
                        f"ALTER TABLE agent_state ADD COLUMN {col_name} {col_def}"
                    )

            today_str = utc_now().astimezone().strftime("%Y-%m-%d")
            existing = cur.execute(
                "SELECT id, used_minutes_today, active_seconds_today, usage_date FROM agent_state WHERE id = 1"
            ).fetchone()
            if not existing:
                now_iso = utc_iso()
                default_policy = _default_policy_bundle().model_dump_json()
                cur.execute(
                    """
                    INSERT INTO agent_state (
                        id, device_id, device_fingerprint, access_token, refresh_token,
                        policy_version, used_minutes_today, active_seconds_today,
                        usage_date, usage_reset_seq, entertainment_remaining,
                        locked_by_parent, quota_locked, grace_expired, last_server_contact_at,
                        policy_json, active_notice_json, report_sync_json,
                        pending_consent_ack, updated_at
                    ) VALUES (1, 'pc-phong-hoc', '', '', '', 1, 0, 0, ?, 0, 60, 0, 0, 0, ?, ?, NULL, NULL, 0, ?)
                    """,
                    (today_str, now_iso, default_policy, now_iso),
                )
            else:
                if not existing["usage_date"]:
                    cur.execute(
                        "UPDATE agent_state SET usage_date = ? WHERE id = 1",
                        (today_str,),
                    )
                if int(existing["active_seconds_today"] or 0) == 0 and int(existing["used_minutes_today"] or 0) > 0:
                    cur.execute(
                        "UPDATE agent_state SET active_seconds_today = ? WHERE id = 1",
                        (int(existing["used_minutes_today"]) * 60,),
                    )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def get_state_row(self) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM agent_state WHERE id = 1"
            ).fetchone()
            assert row is not None
            data = dict(row)
            for field in ("access_token", "refresh_token", "policy_hmac_key"):
                raw_val = data.get(field)
                if raw_val:
                    try:
                        data[field] = (
                            decrypt_sensitive_field(str(raw_val), self._encryption_key)
                            or ""
                        )
                    except Exception:
                        data[field] = ""
            return data

    def get_policy(self) -> PolicyBundleSchema:
        row = self.get_state_row()
        return PolicyBundleSchema.model_validate_json(row["policy_json"])

    def save_credentials(
        self,
        *,
        device_id: str,
        device_fingerprint: str,
        access_token: str,
        refresh_token: str,
        policy_version: int | None = None,
        child_id: str | None = None,
        policy_hmac_key: str | None = None,
    ) -> None:
        with self._lock:
            now_iso = utc_iso()
            existing = self.get_state_row()
            fp_hash = (
                device_fingerprint
                if (len(device_fingerprint) == 64 and all(c in "0123456789abcdef" for c in device_fingerprint.lower()))
                else (hash_device_secret(device_fingerprint) if device_fingerprint else str(existing.get("device_fingerprint_hash") or ""))
            )
            enc_access = (
                encrypt_sensitive_field(
                    access_token, self._encryption_key, prefer_dpapi=True
                )
                or ""
            )
            enc_refresh = (
                encrypt_sensitive_field(
                    refresh_token, self._encryption_key, prefer_dpapi=True
                )
                or ""
            )
            next_hmac_plain = (
                policy_hmac_key
                if policy_hmac_key is not None and policy_hmac_key != ""
                else str(existing.get("policy_hmac_key") or "")
            )
            enc_hmac = (
                encrypt_sensitive_field(
                    next_hmac_plain, self._encryption_key, prefer_dpapi=True
                )
                or ""
            )
            next_child_id = (
                child_id
                if child_id is not None and child_id != ""
                else str(existing.get("child_id") or "")
            )
            if policy_version is not None:
                self._conn.execute(
                    """
                    UPDATE agent_state
                    SET device_id = ?, child_id = ?, device_fingerprint = ?,
                        device_fingerprint_hash = ?, access_token = ?,
                        refresh_token = ?, policy_hmac_key = ?,
                        policy_version = ?, last_server_contact_at = ?,
                        updated_at = ?
                    WHERE id = 1
                    """,
                    (
                        device_id,
                        next_child_id,
                        fp_hash,
                        fp_hash,
                        enc_access,
                        enc_refresh,
                        enc_hmac,
                        policy_version,
                        now_iso,
                        now_iso,
                    ),
                )
            else:
                self._conn.execute(
                    """
                    UPDATE agent_state
                    SET device_id = ?, child_id = ?, device_fingerprint = ?,
                        device_fingerprint_hash = ?, access_token = ?,
                        refresh_token = ?, policy_hmac_key = ?, updated_at = ?
                    WHERE id = 1
                    """,
                    (
                        device_id,
                        next_child_id,
                        fp_hash,
                        fp_hash,
                        enc_access,
                        enc_refresh,
                        enc_hmac,
                        now_iso,
                    ),
                )
            self._conn.commit()

    def record_signature_failure(self, reason: str = "") -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE agent_state SET policy_signature_valid = 0, updated_at = ? WHERE id = 1",
                (utc_iso(),),
            )
            self._conn.commit()
        if reason:
            self.set_active_notice(
                RemoteCommandNoticeSchema(
                    id=f"sig-{uuid.uuid4().hex[:8]}",
                    type="lock_now",
                    title="Từ chối gói chính sách không hợp lệ",
                    message=reason,
                    sentAt=utc_now().astimezone().strftime("%H:%M"),
                )
            )

    def save_policy(
        self, bundle: PolicyBundleSchema, *, signature_valid: bool = True
    ) -> None:
        with self._lock:
            state = self.get_state_row()
            prev_version = int(state.get("policy_version") or 1)
            prev_reset_seq = int(state.get("usage_reset_seq") or 0)
            pending_ack = bool(state.get("pending_consent_ack"))
            next_pending_ack = 1 if pending_ack else 0

            if pending_ack:
                if bundle.policyVersion > prev_version and bundle.consentPending:
                    next_pending_ack = 0
                else:
                    bundle.consentPending = False

            now_local = utc_now().astimezone()
            today_str = now_local.strftime("%Y-%m-%d")
            next_reset_seq = max(prev_reset_seq, int(getattr(bundle, "usageResetSeq", 0)))

            if int(getattr(bundle, "usageResetSeq", 0)) > prev_reset_seq:
                next_used = 0
                next_active_seconds = 0
                cat_seconds: dict[str, int] = {}
                next_grace_remaining = 0
            else:
                local_used = int(state.get("used_minutes_today") or 0)
                local_seconds = int(state.get("active_seconds_today") or 0)
                bundle_used = max(0, int(getattr(bundle, "usedMinutesToday", 0)))
                next_used = max(local_used, bundle_used)
                next_active_seconds = max(local_seconds, next_used * 60)
                try:
                    cat_seconds = json.loads(state.get("category_seconds_json") or "{}")
                except Exception:
                    cat_seconds = {}
                for cb in bundle.categoryBudgets:
                    cat_seconds[cb.category] = max(
                        int(cat_seconds.get(cb.category, 0) or 0),
                        int(cb.usedSecondsToday or 0),
                    )
                next_grace_remaining = int(state.get("grace_remaining_seconds") or 0)

            bundle.scheduleMatrix = normalize_schedule_matrix(bundle.scheduleMatrix)
            sync_category_budgets(bundle, cat_seconds)

            eff_limit = compute_effective_daily_limit(bundle, now_local)
            bundle.dailyLimitMinutes = eff_limit
            bundle.usedMinutesToday = next_used

            if bundle.limitPausedToday:
                next_quota_locked = False
                next_grace_remaining = 0
            elif next_active_seconds < eff_limit * 60 and next_used < eff_limit:
                next_quota_locked = False
                next_grace_remaining = 0
            else:
                # If quota was already exceeded unless currently inside an active grace period
                next_quota_locked = next_grace_remaining <= 0
            bundle.quotaLocked = next_quota_locked

            schedule_allowed = is_schedule_slot_allowed(bundle.scheduleMatrix, now_local)
            next_schedule_locked = (not schedule_allowed) and (not bundle.limitPausedToday)

            now_iso = utc_iso()
            report_json = state.get("report_sync_json")
            if bundle.reports is not None:
                sync_obj = AgentReportSyncSchema(
                    deviceId=bundle.deviceId,
                    childId=bundle.childId or str(state.get("child_id") or ""),
                    usedMinutesToday=next_used,
                    dailyLimitMinutes=eff_limit,
                    entertainmentRemaining=bundle.entertainmentRemaining,
                    weeklyUsage=bundle.weeklyUsage,
                    reports=bundle.reports,
                    auditLogs=bundle.auditLogs,
                    consentDate=bundle.consentDate,
                    consentPending=bundle.consentPending,
                    consentChangeSummary=bundle.consentChangeSummary,
                    consentAcknowledgedAt=bundle.consentAcknowledgedAt,
                )
                report_json = sync_obj.model_dump_json()

            next_child_id = bundle.childId or str(state.get("child_id") or "")
            self._conn.execute(
                """
                UPDATE agent_state
                SET device_id = ?, child_id = ?, policy_version = ?, policy_signature_valid = ?,
                    used_minutes_today = ?, active_seconds_today = ?, usage_date = ?, usage_reset_seq = ?,
                    entertainment_remaining = ?, locked_by_parent = ?, quota_locked = ?,
                    schedule_locked = ?, grace_remaining_seconds = ?, category_seconds_json = ?,
                    policy_json = ?, report_sync_json = ?, pending_consent_ack = ?, updated_at = ?
                WHERE id = 1
                """,
                (
                    bundle.deviceId,
                    next_child_id,
                    bundle.policyVersion,
                    1 if signature_valid else 0,
                    next_used,
                    next_active_seconds,
                    str(state.get("usage_date") or today_str),
                    next_reset_seq,
                    bundle.entertainmentRemaining,
                    1 if bundle.lockedByParent else 0,
                    1 if next_quota_locked else 0,
                    1 if next_schedule_locked else 0,
                    next_grace_remaining,
                    json.dumps(cat_seconds, ensure_ascii=False),
                    bundle.model_dump_json(),
                    report_json,
                    next_pending_ack,
                    now_iso,
                ),
            )
            self._conn.commit()

    def save_report_sync(self, sync_data: AgentReportSyncSchema) -> None:
        with self._lock:
            state = self.get_state_row()
            pending_ack = bool(state.get("pending_consent_ack"))
            policy = self.get_policy()
            policy.weeklyUsage = sync_data.weeklyUsage
            policy.reports = sync_data.reports
            policy.auditLogs = sync_data.auditLogs
            if sync_data.consentDate:
                policy.consentDate = sync_data.consentDate
            if sync_data.consentAcknowledgedAt:
                policy.consentAcknowledgedAt = sync_data.consentAcknowledgedAt
            if pending_ack:
                sync_data.consentPending = False
                policy.consentPending = False
            else:
                policy.consentPending = sync_data.consentPending
                policy.consentChangeSummary = sync_data.consentChangeSummary

            next_used = max(
                int(state.get("used_minutes_today") or 0),
                sync_data.usedMinutesToday,
            )
            self._conn.execute(
                """
                UPDATE agent_state
                SET used_minutes_today = ?, policy_json = ?, report_sync_json = ?, updated_at = ?
                WHERE id = 1
                """,
                (
                    next_used,
                    policy.model_dump_json(),
                    sync_data.model_dump_json(),
                    utc_iso(),
                ),
            )
            self._conn.commit()

    def get_report_sync(self) -> AgentReportSyncSchema:
        with self._lock:
            state = self.get_state_row()
            policy = self.get_policy()
            raw = state.get("report_sync_json")
            if raw:
                parsed = AgentReportSyncSchema.model_validate_json(raw)
                if bool(state.get("pending_consent_ack")):
                    parsed.consentPending = False
                return parsed

            used_today = int(state.get("used_minutes_today") or 0)
            now_local = utc_now().astimezone()
            today_idx = now_local.weekday()
            weekdays = ["T2", "T3", "T4", "T5", "T6", "T7", "CN"]
            weekly = (
                policy.weeklyUsage
                if policy.weeklyUsage
                else [
                    WeeklyUsageDaySchema(
                        day=label,
                        minutes=used_today if idx == today_idx else 0,
                        overLimit=(
                            used_today > policy.dailyLimitMinutes
                            if idx == today_idx
                            else False
                        ),
                    )
                    for idx, label in enumerate(weekdays)
                ]
            )
            total_mins = sum(d.minutes for d in weekly)
            hours, rem = total_mins // 60, total_mins % 60
            total_str = (
                f"{rem}p"
                if hours == 0
                else f"{hours}g"
                if rem == 0
                else f"{hours}g {rem:02d}p"
            )
            reports = policy.reports or ParentReportSummarySchema(
                weeklyTotalDuration=total_str,
                topWeeklyApps=[],
                categoryDistribution=[],
            )
            return AgentReportSyncSchema(
                deviceId=policy.deviceId,
                usedMinutesToday=used_today,
                dailyLimitMinutes=policy.dailyLimitMinutes,
                entertainmentRemaining=policy.entertainmentRemaining,
                weeklyUsage=weekly,
                reports=reports,
                auditLogs=policy.auditLogs,
                consentDate=policy.consentDate,
                consentPending=False
                if bool(state.get("pending_consent_ack"))
                else policy.consentPending,
                consentChangeSummary=policy.consentChangeSummary,
                consentAcknowledgedAt=policy.consentAcknowledgedAt,
            )

    def acknowledge_consent_locally(
        self, note: str | None = None
    ) -> AgentReportSyncSchema:
        with self._lock:
            now = utc_now()
            local_now = now.astimezone()
            date_str = local_now.strftime("%d/%m/%Y")
            ack_str = local_now.strftime("%H:%M · %d/%m/%Y")

            policy = self.get_policy()
            change_summary = policy.consentChangeSummary
            policy.consentPending = False
            policy.consentDate = date_str
            policy.consentAcknowledgedAt = ack_str

            entry = AuditLogEntrySchema(
                id=f"aud-local-{uuid.uuid4().hex[:8]}",
                deviceId=policy.deviceId,
                actor=f"Bé {policy.childName}",
                action="child_consent_acknowledged",
                summary=(
                    f"Bé {policy.childName} đã xem thay đổi ({change_summary}) và đồng thuận."
                    if change_summary
                    else f"Bé {policy.childName} đã xác nhận đồng thuận chế độ hiện tại."
                ),
                timestampLabel=ack_str,
                details={
                    "changeSummary": change_summary,
                    "note": (note or "").strip() or None,
                    "policyVersion": policy.policyVersion,
                    "consentDate": date_str,
                    "acknowledgedAt": ack_str,
                },
                createdAt=utc_iso(now),
            )
            policy.auditLogs = [entry, *policy.auditLogs][:50]

            sync_data = self.get_report_sync()
            sync_data.consentPending = False
            sync_data.consentDate = date_str
            sync_data.consentAcknowledgedAt = ack_str
            sync_data.auditLogs = policy.auditLogs

            self._conn.execute(
                """
                UPDATE agent_state
                SET policy_json = ?, report_sync_json = ?, pending_consent_ack = 1, updated_at = ?
                WHERE id = 1
                """,
                (
                    policy.model_dump_json(),
                    sync_data.model_dump_json(),
                    utc_iso(now),
                ),
            )
            self._conn.commit()
            return sync_data

    def mark_consent_synced(self, sync_data: AgentReportSyncSchema) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE agent_state SET pending_consent_ack = 0 WHERE id = 1"
            )
            self._conn.commit()
            self.save_report_sync(sync_data)

    def mark_server_contact(self, now: datetime | None = None) -> bool:
        """Updates last_server_contact_at and clears grace_expired; returns True if recovered from fail-open."""
        with self._lock:
            row = self.get_state_row()
            was_expired = bool(row["grace_expired"])
            now_iso = utc_iso(now)
            self._conn.execute(
                """
                UPDATE agent_state
                SET last_server_contact_at = ?, grace_expired = 0, updated_at = ?
                WHERE id = 1
                """,
                (now_iso, now_iso),
            )
            self._conn.commit()
            return was_expired

    def set_last_server_contact_at(self, dt: datetime) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE agent_state SET last_server_contact_at = ?, updated_at = ? WHERE id = 1",
                (utc_iso(dt), utc_iso()),
            )
            self._conn.commit()

    def set_grace_expired(self, expired: bool) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE agent_state SET grace_expired = ?, updated_at = ? WHERE id = 1",
                (1 if expired else 0, utc_iso()),
            )
            self._conn.commit()

    def set_locked_by_parent(self, locked: bool) -> None:
        with self._lock:
            state = self.get_state_row()
            policy = self.get_policy()
            policy.lockedByParent = locked
            next_quota_locked = int(state.get("quota_locked") or 0)
            if not locked and next_quota_locked:
                # Parent unlocked a quota-locked device -> pause daily limit for today so it stays unlocked
                next_quota_locked = 0
                policy.quotaLocked = False
                policy.limitPausedToday = True
            self._conn.execute(
                """
                UPDATE agent_state
                SET locked_by_parent = ?, quota_locked = ?, policy_json = ?, updated_at = ?
                WHERE id = 1
                """,
                (1 if locked else 0, next_quota_locked, policy.model_dump_json(), utc_iso()),
            )
            self._conn.commit()

    def add_bonus_minutes(self, delta: int) -> None:
        with self._lock:
            state = self.get_state_row()
            policy = self.get_policy()
            policy.bonusMinutes += delta
            policy.dailyLimitMinutes = compute_effective_daily_limit(policy)
            policy.entertainmentRemaining += delta
            active_sec = int(state.get("active_seconds_today") or 0)
            used_min = int(state.get("used_minutes_today") or 0)
            below_limit = (
                active_sec < policy.dailyLimitMinutes * 60
                and used_min < policy.dailyLimitMinutes
            )
            next_quota_locked = (
                0
                if (policy.limitPausedToday or below_limit)
                else int(state.get("quota_locked") or 0)
            )
            next_grace = (
                0
                if (policy.limitPausedToday or below_limit)
                else int(state.get("grace_remaining_seconds") or 0)
            )
            policy.quotaLocked = bool(next_quota_locked)
            self._conn.execute(
                """
                UPDATE agent_state
                SET entertainment_remaining = ?, quota_locked = ?, grace_remaining_seconds = ?,
                    policy_json = ?, updated_at = ?
                WHERE id = 1
                """,
                (
                    policy.entertainmentRemaining,
                    next_quota_locked,
                    next_grace,
                    policy.model_dump_json(),
                    utc_iso(),
                ),
            )
            self._conn.commit()

    def set_limit_paused_today(self, paused: bool) -> None:
        with self._lock:
            state = self.get_state_row()
            policy = self.get_policy()
            policy.limitPausedToday = paused
            next_quota_locked = (
                0 if paused else int(state.get("quota_locked") or 0)
            )
            next_grace = 0 if paused else int(state.get("grace_remaining_seconds") or 0)
            next_sched = 0 if paused else int(state.get("schedule_locked") or 0)
            policy.quotaLocked = bool(next_quota_locked)
            self._conn.execute(
                """
                UPDATE agent_state
                SET quota_locked = ?, schedule_locked = ?, grace_remaining_seconds = ?,
                    policy_json = ?, updated_at = ?
                WHERE id = 1
                """,
                (next_quota_locked, next_sched, next_grace, policy.model_dump_json(), utc_iso()),
            )
            self._conn.commit()

    def increment_usage_minutes(self, minutes: int) -> int:
        res = self.advance_usage_tick(max(0, minutes) * 60)
        return int(res["used_minutes_today"])

    def advance_usage_tick(
        self,
        elapsed_seconds: int,
        *,
        now: datetime | None = None,
        mono_now: float | None = None,
        idle_seconds: float | None = None,
        active_category: AppCategory | None = None,
        apply_grace: bool = False,
        fail_open_active: bool = False,
    ) -> dict[str, Any]:
        with self._lock:
            current = now or utc_now()
            current_epoch = current.timestamp()

            state = self.get_state_row()
            policy = self.get_policy()

            last_wall_epoch = float(state.get("last_wall_epoch") or 0.0)
            last_mono = float(state.get("last_monotonic_sec") or 0.0)
            tamper_count = int(state.get("clock_tamper_count") or 0)
            last_tamper_msg = state.get("last_tamper_message")
            # Độ lệch đã biết giữa giờ đáng tin và đồng hồ Windows (vd. trẻ lùi 3 giờ
            # -> offset = +10800). Cộng bù vào mỗi lần so sánh để MỘT lần chỉnh giờ
            # chỉ bị đếm MỘT lần (trước đây mỗi giây lại đếm thêm 1 và gửi thêm 1 sự kiện).
            clock_offset = float(state.get("clock_offset_sec") or 0.0)
            adjusted_epoch = current_epoch + clock_offset

            clock_tampered = False
            tamper_jump_seconds = 0
            trusted_epoch = adjusted_epoch

            if last_wall_epoch > 0:
                wall_delta = adjusted_epoch - last_wall_epoch
                if wall_delta < -30:
                    clock_tampered = True
                    tamper_jump_seconds = int(round(wall_delta))
                    mono_delta = (
                        max(0.0, float(mono_now) - last_mono)
                        if (mono_now is not None and last_mono > 0 and mono_now >= last_mono)
                        else float(max(0, elapsed_seconds))
                    )
                    trusted_epoch = last_wall_epoch + mono_delta
                elif (
                    mono_now is not None
                    and last_mono > 0
                    and mono_now >= last_mono
                ):
                    mono_delta = float(mono_now) - last_mono
                    if abs(wall_delta - mono_delta) > 120:
                        clock_tampered = True
                        tamper_jump_seconds = int(round(wall_delta - mono_delta))
                        trusted_epoch = last_wall_epoch + mono_delta

            trusted_dt = datetime.fromtimestamp(trusted_epoch, tz=current.tzinfo or utc_now().tzinfo)
            local_now = trusted_dt.astimezone()
            stored_date = str(state.get("usage_date") or "")
            today_str = local_now.strftime("%Y-%m-%d")

            if clock_tampered:
                clock_offset = trusted_epoch - current_epoch
                if stored_date:
                    today_str = stored_date
                tamper_count += 1
                direction = "lùi" if tamper_jump_seconds < 0 else "tiến"
                abs_mins = max(1, abs(tamper_jump_seconds) // 60)
                hours_part = abs_mins // 60
                rem_mins = abs_mins % 60
                span_label = (
                    f"{hours_part} giờ {rem_mins} phút"
                    if hours_part > 0 and rem_mins > 0
                    else f"{hours_part} giờ"
                    if hours_part > 0
                    else f"{abs_mins} phút"
                )
                last_tamper_msg = (
                    f"Phát hiện chỉnh đồng hồ hệ thống {direction} ~{span_label} "
                    f"lúc {local_now.strftime('%H:%M %d/%m/%Y')}. Hạn mức được bảo vệ bằng đồng hồ đơn điệu."
                )
                self.enqueue_event(
                    TelemetryEventInput(
                        idempotencyKey=new_idempotency_key("clock-tamper"),
                        eventType="clock_tamper_detected",
                        occurredAt=utc_iso(trusted_dt),
                        durationMinutes=0,
                        details={
                            "jumpSeconds": tamper_jump_seconds,
                            "direction": "backward" if tamper_jump_seconds < 0 else "forward",
                            "summary": last_tamper_msg,
                            "tamperCount": tamper_count,
                        },
                    )
                )

            next_wall_epoch = trusted_epoch
            next_mono = (
                float(mono_now)
                if mono_now is not None
                else (last_mono + max(0.0, float(elapsed_seconds)) if last_mono > 0 else 0.0)
            )

            prev_active_seconds = int(state.get("active_seconds_today") or 0)
            prev_minutes = int(state.get("used_minutes_today") or 0)
            was_quota_locked = bool(state.get("quota_locked"))
            was_schedule_locked = bool(state.get("schedule_locked"))
            prev_grace_remaining = int(state.get("grace_remaining_seconds") or 0)
            try:
                cat_seconds: dict[str, int] = json.loads(
                    state.get("category_seconds_json") or "{}"
                )
            except Exception:
                cat_seconds = {}
            try:
                warned_levels: list[int] = json.loads(
                    state.get("warned_levels_json") or "[]"
                )
            except Exception:
                warned_levels = []

            # Calendar day rollover ONLY if NOT tampered and day legitimately moved forward
            if not clock_tampered and stored_date and stored_date != today_str:
                prev_active_seconds = 0
                prev_minutes = 0
                was_quota_locked = False
                was_schedule_locked = False
                prev_grace_remaining = 0
                cat_seconds = {}
                warned_levels = []
                policy.limitPausedToday = False
                policy.bonusMinutes = 0
                policy.quotaLocked = False

            eff_limit = compute_effective_daily_limit(policy, local_now)
            policy.dailyLimitMinutes = eff_limit
            limit_seconds = eff_limit * 60

            locked_by_parent = bool(state.get("locked_by_parent"))
            paused = bool(policy.limitPausedToday) or fail_open_active

            # 7x48 weekly schedule check
            schedule_allowed = is_schedule_slot_allowed(policy.scheduleMatrix, local_now)
            next_schedule_locked = (not schedule_allowed) and (not paused)
            if next_schedule_locked and not was_schedule_locked:
                self.enqueue_event(
                    TelemetryEventInput(
                        idempotencyKey=new_idempotency_key("sched-lock"),
                        eventType="schedule_locked",
                        occurredAt=utc_iso(trusted_dt),
                        durationMinutes=0,
                        details={
                            "dayIndex": local_now.weekday(),
                            "slotIndex": local_now.hour * 2 + (1 if local_now.minute >= 30 else 0),
                            "timeLabel": local_now.strftime("%H:%M"),
                        },
                    )
                )
                self.set_active_notice(
                    RemoteCommandNoticeSchema(
                        id=f"sched-{uuid.uuid4().hex[:8]}",
                        type="lock_now",
                        title="Ngoài khung giờ cho phép",
                        message=(
                            f"Hiện tại ({local_now.strftime('%H:%M')}) nằm ngoài khung giờ được phép trên lịch tuần 7×48. "
                            "Máy tạm khóa — cuộc gọi khẩn cấp (111, 112, 113, 114, 115) vẫn luôn mở."
                        ),
                        sentAt=local_now.strftime("%H:%M"),
                    )
                )
            elif was_schedule_locked and not next_schedule_locked:
                self.enqueue_event(
                    TelemetryEventInput(
                        idempotencyKey=new_idempotency_key("sched-unlock"),
                        eventType="schedule_unlocked",
                        occurredAt=utc_iso(trusted_dt),
                        durationMinutes=0,
                        details={"timeLabel": local_now.strftime("%H:%M")},
                    )
                )

            # Idle check (> 5 minutes = 300s without input)
            override_idle = state.get("idle_seconds_override")
            effective_idle = int(
                override_idle if override_idle is not None else (idle_seconds or 0)
            )
            is_idle_paused = effective_idle > 300

            effective_category = active_category or state.get("active_category")

            counting_active = (
                not locked_by_parent
                and not was_quota_locked
                and not next_schedule_locked
                and not paused
                and not is_idle_paused
                and elapsed_seconds > 0
            )

            next_active_seconds = prev_active_seconds
            if counting_active and prev_grace_remaining <= 0:
                next_active_seconds = prev_active_seconds + int(elapsed_seconds)
                if effective_category:
                    prev_cat_sec = int(cat_seconds.get(str(effective_category), 0) or 0)
                    cat_seconds[str(effective_category)] = prev_cat_sec + int(
                        elapsed_seconds
                    )

            updated_budgets = sync_category_budgets(policy, cat_seconds)
            if counting_active and prev_grace_remaining <= 0 and effective_category:
                for b in updated_budgets:
                    if b.category == effective_category and b.locked:
                        prev_b_sec = cat_seconds.get(b.category, 0) - int(elapsed_seconds)
                        if b.dailyLimitMinutes is not None and prev_b_sec < b.dailyLimitMinutes * 60:
                            self.enqueue_event(
                                TelemetryEventInput(
                                    idempotencyKey=new_idempotency_key("cat-lock"),
                                    eventType="category_locked",
                                    occurredAt=utc_iso(trusted_dt),
                                    durationMinutes=b.usedMinutesToday,
                                    appName=b.category,
                                    domainCategory=b.category,
                                    details={
                                        "category": b.category,
                                        "limitMinutes": b.dailyLimitMinutes,
                                        "usedSeconds": b.usedSecondsToday,
                                    },
                                )
                            )

            next_minutes = max(
                prev_minutes if (stored_date == today_str or not stored_date or clock_tampered) else 0,
                next_active_seconds // 60,
            )

            quota_just_triggered = False
            next_grace_remaining = prev_grace_remaining
            next_quota_locked = was_quota_locked

            if paused:
                next_quota_locked = False
                next_grace_remaining = 0
            elif prev_grace_remaining > 0:
                # Currently inside 60s save-work grace period
                next_grace_remaining = max(0, prev_grace_remaining - max(0, int(elapsed_seconds)))
                if next_grace_remaining == 0:
                    next_quota_locked = True
                    quota_just_triggered = True
                    self.enqueue_event(
                        TelemetryEventInput(
                            idempotencyKey=new_idempotency_key("grace-exp"),
                            eventType="grace_expired",
                            occurredAt=utc_iso(trusted_dt),
                            durationMinutes=next_minutes,
                            details={"graceSeconds": policy.gracePeriodSeconds},
                        )
                    )
                else:
                    next_quota_locked = False
            elif next_active_seconds >= limit_seconds or next_minutes >= eff_limit:
                if (
                    apply_grace
                    and not was_quota_locked
                    and int(getattr(policy, "gracePeriodSeconds", 60) or 0) > 0
                ):
                    grace_secs = int(getattr(policy, "gracePeriodSeconds", 60))
                    next_grace_remaining = grace_secs
                    next_quota_locked = False
                    self.enqueue_event(
                        TelemetryEventInput(
                            idempotencyKey=new_idempotency_key("grace-start"),
                            eventType="grace_started",
                            occurredAt=utc_iso(trusted_dt),
                            durationMinutes=next_minutes,
                            details={"graceSeconds": grace_secs},
                        )
                    )
                    self.set_active_notice(
                        RemoteCommandNoticeSchema(
                            id=f"grace-{uuid.uuid4().hex[:8]}",
                            type="break_15",
                            title="Hết giờ — Còn 60 giây ân hạn để lưu bài",
                            message=(
                                "Hạn mức hôm nay vừa hết. Hệ thống cho con thêm 60 giây để lưu bài học/tài liệu trước khi tự động khóa máy."
                            ),
                            sentAt=local_now.strftime("%H:%M"),
                        )
                    )
                else:
                    next_quota_locked = True
                    if not was_quota_locked:
                        quota_just_triggered = True
            else:
                next_quota_locked = False
                next_grace_remaining = 0

            remaining_seconds = (
                0 if next_quota_locked else max(0, limit_seconds - next_active_seconds)
            )
            warning_level = compute_warning_level(
                remaining_seconds,
                next_grace_remaining,
                next_quota_locked,
                paused or locked_by_parent or next_schedule_locked,
            )
            if warning_level in (10, 5, 1) and warning_level not in warned_levels:
                warned_levels.append(warning_level)
                self.set_active_notice(
                    RemoteCommandNoticeSchema(
                        id=f"warn-{warning_level}-{uuid.uuid4().hex[:6]}",
                        type="break_15",
                        title=f"Cảnh báo còn {warning_level} phút sử dụng",
                        message=(
                            f"Thời gian sử dụng máy hôm nay chỉ còn {warning_level} phút. "
                            "Con hãy chuẩn bị lưu bài và hoàn tất công việc nhé."
                        ),
                        sentAt=local_now.strftime("%H:%M"),
                    )
                )

            policy.quotaLocked = next_quota_locked
            policy.usedMinutesToday = next_minutes

            delta_minutes = max(0, next_minutes - prev_minutes)
            if delta_minutes > 0:
                self.enqueue_event(
                    TelemetryEventInput(
                        idempotencyKey=new_idempotency_key("usage"),
                        eventType="usage_tick",
                        occurredAt=utc_iso(trusted_dt),
                        durationMinutes=delta_minutes,
                        appName="Thời gian màn hình",
                        domainCategory=str(effective_category or "Học tập"),
                        details={
                            "activeSecondsToday": next_active_seconds,
                            "dailyLimitMinutes": eff_limit,
                            "categorySeconds": cat_seconds,
                        },
                    )
                )

            if quota_just_triggered:
                self.enqueue_event(
                    TelemetryEventInput(
                        idempotencyKey=new_idempotency_key("quota-lock"),
                        eventType="quota_locked",
                        occurredAt=utc_iso(trusted_dt),
                        durationMinutes=next_minutes,
                        details={
                            "dailyLimitMinutes": eff_limit,
                            "activeSecondsToday": next_active_seconds,
                            "usedMinutesToday": next_minutes,
                        },
                    )
                )
                self.set_active_notice(
                    RemoteCommandNoticeSchema(
                        id=f"quota-{uuid.uuid4().hex[:8]}",
                        type="lock_now",
                        title="Hết hạn mức sử dụng hôm nay",
                        message=(
                            f"Con đã dùng đủ hạn mức {eff_limit} phút hôm nay. "
                            "Máy tạm khóa theo quy tắc gia đình — cuộc gọi khẩn cấp (111, 112, 113, 114, 115) vẫn luôn mở."
                        ),
                        sentAt=local_now.strftime("%H:%M"),
                    )
                )
            elif was_quota_locked and not next_quota_locked and next_grace_remaining == 0:
                self.enqueue_event(
                    TelemetryEventInput(
                        idempotencyKey=new_idempotency_key("quota-unlock"),
                        eventType="quota_unlocked",
                        occurredAt=utc_iso(trusted_dt),
                        durationMinutes=0,
                        details={"dailyLimitMinutes": eff_limit},
                    )
                )

            self._conn.execute(
                """
                UPDATE agent_state
                SET used_minutes_today = ?, active_seconds_today = ?, usage_date = ?,
                    quota_locked = ?, schedule_locked = ?, grace_remaining_seconds = ?,
                    active_warning_level = ?, warned_levels_json = ?,
                    last_wall_epoch = ?, last_monotonic_sec = ?, clock_offset_sec = ?,
                    clock_tamper_count = ?, last_tamper_message = ?,
                    category_seconds_json = ?, active_category = ?,
                    is_idle_paused = ?, policy_json = ?, updated_at = ?
                WHERE id = 1
                """,
                (
                    next_minutes,
                    next_active_seconds,
                    today_str,
                    1 if next_quota_locked else 0,
                    1 if next_schedule_locked else 0,
                    next_grace_remaining,
                    warning_level,
                    json.dumps(warned_levels),
                    next_wall_epoch,
                    next_mono,
                    clock_offset,
                    tamper_count,
                    last_tamper_msg,
                    json.dumps(cat_seconds, ensure_ascii=False),
                    effective_category,
                    1 if is_idle_paused else 0,
                    policy.model_dump_json(),
                    utc_iso(trusted_dt),
                ),
            )
            self._conn.commit()
            return {
                "used_minutes_today": next_minutes,
                "active_seconds_today": next_active_seconds,
                "daily_limit_minutes": eff_limit,
                "remaining_seconds_today": remaining_seconds,
                "quota_locked": next_quota_locked,
                "quota_just_triggered": quota_just_triggered,
                "schedule_locked": next_schedule_locked,
                "grace_remaining_seconds": next_grace_remaining,
                "active_warning_level": warning_level,
                "is_idle_paused": is_idle_paused,
                "idle_seconds": effective_idle,
                "clock_tampered": clock_tampered,
                "clock_tamper_count": tamper_count,
                "category_seconds": cat_seconds,
            }

    def simulate_demo_state(
        self, action: str, *, value: Any = None, category: AppCategory | None = None
    ) -> dict[str, Any]:
        """Helper for deterministic demo & unit verification of warnings, grace, idle, clock tamper, schedule & category budgets."""
        with self._lock:
            state = self.get_state_row()
            policy = self.get_policy()
            now = utc_now()
            local_now = now.astimezone()
            eff_limit = compute_effective_daily_limit(policy, local_now)
            limit_sec = eff_limit * 60

            if action == "set_remaining_seconds":
                rem_sec = max(1, int(value or 60))
                target_sec = max(0, limit_sec - rem_sec)
                self._conn.execute(
                    """
                    UPDATE agent_state
                    SET active_seconds_today = ?, used_minutes_today = ?,
                        quota_locked = 0, grace_remaining_seconds = 0,
                        warned_levels_json = '[]', idle_seconds_override = NULL,
                        is_idle_paused = 0, updated_at = ?
                    WHERE id = 1
                    """,
                    (target_sec, target_sec // 60, utc_iso(now)),
                )
                self._conn.commit()
                return self.advance_usage_tick(0, now=now, apply_grace=True)

            if action == "trigger_grace":
                self._conn.execute(
                    """
                    UPDATE agent_state
                    SET active_seconds_today = ?, used_minutes_today = ?,
                        quota_locked = 0, grace_remaining_seconds = 0,
                        idle_seconds_override = NULL, is_idle_paused = 0, updated_at = ?
                    WHERE id = 1
                    """,
                    (limit_sec, eff_limit, utc_iso(now)),
                )
                self._conn.commit()
                return self.advance_usage_tick(0, now=now, apply_grace=True)

            if action == "fast_forward_grace":
                secs = max(1, int(value or 60))
                return self.advance_usage_tick(secs, now=now, apply_grace=True)

            if action == "clock_jump":
                jump_sec = int(value if value is not None else -10800)
                base_epoch = float(state.get("last_wall_epoch") or now.timestamp())
                self._conn.execute(
                    "UPDATE agent_state SET last_wall_epoch = ? WHERE id = 1",
                    (base_epoch,),
                )
                self._conn.commit()
                tampered_dt = datetime.fromtimestamp(base_epoch + jump_sec, tz=now.tzinfo)
                return self.advance_usage_tick(5, now=tampered_dt, apply_grace=True)

            if action == "set_idle_seconds":
                idle_val = None if value is None else max(0, int(value))
                self._conn.execute(
                    "UPDATE agent_state SET idle_seconds_override = ? WHERE id = 1",
                    (idle_val,),
                )
                self._conn.commit()
                return self.advance_usage_tick(0, now=now, idle_seconds=idle_val or 0, apply_grace=True)

            if action == "set_active_category":
                self._conn.execute(
                    "UPDATE agent_state SET active_category = ? WHERE id = 1",
                    (category,),
                )
                self._conn.commit()
                return self.advance_usage_tick(0, now=now, active_category=category, apply_grace=True)

            if action == "advance_category_seconds":
                secs = max(1, int(value or 60))
                cat = category or state.get("active_category") or "Game"
                return self.advance_usage_tick(secs, now=now, active_category=cat, apply_grace=True)

            if action == "simulate_renamed_process":
                demo_sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                popup = BlockedProcessPopupSchema(
                    id=f"pop-{uuid.uuid4().hex[:8]}",
                    appId="app-puzzle",
                    appName="Game xếp hình (nhận diện tệp đã đổi tên notepad.exe → game.exe)",
                    processName="game.exe",
                    executablePath="C:\\Users\\An\\Desktop\\game.exe",
                    matchedBy="sha256",
                    matchedSha256=demo_sha,
                    pid=4812,
                    reason="Phát hiện mã băm SHA-256 trùng với tệp thực thi bị chặn (kể cả khi đổi tên notepad.exe thành game.exe). Tiến trình đã được đóng an toàn.",
                    durationLabel="Theo quy tắc hiện tại",
                    occurredAt=utc_iso(now),
                    terminated=True,
                    acknowledged=False,
                )
                self.record_blocked_popup(popup)
                self.enqueue_event(
                    TelemetryEventInput(
                        idempotencyKey=new_idempotency_key("proc-rename"),
                        eventType="process_renamed_detected",
                        occurredAt=utc_iso(now),
                        appName="game.exe",
                        details={
                            "matchedBy": "sha256",
                            "matchedSha256": demo_sha,
                            "summary": "Chặn tiến trình game.exe (đổi tên từ notepad.exe) nhờ đối chiếu SHA-256 và hiển thị hộp thoại giải thích.",
                        },
                    )
                )
                return {
                    **self.advance_usage_tick(0, now=now, apply_grace=True),
                    "blockedPopup": popup.model_dump(),
                }

            return self.advance_usage_tick(0, now=now, apply_grace=True)

    def list_blocked_popups(self) -> list[BlockedProcessPopupSchema]:
        with self._lock:
            row = self.get_state_row()
            raw = row.get("blocked_popups_json") or "[]"
            try:
                parsed = json.loads(raw)
                if not isinstance(parsed, list):
                    return []
                return [BlockedProcessPopupSchema.model_validate(item) for item in parsed]
            except Exception:
                return []

    def record_blocked_popup(self, popup: BlockedProcessPopupSchema) -> bool:
        with self._lock:
            current = self.list_blocked_popups()
            # Deduplicate active unacknowledged popup for same app + process name
            for existing in current:
                if (
                    not existing.acknowledged
                    and existing.appId == popup.appId
                    and existing.processName.lower() == popup.processName.lower()
                ):
                    return False
            next_list = [popup, *current][:15]
            self._conn.execute(
                "UPDATE agent_state SET blocked_popups_json = ?, updated_at = ? WHERE id = 1",
                (json.dumps([p.model_dump() for p in next_list], ensure_ascii=False), utc_iso()),
            )
            self._conn.commit()
            return True

    def acknowledge_blocked_popup(self, popup_id: str) -> list[BlockedProcessPopupSchema]:
        with self._lock:
            current = self.list_blocked_popups()
            updated: list[BlockedProcessPopupSchema] = []
            for p in current:
                if p.id == popup_id:
                    p.acknowledged = True
                updated.append(p)
            self._conn.execute(
                "UPDATE agent_state SET blocked_popups_json = ?, updated_at = ? WHERE id = 1",
                (json.dumps([p.model_dump() for p in updated], ensure_ascii=False), utc_iso()),
            )
            self._conn.commit()
            return updated

    def update_local_task_status(
        self, task_id: str, status: str, child_note: str | None = None
    ) -> TaskRewardSchema | None:
        with self._lock:
            policy = self.get_policy()
            updated_task: TaskRewardSchema | None = None
            next_tasks: list[TaskRewardSchema] = []
            for t in policy.tasks:
                if t.id == task_id:
                    t.status = status  # type: ignore[assignment]
                    if child_note is not None:
                        t.childNote = child_note
                    if status == "submitted":
                        t.completedAt = utc_iso()
                    updated_task = t
                next_tasks.append(t)
            if updated_task is not None:
                policy.tasks = next_tasks
                self._conn.execute(
                    "UPDATE agent_state SET policy_json = ?, updated_at = ? WHERE id = 1",
                    (policy.model_dump_json(), utc_iso()),
                )
                self._conn.commit()
            return updated_task

    def set_active_notice(self, notice: RemoteCommandNoticeSchema | None) -> None:
        with self._lock:
            raw = notice.model_dump_json() if notice else None
            self._conn.execute(
                "UPDATE agent_state SET active_notice_json = ?, updated_at = ? WHERE id = 1",
                (raw, utc_iso()),
            )
            self._conn.commit()

    def get_active_notice(self) -> RemoteCommandNoticeSchema | None:
        row = self.get_state_row()
        raw = row.get("active_notice_json")
        if not raw:
            return None
        return RemoteCommandNoticeSchema.model_validate_json(raw)

    def enqueue_event(self, event: TelemetryEventInput) -> bool:
        """Inserts event into offline WAL buffer; returns False if idempotency_key already buffered."""
        with self._lock:
            sanitized_details = dict(event.details or {})
            for dom_key in ("domain", "url"):
                if dom_key in sanitized_details and isinstance(sanitized_details[dom_key], str):
                    sanitized_details[dom_key] = extract_second_level_domain(
                        sanitized_details[dom_key]
                    )
            clean_subject = (
                normalize_activity_subject(event.subject, event.eventType)
                if event.subject
                else None
            )
            clean_app = (
                normalize_activity_subject(event.appName, event.eventType)
                if event.appName
                else None
            )
            try:
                self._conn.execute(
                    """
                    INSERT INTO buffered_events (
                        idempotency_key, event_type, occurred_at,
                        duration_minutes, app_name, domain_category, details_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event.idempotencyKey,
                        event.eventType,
                        event.occurredAt,
                        event.durationMinutes,
                        clean_app or clean_subject,
                        event.domainCategory,
                        json.dumps(sanitized_details, ensure_ascii=False),
                    ),
                )
                self._conn.commit()
                return True
            except sqlite3.IntegrityError:
                return False

    def enqueue_activity_event(
        self,
        *,
        event_type: str,
        subject: str,
        duration_sec: int = 0,
        occurred_at: str | None = None,
        idempotency_key: str | None = None,
    ) -> bool:
        """Records a strict 7-field activity event with SLD/app-name sanitization in local WAL cache."""
        with self._lock:
            state = self.get_state_row()
            device_id = str(state.get("device_id") or "pc-phong-hoc")
            child_id = str(state.get("child_id") or device_id)
            policy_id = f"pol-{device_id}-v{int(state.get('policy_version') or 1)}"
            record = build_strict_activity_event(
                ts=occurred_at or utc_iso(),
                device_id=device_id,
                child_id=child_id,
                event_type=event_type,
                subject=subject,
                duration_sec=duration_sec,
                policy_id=policy_id,
            )
            idem = idempotency_key or new_idempotency_key("act")
            try:
                self._conn.execute(
                    """
                    INSERT INTO activity_events (
                        idempotency_key, ts, device_id, child_id,
                        type, subject, duration_sec, policy_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        idem,
                        record.ts,
                        record.device_id,
                        record.child_id,
                        record.type,
                        record.subject,
                        record.duration_sec,
                        record.policy_id,
                    ),
                )
                self._conn.commit()
                return True
            except sqlite3.IntegrityError:
                return False

    def get_unsynced_activity_events(
        self, limit: int = 100
    ) -> list[tuple[str, ActivityEventSchema]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT idempotency_key, ts, device_id, child_id, type, subject, duration_sec, policy_id
                FROM activity_events
                WHERE synced_at IS NULL
                ORDER BY id ASC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            out: list[tuple[str, ActivityEventSchema]] = []
            for r in rows:
                out.append(
                    (
                        str(r["idempotency_key"]),
                        ActivityEventSchema(
                            ts=r["ts"],
                            device_id=r["device_id"],
                            child_id=r["child_id"],
                            type=r["type"],
                            subject=r["subject"],
                            duration_sec=int(r["duration_sec"]),
                            policy_id=r["policy_id"],
                        ),
                    )
                )
            return out

    def mark_activity_events_synced(self, idempotency_keys: list[str]) -> None:
        if not idempotency_keys:
            return
        with self._lock:
            now_iso = utc_iso()
            placeholders = ",".join("?" for _ in idempotency_keys)
            self._conn.execute(
                f"UPDATE activity_events SET synced_at = ? WHERE idempotency_key IN ({placeholders})",
                [now_iso, *idempotency_keys],
            )
            self._conn.commit()

    def purge_expired_records(self, retention_days: int = 90) -> dict[str, int]:
        """Deletes local WAL records older than `retention_days` (default 90 days)."""
        with self._lock:
            cutoff = utc_iso(utc_now() - timedelta(days=max(1, int(retention_days))))
            c1 = self._conn.execute(
                "DELETE FROM buffered_events WHERE occurred_at < ?", (cutoff,)
            ).rowcount
            c2 = self._conn.execute(
                "DELETE FROM activity_events WHERE ts < ?", (cutoff,)
            ).rowcount
            c3 = self._conn.execute(
                "DELETE FROM local_requests WHERE created_at < ?", (cutoff,)
            ).rowcount
            self._conn.commit()
            return {
                "bufferedEventsDeleted": int(c1 or 0),
                "activityEventsDeleted": int(c2 or 0),
                "requestsDeleted": int(c3 or 0),
            }

    def wipe_child_data(self) -> dict[str, int]:
        """
        Immediately erases all child activity, telemetry, requests, and cached reports
        on the local Agent while keeping device pairing credentials intact.
        """
        with self._lock:
            c1 = self._conn.execute("DELETE FROM buffered_events").rowcount
            c2 = self._conn.execute("DELETE FROM activity_events").rowcount
            c3 = self._conn.execute("DELETE FROM local_requests").rowcount
            policy = self.get_policy()
            policy.usedMinutesToday = 0
            policy.weeklyUsage = []
            policy.reports = None
            policy.auditLogs = []
            policy.tasks = []
            self._conn.execute(
                """
                UPDATE agent_state
                SET used_minutes_today = 0,
                    active_seconds_today = 0,
                    category_seconds_json = '{}',
                    blocked_popups_json = '[]',
                    report_sync_json = NULL,
                    active_notice_json = NULL,
                    pending_consent_ack = 0,
                    policy_json = ?,
                    updated_at = ?
                WHERE id = 1
                """,
                (policy.model_dump_json(), utc_iso()),
            )
            self._conn.commit()
            return {
                "bufferedEventsDeleted": int(c1 or 0),
                "activityEventsDeleted": int(c2 or 0),
                "requestsDeleted": int(c3 or 0),
            }

    def get_unsynced_events(self, limit: int = 100) -> list[TelemetryEventInput]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT idempotency_key, event_type, occurred_at, duration_minutes,
                       app_name, domain_category, details_json
                FROM buffered_events
                WHERE synced_at IS NULL
                ORDER BY id ASC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            events: list[TelemetryEventInput] = []
            for r in rows:
                events.append(
                    TelemetryEventInput(
                        idempotencyKey=r["idempotency_key"],
                        eventType=r["event_type"],
                        occurredAt=r["occurred_at"],
                        durationMinutes=int(r["duration_minutes"]),
                        appName=r["app_name"],
                        domainCategory=r["domain_category"],
                        details=json.loads(r["details_json"] or "{}"),
                    )
                )
            return events

    def fetch_pending_events(
        self, limit: int = 100
    ) -> list[tuple[str, TelemetryEventInput]]:
        events = self.get_unsynced_events(limit=limit)
        return [(ev.idempotencyKey, ev) for ev in events]

    def count_unsynced_events(self) -> int:
        with self._lock:
            row1 = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM buffered_events WHERE synced_at IS NULL"
            ).fetchone()
            row2 = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM activity_events WHERE synced_at IS NULL"
            ).fetchone()
            return (int(row1["cnt"]) if row1 else 0) + (int(row2["cnt"]) if row2 else 0)

    def mark_events_synced(self, idempotency_keys: list[str]) -> None:
        if not idempotency_keys:
            return
        with self._lock:
            now_iso = utc_iso()
            placeholders = ",".join("?" for _ in idempotency_keys)
            self._conn.execute(
                f"UPDATE buffered_events SET synced_at = ? WHERE idempotency_key IN ({placeholders})",
                [now_iso, *idempotency_keys],
            )
            self._conn.commit()

    def save_local_request(
        self, req: ChildRequestSchema, *, synced_to_server: bool
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO local_requests (id, payload_json, synced_to_server, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (req.id, req.model_dump_json(), 1 if synced_to_server else 0, utc_iso()),
            )
            self._conn.commit()

    def list_local_requests(self) -> list[ChildRequestSchema]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload_json FROM local_requests ORDER BY created_at DESC"
            ).fetchall()
            return [ChildRequestSchema.model_validate_json(r["payload_json"]) for r in rows]

    def list_unsynced_requests(self) -> list[ChildRequestSchema]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload_json FROM local_requests WHERE synced_to_server = 0 ORDER BY created_at ASC"
            ).fetchall()
            return [ChildRequestSchema.model_validate_json(r["payload_json"]) for r in rows]

    def mark_request_synced(self, request_id: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE local_requests SET synced_to_server = 1 WHERE id = ?",
                (request_id,),
            )
            self._conn.commit()


def new_idempotency_key(prefix: str = "evt") -> str:
    return f"{prefix}-{uuid.uuid4().hex}"
