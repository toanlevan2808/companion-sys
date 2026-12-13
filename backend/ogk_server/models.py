from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from ogk_server.database import Base
from ogk_shared.schemas import utc_now


class ParentUser(Base):
    __tablename__ = "parent_users"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    username: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    email: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(256))
    full_name: Mapped[str] = mapped_column(String(120), default="Phụ huynh")
    role: Mapped[str] = mapped_column(String(24), default="parent")
    child_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    is_2fa_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    failed_login_attempts: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    totp_secret: Mapped[str | None] = mapped_column(String(512), nullable=True)
    totp_pending_secret: Mapped[str | None] = mapped_column(String(512), nullable=True)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )


class ParentSessionModel(Base):
    __tablename__ = "parent_sessions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("parent_users.id", ondelete="CASCADE"), index=True
    )
    role: Mapped[str] = mapped_column(String(24), default="parent")
    csrf_token_hash: Mapped[str] = mapped_column(String(128))
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )


class ChildProfileModel(Base):
    __tablename__ = "children"

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    parent_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("parent_users.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(80), default="An")
    age: Mapped[int] = mapped_column(Integer, default=11)
    age_tier: Mapped[str] = mapped_column(String(16), default="9-11")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )


class EnrollmentCode(Base):
    __tablename__ = "enrollment_codes"

    code: Mapped[str] = mapped_column(String(16), primary_key=True)
    parent_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("parent_users.id", ondelete="CASCADE")
    )
    child_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    device_name: Mapped[str] = mapped_column(String(120), default="PC-Phòng-học")
    child_name: Mapped[str] = mapped_column(String(80), default="An")
    child_age: Mapped[int] = mapped_column(Integer, default=11)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    used_device_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )


class Device(Base):
    __tablename__ = "devices"

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    parent_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("parent_users.id", ondelete="CASCADE")
    )
    child_id: Mapped[str | None] = mapped_column(
        String(80), ForeignKey("children.id", ondelete="SET NULL"), nullable=True, index=True
    )
    device_fingerprint: Mapped[str | None] = mapped_column(
        String(128), unique=True, nullable=True
    )
    device_fingerprint_hash: Mapped[str | None] = mapped_column(
        String(128), unique=True, nullable=True
    )
    policy_hmac_key_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    device_name: Mapped[str] = mapped_column(String(120), default="PC-Phòng-học")
    child_name: Mapped[str] = mapped_column(String(80), default="An")
    child_age: Mapped[int] = mapped_column(Integer, default=11)
    age_tier: Mapped[str] = mapped_column(String(16), default="9-11")
    weekday_limit_minutes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    weekend_limit_minutes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    custom_age_profiles_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    used_minutes_today: Mapped[int] = mapped_column(Integer, default=105)
    bonus_minutes: Mapped[int] = mapped_column(Integer, default=0)
    usage_reset_seq: Mapped[int] = mapped_column(Integer, default=0)
    # Ngày (giờ địa phương của server, YYYY-MM-DD) mà used_minutes_today đang đếm.
    # Dùng để tự đặt lại bộ đếm khi sang ngày mới (lỗi H: quota hôm qua bị mang sang hôm nay).
    usage_date: Mapped[str] = mapped_column(String(10), default="")
    # Lúc (UTC ISO) phụ huynh bấm "Đặt lại thời gian đã dùng hôm nay" lần gần nhất.
    # Sự kiện cộng giờ xảy ra TRƯỚC mốc này đến server muộn thì không được cộng nữa (lỗi U).
    usage_reset_at: Mapped[str] = mapped_column(String(40), default="")
    entertainment_remaining: Mapped[int] = mapped_column(Integer, default=15)
    limit_paused_today: Mapped[bool] = mapped_column(Boolean, default=False)
    locked_by_parent: Mapped[bool] = mapped_column(Boolean, default=False)
    quota_locked: Mapped[bool] = mapped_column(Boolean, default=False)
    safe_search_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    policy_version: Mapped[int] = mapped_column(Integer, default=1)
    online: Mapped[bool] = mapped_column(Boolean, default=True)
    grace_expired: Mapped[bool] = mapped_column(Boolean, default=False)
    last_seen_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    consent_date: Mapped[str] = mapped_column(String(32), default="02/06/2026")
    consent_pending: Mapped[bool] = mapped_column(Boolean, default=False)
    consent_change_summary: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )
    consent_acknowledged_at: Mapped[str | None] = mapped_column(
        String(64), nullable=True
    )
    schedule_matrix_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    schedule_locked: Mapped[bool] = mapped_column(Boolean, default=False)
    grace_period_seconds: Mapped[int] = mapped_column(Integer, default=60)
    grace_remaining_seconds: Mapped[int] = mapped_column(Integer, default=0)
    active_warning_level: Mapped[int | None] = mapped_column(Integer, nullable=True)
    idle_seconds: Mapped[int] = mapped_column(Integer, default=0)
    is_idle_paused: Mapped[bool] = mapped_column(Boolean, default=False)
    clock_tamper_count: Mapped[int] = mapped_column(Integer, default=0)
    last_clock_tamper_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    category_budgets_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    category_usage_seconds_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    active_category: Mapped[str | None] = mapped_column(String(40), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )

    apps: Mapped[list[DeviceAppRule]] = relationship(
        back_populates="device", cascade="all, delete-orphan"
    )
    web_categories: Mapped[list[DeviceWebCategory]] = relationship(
        back_populates="device", cascade="all, delete-orphan"
    )


class RevokedDeviceModel(Base):
    __tablename__ = "revoked_devices"

    device_id: Mapped[str] = mapped_column(String(80), primary_key=True)
    parent_id: Mapped[str] = mapped_column(String(64), index=True)
    reason: Mapped[str] = mapped_column(String(200), default="device_removed")
    revoked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )


class DeviceRefreshToken(Base):
    __tablename__ = "device_refresh_tokens"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    device_id: Mapped[str] = mapped_column(
        String(80), ForeignKey("devices.id", ondelete="CASCADE"), index=True
    )
    token_hash: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )


class DeviceAppRule(Base):
    __tablename__ = "device_app_rules"
    __table_args__ = (
        UniqueConstraint("device_id", "app_id", name="uq_device_app_id"),
    )

    pk: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[str] = mapped_column(
        String(80), ForeignKey("devices.id", ondelete="CASCADE"), index=True
    )
    app_id: Mapped[str] = mapped_column(String(64))
    name: Mapped[str] = mapped_column(String(120))
    verification: Mapped[str] = mapped_column(String(240))
    category: Mapped[str] = mapped_column(String(40))
    schedule_text: Mapped[str] = mapped_column(String(120))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    icon_type: Mapped[str] = mapped_column(String(24), default="math")
    executables_json: Mapped[str] = mapped_column(Text, default="[]")
    sha256_hashes_json: Mapped[str] = mapped_column(Text, default="[]")
    block_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    block_duration_label: Mapped[str | None] = mapped_column(
        String(120), nullable=True
    )
    block_until: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    device: Mapped[Device] = relationship(back_populates="apps")


class DeviceWebCategory(Base):
    __tablename__ = "device_web_categories"
    __table_args__ = (
        UniqueConstraint("device_id", "category_id", name="uq_device_web_cat"),
    )

    pk: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[str] = mapped_column(
        String(80), ForeignKey("devices.id", ondelete="CASCADE"), index=True
    )
    category_id: Mapped[str] = mapped_column(String(64))
    name: Mapped[str] = mapped_column(String(120))
    policy: Mapped[str] = mapped_column(String(16), default="block")
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)

    device: Mapped[Device] = relationship(back_populates="web_categories")


class ChildRequestModel(Base):
    __tablename__ = "child_requests"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    device_id: Mapped[str] = mapped_column(
        String(80), ForeignKey("devices.id", ondelete="CASCADE"), index=True
    )
    req_type: Mapped[str] = mapped_column(String(32))
    title: Mapped[str] = mapped_column(String(200))
    reason: Mapped[str] = mapped_column(Text)
    sender: Mapped[str] = mapped_column(String(80))
    timestamp_label: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), default="pending")
    minutes_delta: Mapped[int | None] = mapped_column(Integer, nullable=True)
    icon_type: Mapped[str] = mapped_column(String(24), default="stopwatch")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )


class RemoteCommandModel(Base):
    __tablename__ = "remote_commands"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    device_id: Mapped[str] = mapped_column(
        String(80), ForeignKey("devices.id", ondelete="CASCADE"), index=True
    )
    cmd_type: Mapped[str] = mapped_column(String(32))
    title: Mapped[str] = mapped_column(String(160))
    message: Mapped[str] = mapped_column(Text)
    sent_at: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16), default="pending")
    acked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )


class ActivityEventModel(Base):
    """Strict minimal activity event schema: ts, device_id, child_id, type, subject, duration_sec, policy_id."""

    __tablename__ = "activity_events"
    __table_args__ = (
        UniqueConstraint(
            "device_id",
            "idempotency_key",
            name="uq_activity_device_idem",
        ),
    )

    pk: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    idempotency_key: Mapped[str] = mapped_column(String(128))
    ts: Mapped[str] = mapped_column(String(64), index=True)
    device_id: Mapped[str] = mapped_column(
        String(80), ForeignKey("devices.id", ondelete="CASCADE"), index=True
    )
    child_id: Mapped[str] = mapped_column(String(80), index=True)
    type: Mapped[str] = mapped_column(String(32), index=True)
    subject: Mapped[str] = mapped_column(String(120))
    duration_sec: Mapped[int] = mapped_column(Integer, default=0)
    policy_id: Mapped[str] = mapped_column(String(64))


class AuditLogModel(Base):
    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    device_id: Mapped[str] = mapped_column(
        String(80), ForeignKey("devices.id", ondelete="CASCADE"), index=True
    )
    actor: Mapped[str] = mapped_column(String(64))
    actor_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    action: Mapped[str] = mapped_column(String(80))
    old_value_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    new_value_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    details_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, index=True
    )


class TaskRewardModel(Base):
    __tablename__ = "task_rewards"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    device_id: Mapped[str] = mapped_column(
        String(80), ForeignKey("devices.id", ondelete="CASCADE"), index=True
    )
    title: Mapped[str] = mapped_column(String(160))
    description: Mapped[str] = mapped_column(Text, default="")
    reward_minutes: Mapped[int] = mapped_column(Integer, default=15)
    status: Mapped[str] = mapped_column(String(24), default="assigned")
    child_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    approved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
