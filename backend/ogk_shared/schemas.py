from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_iso(dt: datetime | None = None) -> str:
    target = dt or utc_now()
    if target.tzinfo is None:
        target = target.replace(tzinfo=timezone.utc)
    return target.isoformat()


class WebPolicy(str, Enum):
    BLOCK = "block"
    LIMIT = "limit"
    ALLOW = "allow"


class AgeTierId(str, Enum):
    AGE_6_8 = "6-8"
    AGE_9_11 = "9-11"
    AGE_12_14 = "12-14"


class OfflineGraceMode(str, Enum):
    FAIL_OPEN = "fail_open"
    FAIL_CLOSED = "fail_closed"


class AgentServiceStatus(str, Enum):
    RUNNING = "running"
    PAUSED = "paused"
    LOCKED = "locked"
    OFFLINE = "offline"


IconType = Literal["math", "browser", "video", "game", "chat"]
AppCategory = Literal["Học tập", "Trình duyệt", "Giải trí", "Game"]
RemoteCommandType = Literal[
    "break_15",
    "pause_today",
    "lock_now",
    "unlock",
    "add_minutes_15",
]
PendingAgentCommandType = Literal[
    "break_15",
    "pause_today",
    "lock_now",
    "unlock",
    "add_minutes_15",
    "wipe_child_data",
]
UserRole = Literal["parent", "child-view", "admin"]
ActivityEventType = Literal[
    "app_start",
    "app_stop",
    "domain_query",
    "blocked_app",
    "blocked_domain",
    "quota_warning",
    "locked",
    "unlock_request",
    "override_granted",
]
WarningLevel = Literal[10, 5, 1, 0]
TaskRewardStatus = Literal["assigned", "submitted", "approved", "rejected"]


class ActivityEventSchema(BaseModel):
    """Strict minimal activity event schema: only the 7 approved privacy-minimal fields."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    ts: str
    device_id: str
    child_id: str
    type: ActivityEventType
    subject: str
    duration_sec: int = Field(ge=0)
    policy_id: str


def default_schedule_matrix(default_allowed: bool = True) -> list[list[bool]]:
    return [[default_allowed for _ in range(48)] for _ in range(7)]


def normalize_schedule_matrix(raw: Any) -> list[list[bool]]:
    base = default_schedule_matrix(True)
    if not isinstance(raw, list):
        return base
    for day_idx in range(min(7, len(raw))):
        row = raw[day_idx]
        if not isinstance(row, list):
            continue
        for slot_idx in range(min(48, len(row))):
            base[day_idx][slot_idx] = bool(row[slot_idx])
    return base


class CategoryBudgetRuleSchema(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    category: AppCategory
    dailyLimitMinutes: int | None = Field(default=None, ge=1, le=720)
    usedSecondsToday: int = Field(default=0, ge=0)
    usedMinutesToday: int = Field(default=0, ge=0)
    locked: bool = False


def default_category_budgets() -> list[CategoryBudgetRuleSchema]:
    return [
        CategoryBudgetRuleSchema(
            category="Học tập",
            dailyLimitMinutes=None,
            usedSecondsToday=0,
            usedMinutesToday=0,
            locked=False,
        ),
        CategoryBudgetRuleSchema(
            category="Trình duyệt",
            dailyLimitMinutes=120,
            usedSecondsToday=0,
            usedMinutesToday=0,
            locked=False,
        ),
        CategoryBudgetRuleSchema(
            category="Giải trí",
            dailyLimitMinutes=60,
            usedSecondsToday=0,
            usedMinutesToday=0,
            locked=False,
        ),
        CategoryBudgetRuleSchema(
            category="Game",
            dailyLimitMinutes=45,
            usedSecondsToday=0,
            usedMinutesToday=0,
            locked=False,
        ),
    ]


class TaskRewardSchema(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: str
    deviceId: str
    title: str
    description: str = ""
    rewardMinutes: int = Field(ge=1, le=240)
    status: TaskRewardStatus = "assigned"
    childNote: str | None = None
    createdAt: str
    completedAt: str | None = None
    approvedAt: str | None = None


class AppRuleSchema(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: str
    name: str
    verification: str
    category: AppCategory
    scheduleText: str
    enabled: bool
    iconType: IconType
    executableNames: list[str] = Field(default_factory=list)
    sha256Hashes: list[str] = Field(default_factory=list)
    executablePaths: list[str] = Field(default_factory=list)
    blockReason: str | None = None
    blockDurationLabel: str | None = None
    blockUntil: str | None = None


class BlockedProcessPopupSchema(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: str
    appId: str
    appName: str
    processName: str
    executablePath: str | None = None
    matchedBy: Literal["sha256", "process_name", "category_budget"]
    matchedSha256: str | None = None
    pid: int | None = None
    reason: str
    durationLabel: str | None = None
    occurredAt: str
    terminated: bool = True
    acknowledged: bool = False


class DnsProxyStatsSchema(BaseModel):
    running: bool = False
    host: str = "127.0.0.1"
    port: int = 53
    configuredPort: int = 53
    upstreamDns: str = "8.8.8.8:53"
    bindError: str | None = None
    totalQueries: int = 0
    allowedQueries: int = 0
    blockedQueries: int = 0
    safesearchRewrites: int = 0
    dohBlockedQueries: int = 0
    ipv6Listening: bool = False
    systemEnforcement: dict[str, Any] = Field(default_factory=dict)
    recentEvents: list[dict[str, Any]] = Field(default_factory=list)


class DnsTestRequest(BaseModel):
    domain: str = Field(..., min_length=1, max_length=255)
    qtype: Literal["A", "AAAA", "CNAME"] = "A"


class WebCategoryRuleSchema(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: str
    name: str
    policy: WebPolicy
    reason: str | None = None


class ChildRequestSchema(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: str
    type: Literal["extra_time", "open_app"]
    title: str
    reason: str
    sender: str
    timestamp: str
    status: Literal["pending", "approved", "rejected"]
    minutesDelta: int | None = None
    iconType: Literal["stopwatch", "puzzle"]


class RemoteCommandNoticeSchema(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: str
    type: Literal["break_15", "pause_today", "lock_now", "unlock"]
    title: str
    message: str
    sentAt: str


class WeeklyUsageDaySchema(BaseModel):
    day: str
    minutes: int
    overLimit: bool = False


class AgeProfileOptionSchema(BaseModel):
    id: AgeTierId
    ageRange: str
    title: str
    dailyLimitMinutes: int
    weekdayLimitMinutes: int = 120
    weekendLimitMinutes: int = 120
    bullets: list[str]


class DeviceSummaryInfoSchema(BaseModel):
    childName: str
    childAge: int
    deviceName: str
    online: bool
    paired: bool = False
    lastSyncedText: str
    consentDate: str
    consentPending: bool = False
    consentChangeSummary: str | None = None
    consentAcknowledgedAt: str | None = None


class TopWeeklyAppItemSchema(BaseModel):
    id: str
    name: str
    category: str
    duration: str
    iconType: IconType


class CategoryDistributionItemSchema(BaseModel):
    name: str
    percent: int
    color: str


class SafetyExceptionItemSchema(BaseModel):
    id: str
    title: str
    scope: Literal["web", "app", "lock_bypass"]
    examples: list[str] = Field(default_factory=list)
    description: str
    alwaysAllowed: bool = True


class TopDomainItemSchema(BaseModel):
    id: str
    domain: str
    category: str = "Khác"
    queryCount: int = 0
    blockedCount: int = 0


class ChildProfileSchema(BaseModel):
    id: str
    parentId: str
    name: str
    age: int
    ageTier: AgeTierId = AgeTierId.AGE_9_11
    deviceCount: int = 0
    deviceIds: list[str] = Field(default_factory=list)
    createdAt: str


class CreateChildProfileBody(BaseModel):
    name: str = Field(..., min_length=1, max_length=80)
    age: int = Field(..., ge=3, le=18)
    ageTier: AgeTierId | None = None


class UpdateChildProfileBody(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=80)
    age: int | None = Field(default=None, ge=3, le=18)
    ageTier: AgeTierId | None = None


class ParentReportSummarySchema(BaseModel):
    weeklyTotalDuration: str
    dailyDurationMinutes: int = 0
    dailyDurationLabel: str = "0p"
    topWeeklyApps: list[TopWeeklyAppItemSchema]
    topDomains: list[TopDomainItemSchema] = Field(default_factory=list)
    blockedAppsCount: int = 0
    blockedDomainsCount: int = 0
    totalBlockedCount: int = 0
    categoryDistribution: list[CategoryDistributionItemSchema]


class OgkStateSnapshotSchema(BaseModel):
    deviceId: str = ""
    childId: str = ""
    apps: list[AppRuleSchema]
    webCategories: list[WebCategoryRuleSchema]
    safeSearchEnabled: bool
    requests: list[ChildRequestSchema]
    selectedAgeTier: AgeTierId
    usedMinutesToday: int
    bonusMinutes: int
    entertainmentRemaining: int
    limitPausedToday: bool
    remoteNotice: RemoteCommandNoticeSchema | None = None
    agentOnline: bool
    agentPaired: bool = False
    deviceInfo: DeviceSummaryInfoSchema | None = None
    weeklyUsage: list[WeeklyUsageDaySchema] | None = None
    reports: ParentReportSummarySchema | None = None
    ageProfiles: list[AgeProfileOptionSchema] | None = None
    auditLogs: list[AuditLogEntrySchema] = Field(default_factory=list)
    # Extended backend metadata (ignored cleanly by strict UI consumers, useful for diagnostics)
    policyVersion: int = 1
    policySignature: str = ""
    signatureAlg: str = "HMAC-SHA256"
    signedAt: str = ""
    offlineGraceDays: int = 3
    offlineGraceMode: OfflineGraceMode = OfflineGraceMode.FAIL_OPEN
    graceExpired: bool = False
    lockedByParent: bool = False
    quotaLocked: bool = False
    weekdayLimitMinutes: int = 120
    weekendLimitMinutes: int = 120
    activePolicyBullets: list[str] = Field(default_factory=list)
    osEmergencyCallsAllowed: bool = True
    safetyExceptions: list[SafetyExceptionItemSchema] = Field(default_factory=list)
    scheduleMatrix: list[list[bool]] = Field(default_factory=default_schedule_matrix)
    scheduleLocked: bool = False
    gracePeriodSeconds: int = 60
    graceRemainingSeconds: int = 0
    activeWarningLevel: WarningLevel | None = None
    idleSeconds: int = 0
    isIdlePaused: bool = False
    clockTamperCount: int = 0
    lastClockTamperMessage: str | None = None
    categoryBudgets: list[CategoryBudgetRuleSchema] = Field(
        default_factory=default_category_budgets
    )
    activeCategory: AppCategory | None = None
    tasks: list[TaskRewardSchema] = Field(default_factory=list)
    blockedPopups: list[BlockedProcessPopupSchema] = Field(default_factory=list)
    dnsStats: DnsProxyStatsSchema | None = None


class AgentAllowedCategorySchema(BaseModel):
    id: str
    name: str
    subtitle: str
    statusLabel: str
    statusTone: Literal["open", "warning", "closed"]
    iconType: IconType


class AgentBlockReasonSchema(BaseModel):
    kind: Literal["app", "web"]
    targetName: str
    reason: str
    durationLabel: str | None = None
    unlockHint: str | None = None


class AgentStatusResponseSchema(BaseModel):
    childName: str
    childAge: int = 11
    deviceName: str
    dateLabel: str
    usedMinutesToday: int
    dailyLimitMinutes: int
    remainingMinutesToday: int
    entertainmentRemaining: int
    limitPausedToday: bool
    profileTier: AgeTierId
    profileLabel: str
    serviceStatus: AgentServiceStatus
    serviceStatusLabel: str
    allowedCategories: list[AgentAllowedCategorySchema]
    blockReasons: list[AgentBlockReasonSchema]
    apps: list[AppRuleSchema]
    remoteNotice: RemoteCommandNoticeSchema | None = None
    syncedAt: str
    consentDate: str = ""
    consentPending: bool = False
    consentChangeSummary: str | None = None
    consentAcknowledgedAt: str | None = None
    weeklyUsage: list[WeeklyUsageDaySchema] = Field(default_factory=list)
    reports: ParentReportSummarySchema | None = None
    auditLogs: list[AuditLogEntrySchema] = Field(default_factory=list)
    # Extended local-agent diagnostics
    policyVersion: int = 1
    offlineGraceDays: int = 3
    offlineGraceMode: OfflineGraceMode = OfflineGraceMode.FAIL_OPEN
    graceExpired: bool = False
    bufferedEventCount: int = 0
    paired: bool = False
    # True chỉ khi agent chạy với OGK_DEMO_MODE=true (phòng lab) → UI mới hiện công cụ mô phỏng
    demoMode: bool = False
    deviceId: str = "pc-phong-hoc"
    childId: str = ""
    serverUrl: str = ""
    unsyncedRequestCount: int = 0
    weekdayLimitMinutes: int = 120
    weekendLimitMinutes: int = 120
    quotaLocked: bool = False
    remainingSecondsToday: int = 0
    activePolicyBullets: list[str] = Field(default_factory=list)
    osEmergencyCallsAllowed: bool = True
    safetyExceptions: list[SafetyExceptionItemSchema] = Field(default_factory=list)
    scheduleMatrix: list[list[bool]] = Field(default_factory=default_schedule_matrix)
    gracePeriodSeconds: int = 60
    scheduleLocked: bool = False
    graceRemainingSeconds: int = 0
    activeWarningLevel: WarningLevel | None = None
    idleSeconds: int = 0
    isIdlePaused: bool = False
    clockTamperCount: int = 0
    lastClockTamperMessage: str | None = None
    categoryBudgets: list[CategoryBudgetRuleSchema] = Field(
        default_factory=default_category_budgets
    )
    activeCategory: AppCategory | None = None
    tasks: list[TaskRewardSchema] = Field(default_factory=list)
    blockedPopups: list[BlockedProcessPopupSchema] = Field(default_factory=list)
    dnsStats: DnsProxyStatsSchema | None = None
    policySignature: str = ""
    signatureValid: bool = True
    visibleIndicatorActive: bool = True
    # Biểu tượng khay đang gửi nhịp tim tới agent (NT1)
    trayConnected: bool = False
    trayMode: str = "off"


class TrayHeartbeatBody(BaseModel):
    indicatorVisible: bool = True
    pid: int | None = None
    # Lỗi O: Windows Service (session 0) không thấy chuột/phím của trẻ. Biểu tượng khay
    # chạy trong phiên của trẻ nên tự đo "bao lâu chưa thao tác" và báo về agent.
    idleSeconds: int | None = Field(default=None, ge=0)


# === Parent Auth & Enrollment ===


class ParentLoginRequest(BaseModel):
    username: str | None = None
    email: str | None = None
    password: str
    totpCode: str | None = None


class ParentLoginResponse(BaseModel):
    token: str = ""
    accessToken: str = ""
    tokenType: str = "Bearer"
    expiresIn: int
    username: str
    role: UserRole = "parent"
    childId: str | None = None
    csrfToken: str = ""
    requiresTotp: bool = False
    challengeToken: str | None = None
    totpEnabled: bool = False


class ParentTotpLoginRequest(BaseModel):
    challengeToken: str
    code: str = Field(..., min_length=6, max_length=12)


class ParentProfileResponse(BaseModel):
    id: str
    username: str
    fullName: str
    role: UserRole = "parent"
    childId: str | None = None
    totpEnabled: bool


class TotpSetupResponse(BaseModel):
    secret: str
    otpauthUri: str
    issuer: str
    accountName: str
    totpEnabled: bool


class TotpCodeBody(BaseModel):
    code: str = Field(..., min_length=6, max_length=12)


class TotpDisableBody(BaseModel):
    password: str
    code: str | None = None


class ParentChangePasswordBody(BaseModel):
    currentPassword: str
    newPassword: str


class EnrollmentCodeCreateRequest(BaseModel):
    deviceName: str = "PC-Phòng-học"
    childName: str = "An"
    childAge: int = 11
    childId: str | None = None


class EnrollmentCodeCreateResponse(BaseModel):
    code: str
    expiresAt: str
    expiresInSeconds: int


class EnrollmentCodeStatusResponse(BaseModel):
    code: str
    status: Literal["pending", "used", "expired"]
    usedDeviceId: str | None = None
    expiresAt: str


class EnrollmentPairRequest(BaseModel):
    code: str = Field(..., min_length=8, max_length=16)
    deviceFingerprint: str = Field(..., min_length=8)
    deviceName: str | None = None
    osVersion: str = "Windows 11"


class EnrollmentPairResponse(BaseModel):
    deviceId: str
    childId: str = ""
    accessToken: str
    refreshToken: str
    policyHmacKey: str = ""
    tokenType: str = "Bearer"
    expiresIn: int
    policyVersion: int


class TokenRefreshRequest(BaseModel):
    deviceId: str
    refreshToken: str


class TokenRefreshResponse(BaseModel):
    accessToken: str
    refreshToken: str
    policyHmacKey: str = ""
    tokenType: str = "Bearer"
    expiresIn: int


class ParentDeviceListItemSchema(BaseModel):
    deviceId: str
    childId: str = ""
    deviceName: str
    childName: str
    childAge: int
    online: bool
    paired: bool = False
    lastSyncedText: str
    policyVersion: int
    createdAt: str


class AgentLocalEnrollRequest(BaseModel):
    code: str = Field(..., min_length=8, max_length=16)
    deviceName: str | None = None
    serverUrl: str | None = None
    allowInsecureTls: bool | None = None


# === Parent Mutations ===


class ToggleAppRequest(BaseModel):
    enabled: bool
    reason: str | None = None
    durationLabel: str | None = None
    durationMinutes: int | None = Field(default=None, ge=1, le=10080)
    executableNames: list[str] | None = None
    sha256Hashes: list[str] | None = None


class UpdateWebPolicyRequest(BaseModel):
    policy: WebPolicy
    reason: str | None = None


class ToggleSafeSearchRequest(BaseModel):
    enabled: bool


class ToggleSafeSearchResponse(BaseModel):
    safeSearchEnabled: bool


class ResolveChildRequestBody(BaseModel):
    decision: Literal["approved", "rejected"]


class SendRemoteCommandBody(BaseModel):
    type: RemoteCommandType
    reason: str | None = None
    durationLabel: str | None = None
    durationMinutes: int | None = Field(default=None, ge=1, le=10080)


class UpdateAgeProfileBody(BaseModel):
    ageTier: AgeTierId
    title: str | None = Field(default=None, max_length=60)
    weekdayLimitMinutes: int | None = Field(default=None, ge=1, le=720)
    weekendLimitMinutes: int | None = Field(default=None, ge=1, le=720)
    bullets: list[str] | None = None
    resetToDefault: bool = False
    resetUsageToday: bool = False
    childName: str | None = None
    childAge: int | None = Field(default=None, ge=3, le=18)
    deviceName: str | None = None
    note: str | None = None


class UpdateDeviceProfileBody(BaseModel):
    childName: str = Field(..., min_length=1, max_length=80)
    childAge: int = Field(..., ge=3, le=18)
    deviceName: str = Field(..., min_length=1, max_length=120)
    ageTier: AgeTierId | None = None
    note: str | None = None


class AcknowledgeConsentBody(BaseModel):
    policyVersion: int | None = None
    note: str | None = None


class SubmitChildRequestBody(BaseModel):
    type: Literal["extra_time", "open_app"]
    title: str
    reason: str
    minutesDelta: int | None = Field(default=None, ge=1, le=240)


class UpdateScheduleMatrixBody(BaseModel):
    scheduleMatrix: list[list[bool]]
    note: str | None = None


class CategoryBudgetInputSchema(BaseModel):
    category: AppCategory
    dailyLimitMinutes: int | None = Field(default=None, ge=1, le=720)


class UpdateCategoryBudgetsBody(BaseModel):
    budgets: list[CategoryBudgetInputSchema]
    note: str | None = None


class CreateTaskRewardBody(BaseModel):
    title: str = Field(..., min_length=1, max_length=120)
    description: str = Field(default="", max_length=300)
    rewardMinutes: int = Field(..., ge=1, le=240)


class CompleteTaskRewardBody(BaseModel):
    childNote: str | None = Field(default=None, max_length=240)


class ReviewTaskRewardBody(BaseModel):
    decision: Literal["approved", "rejected"]


# === Heartbeat (60s), Policy Sync, Batch Idempotency & WebSocket Commands ===


class PolicyBundleSchema(BaseModel):
    deviceId: str
    childId: str = ""
    policyId: str = ""
    policyVersion: int
    childName: str
    childAge: int
    deviceName: str
    consentDate: str
    consentPending: bool = False
    consentChangeSummary: str | None = None
    consentAcknowledgedAt: str | None = None
    ageTier: AgeTierId
    dailyLimitMinutes: int
    weekdayLimitMinutes: int = 120
    weekendLimitMinutes: int = 120
    bonusMinutes: int
    usedMinutesToday: int = 0
    usageResetSeq: int = 0
    entertainmentRemaining: int
    limitPausedToday: bool
    lockedByParent: bool = False
    quotaLocked: bool = False
    activePolicyTitle: str = ""
    activePolicyBullets: list[str] = Field(default_factory=list)
    safeSearchEnabled: bool
    offlineGraceDays: int = 3
    offlineGraceMode: OfflineGraceMode = OfflineGraceMode.FAIL_OPEN
    apps: list[AppRuleSchema]
    webCategories: list[WebCategoryRuleSchema]
    weeklyUsage: list[WeeklyUsageDaySchema] = Field(default_factory=list)
    reports: ParentReportSummarySchema | None = None
    auditLogs: list[AuditLogEntrySchema] = Field(default_factory=list)
    osEmergencyCallsAllowed: bool = True
    safetyExceptions: list[SafetyExceptionItemSchema] = Field(default_factory=list)
    scheduleMatrix: list[list[bool]] = Field(default_factory=default_schedule_matrix)
    gracePeriodSeconds: int = 60
    categoryBudgets: list[CategoryBudgetRuleSchema] = Field(
        default_factory=default_category_budgets
    )
    tasks: list[TaskRewardSchema] = Field(default_factory=list)
    updatedAt: str
    policySignature: str = ""
    signatureAlg: str = "HMAC-SHA256"
    signedAt: str = ""


class AgentReportSyncSchema(BaseModel):
    deviceId: str
    childId: str = ""
    usedMinutesToday: int
    dailyLimitMinutes: int
    entertainmentRemaining: int
    weeklyUsage: list[WeeklyUsageDaySchema] = Field(default_factory=list)
    reports: ParentReportSummarySchema
    auditLogs: list[AuditLogEntrySchema] = Field(default_factory=list)
    consentDate: str = ""
    consentPending: bool = False
    consentChangeSummary: str | None = None
    consentAcknowledgedAt: str | None = None


class PendingCommandSchema(BaseModel):
    id: str
    type: PendingAgentCommandType
    title: str
    message: str
    sentAt: str
    payload: dict[str, Any] = Field(default_factory=dict)


class HeartbeatRequest(BaseModel):
    deviceId: str
    status: AgentServiceStatus = AgentServiceStatus.RUNNING
    usedMinutesToday: int = Field(ge=0)
    entertainmentRemaining: int = Field(default=15, ge=0)
    policyVersion: int = Field(ge=0)
    offlineBufferedCount: int = Field(default=0, ge=0)
    graceExpired: bool = False
    quotaLocked: bool = False
    scheduleLocked: bool = False
    graceRemainingSeconds: int = 0
    activeWarningLevel: WarningLevel | None = None
    isIdlePaused: bool = False
    idleSeconds: int = 0
    clockTamperCount: int = 0
    lastClockTamperMessage: str | None = None
    categoryUsageSeconds: dict[str, int] = Field(default_factory=dict)
    activeCategory: AppCategory | None = None
    activeProcesses: list[str] = Field(default_factory=list)
    ts: str = Field(default_factory=utc_iso)


class HeartbeatResponse(BaseModel):
    serverTime: str
    latestPolicyVersion: int
    policyOutdated: bool
    pendingCommands: list[PendingCommandSchema] = Field(default_factory=list)


class TelemetryEventInput(BaseModel):
    idempotencyKey: str = Field(..., min_length=4, max_length=128)
    eventType: Literal[
        "usage_tick",
        "app_blocked",
        "web_blocked",
        "domain_query",
        "app_start",
        "app_stop",
        "quota_warning",
        "unlock_request",
        "override_granted",
        "grace_fail_open",
        "grace_recovered",
        "command_ack",
        "quota_locked",
        "quota_unlocked",
        "clock_tamper_detected",
        "schedule_locked",
        "schedule_unlocked",
        "grace_started",
        "grace_expired",
        "category_locked",
        "safesearch_enforced",
        "process_renamed_detected",
    ]
    occurredAt: str = Field(default_factory=utc_iso)
    durationMinutes: int = Field(default=0, ge=0)
    durationSec: int | None = Field(default=None, ge=0)
    appName: str | None = None
    domainCategory: str | None = None
    subject: str | None = None
    policyId: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class BatchSyncRequest(BaseModel):
    deviceId: str
    events: list[TelemetryEventInput] = Field(default_factory=list)
    activityEvents: list[ActivityEventSchema] = Field(default_factory=list)


class BatchSyncResponse(BaseModel):
    acceptedCount: int
    duplicateCount: int
    acceptedKeys: list[str]
    duplicateKeys: list[str]
    totalUsedMinutesToday: int


class CommandAckBody(BaseModel):
    deviceId: str
    status: Literal["acked", "failed"] = "acked"
    appliedAt: str = Field(default_factory=utc_iso)
    detail: str | None = None


class AuditLogEntrySchema(BaseModel):
    id: str
    deviceId: str
    actor: str
    actorIp: str | None = None
    action: str
    summary: str | None = None
    timestampLabel: str | None = None
    oldValue: Any = None
    newValue: Any = None
    details: dict[str, Any]
    createdAt: str


class WipeChildDataResponse(BaseModel):
    childId: str
    deviceIds: list[str]
    deletedActivityEvents: int
    deletedAuditLogs: int
    deletedRequests: int
    deletedTasks: int
    agentWipeDispatched: bool
    summary: str
