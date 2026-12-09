import type {
  AgeProfileOption,
  AgeTierId,
  AppCategory,
  AppRule,
  CategoryBudgetRule,
  ChildRequest,
  RemoteCommandNotice,
  TaskRewardItem,
  WarningLevel,
  WebCategoryId,
  WebCategoryRule,
  WebPolicy,
  WeeklyUsageDay,
} from '../types';
import type {
  DnsBenchmarkResult,
  DnsTestDecision,
  DomainCatalogRow,
  SuggestedBenchmarkGroupResult,
} from '../data/domainCatalog';
import type { SafetyExceptionItem } from '../data/safetyPolicy';

export type {
  DnsBenchmarkResult,
  DnsTestDecision,
  DomainCatalogRow,
  SuggestedBenchmarkGroupResult,
};

export interface OgkRuntimeConfig {
  /** Agent HTTP port on 127.0.0.1 (e.g. 17890) */
  agentPort?: number | string;
  /** Local token sent via X-OGK-Local-Token header to 127.0.0.1:<port> */
  localToken?: string;
  /** HTTPS base URL for OGK-Server (e.g. https://ogk.example.com) */
  serverUrl?: string;
  /** Optional explicit WSS URL; derived from serverUrl if omitted */
  wsUrl?: string;
  /** Bearer token sent via Authorization: Bearer <token> to OGK-Server */
  parentToken?: string;
  /** Child device identifier */
  deviceId?: string;
  /** Enable fallback mock transport when true (VITE_USE_MOCK=true) */
  useMock?: boolean;
  /** Request timeout in milliseconds */
  timeoutMs?: number;
}

export interface OgkResolvedConfig {
  agentPort: number;
  agentBaseUrl: string;
  localToken: string;
  serverUrl: string;
  wsUrl: string;
  parentToken: string;
  deviceId: string;
  useMock: boolean;
  timeoutMs: number;
}

export type WebSocketStatus =
  | 'idle'
  | 'connecting'
  | 'connected'
  | 'reconnecting'
  | 'disconnected'
  | 'error';

export interface TopWeeklyAppItem {
  id: string;
  name: string;
  category: string;
  duration: string;
  iconType: 'math' | 'browser' | 'video' | 'game' | 'chat';
}

export interface CategoryDistributionItem {
  name: string;
  percent: number;
  color: string;
}

export type UserRole = 'parent' | 'child-view' | 'admin';

export interface TopDomainItem {
  id: string;
  domain: string;
  category: string;
  queryCount: number;
  blockedCount: number;
}

export interface ParentReportSummary {
  dailyDurationMinutes?: number;
  dailyDurationLabel?: string;
  weeklyTotalDuration: string;
  topWeeklyApps: TopWeeklyAppItem[];
  topDomains?: TopDomainItem[];
  categoryDistribution: CategoryDistributionItem[];
  blockedAppsCount?: number;
  blockedDomainsCount?: number;
  totalBlockedCount?: number;
}

export interface AuditLogEntry {
  id: string;
  deviceId: string;
  actor: string;
  actorIp?: string | null;
  action: string;
  summary?: string | null;
  timestampLabel?: string | null;
  oldValue?: unknown;
  newValue?: unknown;
  details: Record<string, unknown>;
  createdAt: string;
}

export interface ChildProfileItem {
  id: string;
  parentId: string;
  name: string;
  age: number;
  ageTier: AgeTierId;
  deviceCount: number;
  deviceIds: string[];
  createdAt: string;
}

export interface CreateChildProfilePayload {
  name: string;
  age: number;
  ageTier?: AgeTierId;
}

export interface UpdateChildProfilePayload {
  name?: string;
  age?: number;
  ageTier?: AgeTierId;
}

export interface WipeChildDataResponse {
  ok: boolean;
  childId: string;
  deletedServerRecords: number;
  dispatchedAgentDevices: string[];
  message: string;
}

export interface DeviceSummaryInfo {
  childName: string;
  childAge: number;
  deviceName: string;
  online: boolean;
  paired?: boolean;
  lastSyncedText: string;
  consentDate: string;
  consentPending?: boolean;
  consentChangeSummary?: string | null;
  consentAcknowledgedAt?: string | null;
}

export interface UpdateDeviceProfilePayload {
  childName: string;
  childAge: number;
  deviceName: string;
  ageTier?: AgeTierId;
  note?: string;
}

export interface UpdateAgeProfilePayload {
  ageTier: AgeTierId;
  title?: string;
  weekdayLimitMinutes?: number;
  weekendLimitMinutes?: number;
  bullets?: string[];
  resetToDefault?: boolean;
  resetUsageToday?: boolean;
  note?: string;
}

export type OgkServerEvent =
  | {
      type: 'agent:status';
      payload: {
        deviceId: string;
        online: boolean;
        paired?: boolean;
        lastSeenAt: string;
      };
    }
  | {
      type: 'usage:updated';
      payload: {
        usedMinutesToday: number;
        dailyLimitMinutes: number;
        entertainmentRemaining: number;
        weeklyUsage?: WeeklyUsageDay[];
      };
    }
  | {
      type: 'request:created';
      payload: ChildRequest;
    }
  | {
      type: 'request:resolved';
      payload: { id: string; status: 'approved' | 'rejected' };
    }
  | {
      type: 'remote:command';
      payload: RemoteCommandNotice;
    }
  | {
      type: 'rule:updated';
      payload: {
        apps?: AppRule[];
        webCategories?: WebCategoryRule[];
        safeSearchEnabled?: boolean;
        ageTier?: AgeTierId;
        ageProfiles?: AgeProfileOption[];
        limitPausedToday?: boolean;
      };
    }
  | {
      type: 'report:updated';
      payload: ParentReportSummary;
    }
  | {
      type: 'device:snapshot';
      payload: OgkStateSnapshot;
    };

export interface OgkStateSnapshot {
  apps: AppRule[];
  webCategories: WebCategoryRule[];
  safeSearchEnabled: boolean;
  requests: ChildRequest[];
  selectedAgeTier: AgeTierId;
  usedMinutesToday: number;
  bonusMinutes: number;
  entertainmentRemaining: number;
  limitPausedToday: boolean;
  remoteNotice: RemoteCommandNotice | null;
  agentOnline: boolean;
  agentPaired?: boolean;
  deviceInfo?: DeviceSummaryInfo;
  weeklyUsage?: WeeklyUsageDay[];
  reports?: ParentReportSummary;
  ageProfiles?: AgeProfileOption[];
  auditLogs?: AuditLogEntry[];
  lockedByParent?: boolean;
  quotaLocked?: boolean;
  weekdayLimitMinutes?: number;
  weekendLimitMinutes?: number;
  activePolicyBullets?: string[];
  osEmergencyCallsAllowed?: boolean;
  safetyExceptions?: SafetyExceptionItem[];
  scheduleMatrix?: boolean[][];
  scheduleLocked?: boolean;
  gracePeriodSeconds?: number;
  graceRemainingSeconds?: number;
  activeWarningLevel?: WarningLevel | null;
  idleSeconds?: number;
  isIdlePaused?: boolean;
  clockTamperCount?: number;
  lastClockTamperMessage?: string | null;
  categoryBudgets?: CategoryBudgetRule[];
  activeCategory?: AppCategory | null;
  tasks?: TaskRewardItem[];
  blockedPopups?: BlockedProcessPopup[];
  deviceId?: string;
  childId?: string;
  policyVersion?: number;
  policySignature?: string;
  signatureAlg?: string;
  signedAt?: string;
  dnsStats?: DnsProxyStats | null;
}

export interface BlockedProcessPopup {
  id: string;
  appId: string;
  appName: string;
  processName: string;
  executablePath?: string | null;
  matchedBy: 'sha256' | 'process_name' | 'category_budget';
  matchedSha256?: string | null;
  pid?: number | null;
  reason: string;
  durationLabel?: string | null;
  occurredAt: string;
  terminated: boolean;
  acknowledged: boolean;
}

export interface DnsRecentEvent {
  timestamp: string;
  domain: string;
  qtype: string;
  action: 'allow' | 'block' | 'safesearch';
  categoryId: string;
  categoryName: string;
  reason: string;
}

export interface SystemEnforcementStatus {
  platform?: string;
  isElevated?: boolean;
  systemDnsEnforced?: boolean;
  dohBrowserPolicyEnforced?: boolean;
  processKillEnabled?: boolean;
  nativeBlockPopupEnabled?: boolean;
  blockDohEndpoints?: boolean;
  dnsServerConfigured?: string | null;
  adaptersUpdated?: string[];
  lastAppliedAt?: string | null;
  lastError?: string | null;
}

export interface DnsProxyStats {
  running: boolean;
  host: string;
  port: number;
  configuredPort: number;
  upstreamDns: string;
  bindError?: string | null;
  totalQueries: number;
  allowedQueries: number;
  blockedQueries: number;
  safesearchRewrites: number;
  dohBlockedQueries?: number;
  systemEnforcement?: SystemEnforcementStatus;
  recentEvents: DnsRecentEvent[];
}

export interface DnsWireAnswer {
  name: string;
  type: string;
  ttl: string;
  value: string;
}

export interface DnsWireSummary {
  valid: boolean;
  txId?: number;
  qname?: string;
  qtype?: string;
  rcode?: number;
  rcodeLabel: string;
  answers: DnsWireAnswer[];
}

export interface DnsTestResult extends DnsTestDecision {
  wireResponse?: DnsWireSummary;
  dnsStats?: DnsProxyStats;
}

export interface DomainCatalogCategoryMeta {
  id: WebCategoryId;
  name: string;
  description: string;
}

export interface DomainCatalogResponse {
  totalCount: number;
  categories: DomainCatalogCategoryMeta[];
  ageDefaults: Record<AgeTierId, Record<WebCategoryId, WebPolicy>>;
  entries: DomainCatalogRow[];
}

export interface CategoryBudgetInput {
  category: AppCategory;
  dailyLimitMinutes: number | null;
}

export interface CreateTaskRewardPayload {
  title: string;
  description?: string;
  rewardMinutes: number;
}

export type DemoSimulateAction =
  | 'set_remaining_seconds'
  | 'trigger_grace'
  | 'fast_forward_grace'
  | 'clock_jump'
  | 'set_idle_seconds'
  | 'set_active_category'
  | 'advance_category_seconds'
  | 'simulate_renamed_process';

export interface SubmitRequestPayload {
  type: 'extra_time' | 'open_app';
  title: string;
  reason: string;
  minutesDelta?: number;
}

export interface UpdateWebPolicyPayload {
  categoryId: string;
  policy: WebPolicy;
}

export interface AgentAllowedCategory {
  id: string;
  name: string;
  subtitle: string;
  statusLabel: string;
  statusTone: 'open' | 'warning' | 'closed';
  iconType: 'math' | 'browser' | 'video' | 'game' | 'chat';
}

export interface AgentBlockReason {
  kind: 'app' | 'web';
  targetName: string;
  reason: string;
  durationLabel?: string | null;
  unlockHint?: string;
}

export type AgentServiceStatus = 'running' | 'paused' | 'locked' | 'offline';

export interface AgentStatusResponse {
  childName: string;
  childAge?: number;
  deviceName: string;
  dateLabel: string;
  usedMinutesToday: number;
  dailyLimitMinutes: number;
  remainingMinutesToday: number;
  entertainmentRemaining: number;
  limitPausedToday: boolean;
  profileTier: AgeTierId;
  profileLabel: string;
  serviceStatus: AgentServiceStatus;
  serviceStatusLabel: string;
  allowedCategories: AgentAllowedCategory[];
  blockReasons: AgentBlockReason[];
  apps: AppRule[];
  remoteNotice: RemoteCommandNotice | null;
  syncedAt: string;
  consentDate?: string;
  consentPending?: boolean;
  consentChangeSummary?: string | null;
  consentAcknowledgedAt?: string | null;
  weeklyUsage?: WeeklyUsageDay[];
  reports?: ParentReportSummary | null;
  auditLogs?: AuditLogEntry[];
  paired?: boolean;
  /** true chỉ khi agent chạy OGK_DEMO_MODE=true (phòng lab) → hiện công cụ mô phỏng */
  demoMode?: boolean;
  deviceId?: string;
  childId?: string;
  serverUrl?: string;
  unsyncedRequestCount?: number;
  weekdayLimitMinutes?: number;
  weekendLimitMinutes?: number;
  quotaLocked?: boolean;
  remainingSecondsToday?: number | null;
  activePolicyBullets?: string[];
  osEmergencyCallsAllowed?: boolean;
  safetyExceptions?: SafetyExceptionItem[];
  scheduleMatrix?: boolean[][];
  scheduleLocked?: boolean;
  gracePeriodSeconds?: number;
  graceRemainingSeconds?: number;
  activeWarningLevel?: WarningLevel | null;
  idleSeconds?: number;
  isIdlePaused?: boolean;
  clockTamperCount?: number;
  lastClockTamperMessage?: string | null;
  categoryBudgets?: CategoryBudgetRule[];
  activeCategory?: AppCategory | null;
  tasks?: TaskRewardItem[];
  blockedPopups?: BlockedProcessPopup[];
  dnsStats?: DnsProxyStats | null;
  policyVersion?: number;
  policySignature?: string;
  signatureValid?: boolean;
  visibleIndicatorActive?: boolean;
}

export interface ParentDeviceSummary {
  deviceId: string;
  childId?: string;
  deviceName: string;
  childName: string;
  childAge: number;
  online: boolean;
  paired?: boolean;
  lastSyncedText: string;
  policyVersion: number;
  createdAt: string;
}

export interface EnrollmentCodeResponse {
  code: string;
  expiresAt: string;
  expiresInSeconds: number;
}

export interface EnrollmentCodeStatusResponse {
  code: string;
  status: 'pending' | 'used' | 'expired';
  usedDeviceId?: string | null;
  expiresAt: string;
}

export interface AgentEnrollPayload {
  code: string;
  deviceName?: string;
  serverUrl?: string;
  allowInsecureTls?: boolean;
}

export interface AgentEnrollResponse {
  deviceId: string;
  accessToken: string;
  refreshToken: string;
  tokenType: string;
  expiresIn: number;
  policyVersion: number;
}

export interface ParentLoginResult {
  token: string;
  requiresTotp: boolean;
  challengeToken?: string | null;
  totpEnabled: boolean;
  username: string;
  role?: UserRole;
  childId?: string | null;
  csrfToken?: string;
}

export interface ParentAuthProfile {
  id: string;
  username: string;
  fullName: string;
  role?: UserRole;
  childId?: string | null;
  totpEnabled: boolean;
}

export interface TotpSetupBundle {
  secret: string;
  otpauthUri: string;
  issuer: string;
  accountName: string;
  totpEnabled: boolean;
}

export type OgkActiveMode = 'agent' | 'parent';

declare global {
  interface Window {
    __OGK_CONFIG__?: OgkRuntimeConfig;
  }
}
