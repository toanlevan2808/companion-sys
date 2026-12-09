import {
  AGE_PROFILES,
  CATEGORY_DISTRIBUTION,
  INITIAL_APPS,
  INITIAL_REQUESTS,
  INITIAL_WEB_CATEGORIES,
  TOP_WEEKLY_APPS,
  WEEKLY_USAGE,
} from '../data/initialData';
import {
  AGE_TIER_WEB_DEFAULTS,
  DOMAIN_CLASSIFICATION_TABLE,
  WEB_CATEGORIES_6,
  evaluateDomainPolicy,
  getDefaultWebCategoriesForAge,
  runDnsBenchmarkSimulation,
} from '../data/domainCatalog';
import {
  isProtectedAppName,
  isProtectedWebCategoryName,
  SAFETY_EXCEPTIONS,
} from '../data/safetyPolicy';
import {
  createDefaultScheduleMatrix,
  isScheduleSlotAllowed,
  type AgeTierId,
  type AppCategory,
  type AppRule,
  type CategoryBudgetRule,
  type ChildRequest,
  type RemoteCommandNotice,
  type TaskRewardItem,
  type WarningLevel,
  type WebCategoryRule,
  type WebPolicy,
} from '../types';
import type {
  AgentBlockReason,
  AgentEnrollPayload,
  AgentEnrollResponse,
  AgentStatusResponse,
  AuditLogEntry,
  BlockedProcessPopup,
  CategoryBudgetInput,
  ChildProfileItem,
  CreateChildProfilePayload,
  CreateTaskRewardPayload,
  DemoSimulateAction,
  DnsBenchmarkResult,
  DnsProxyStats,
  DnsTestResult,
  DomainCatalogResponse,
  EnrollmentCodeResponse,
  EnrollmentCodeStatusResponse,
  OgkServerEvent,
  OgkStateSnapshot,
  ParentAuthProfile,
  ParentDeviceSummary,
  SubmitRequestPayload,
  TopDomainItem,
  TotpSetupBundle,
  UpdateAgeProfilePayload,
  UpdateChildProfilePayload,
  UpdateDeviceProfilePayload,
  WipeChildDataResponse,
} from './types';

type MockEventSink = (event: OgkServerEvent) => void;

function todayDateKey(): string {
  const now = new Date();
  const y = now.getFullYear();
  const m = String(now.getMonth() + 1).padStart(2, '0');
  const d = String(now.getDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

function formatNowViLabel(): string {
  const now = new Date();
  const hh = String(now.getHours()).padStart(2, '0');
  const mm = String(now.getMinutes()).padStart(2, '0');
  const dd = String(now.getDate()).padStart(2, '0');
  const mo = String(now.getMonth() + 1).padStart(2, '0');
  const yyyy = now.getFullYear();
  return `${hh}:${mm} · ${dd}/${mo}/${yyyy}`;
}

const MOCK_TOP_DOMAINS: TopDomainItem[] = [
  { id: 'dom-1', domain: 'olm.vn', category: 'Giáo dục', queryCount: 42, blockedCount: 0 },
  { id: 'dom-2', domain: 'khanacademy.org', category: 'Giáo dục', queryCount: 31, blockedCount: 0 },
  { id: 'dom-3', domain: 'vioedu.vn', category: 'Giáo dục', queryCount: 28, blockedCount: 0 },
  { id: 'dom-4', domain: 'wikipedia.org', category: 'Giáo dục', queryCount: 24, blockedCount: 0 },
  { id: 'dom-5', domain: 'google.com', category: 'Giáo dục (SafeSearch)', queryCount: 22, blockedCount: 0 },
  { id: 'dom-6', domain: 'scratch.mit.edu', category: 'Giáo dục', queryCount: 19, blockedCount: 0 },
  { id: 'dom-7', domain: 'duolingo.com', category: 'Giáo dục', queryCount: 16, blockedCount: 0 },
  { id: 'dom-8', domain: 'youtube.com', category: 'Giải trí', queryCount: 14, blockedCount: 2 },
  { id: 'dom-9', domain: 'vnexpress.net', category: 'Giáo dục / Tin tức', queryCount: 11, blockedCount: 0 },
  { id: 'dom-10', domain: 'roblox.com', category: 'Trò chơi', queryCount: 9, blockedCount: 9 },
];

export class OgkMockAdapter {
  private state: OgkStateSnapshot;
  private eventSink?: MockEventSink;
  private mockTotpEnabled = false;
  private mockChildren: ChildProfileItem[] = [];
  private mockDevices: ParentDeviceSummary[] = [];
  private activeSecondsToday = 105 * 60;
  private lastTickPerfMs = performance.now();
  private tickRemainderMs = 0;
  private usageDateKey = todayDateKey();
  private graceRemainingSeconds = 0;
  private warnedLevels = new Set<number>();
  private idleSecondsOverride: number | null = null;
  private activeCategory: AppCategory = 'Học tập';
  private categorySeconds: Record<AppCategory, number> = {
    'Học tập': 45 * 60,
    'Trình duyệt': 25 * 60,
    'Giải trí': 20 * 60,
    Game: 15 * 60,
  };

  constructor(eventSink?: MockEventSink) {
    this.eventSink = eventSink;
    this.state = this.createInitialState();
    this.seedChildrenAndDevices();
  }

  private seedChildrenAndDevices(): void {
    const nowIso = new Date().toISOString();
    this.mockChildren = [
      {
        id: 'child-an',
        parentId: 'parent-mock',
        name: 'An',
        age: 11,
        ageTier: '9-11',
        deviceCount: 1,
        deviceIds: ['pc-phong-hoc'],
        createdAt: nowIso,
      },
    ];
    this.mockDevices = [
      {
        deviceId: 'pc-phong-hoc',
        childId: 'child-an',
        deviceName: 'PC-Phòng-học',
        childName: 'An',
        childAge: 11,
        online: true,
        paired: true,
        lastSyncedText: 'Vừa xong',
        policyVersion: 1,
        createdAt: nowIso,
      },
    ];
  }

  private createDefaultBudgets(): CategoryBudgetRule[] {
    return [
      {
        category: 'Học tập',
        dailyLimitMinutes: null,
        usedSecondsToday: this.categorySeconds['Học tập'],
        usedMinutesToday: Math.floor(this.categorySeconds['Học tập'] / 60),
        locked: false,
      },
      {
        category: 'Trình duyệt',
        dailyLimitMinutes: 120,
        usedSecondsToday: this.categorySeconds['Trình duyệt'],
        usedMinutesToday: Math.floor(this.categorySeconds['Trình duyệt'] / 60),
        locked: false,
      },
      {
        category: 'Giải trí',
        dailyLimitMinutes: 60,
        usedSecondsToday: this.categorySeconds['Giải trí'],
        usedMinutesToday: Math.floor(this.categorySeconds['Giải trí'] / 60),
        locked: false,
      },
      {
        category: 'Game',
        dailyLimitMinutes: 45,
        usedSecondsToday: this.categorySeconds.Game,
        usedMinutesToday: Math.floor(this.categorySeconds.Game / 60),
        locked: false,
      },
    ];
  }

  private createDefaultDnsStats(): DnsProxyStats {
    const nowIso = new Date().toISOString();
    return {
      running: true,
      host: '127.0.0.1',
      port: 53,
      configuredPort: 53,
      upstreamDns: '8.8.8.8:53',
      bindError: null,
      totalQueries: 142,
      allowedQueries: 118,
      blockedQueries: 18,
      safesearchRewrites: 6,
      dohBlockedQueries: 3,
      systemEnforcement: {
        platform: 'win32',
        isElevated: true,
        systemDnsEnforced: true,
        dohBrowserPolicyEnforced: true,
        processKillEnabled: true,
        nativeBlockPopupEnabled: true,
        blockDohEndpoints: true,
        dnsServerConfigured: '127.0.0.1',
        adaptersUpdated: ['Wi-Fi'],
      },
      recentEvents: [
        {
          timestamp: nowIso,
          domain: 'cloudflare-dns.com',
          qtype: 'A',
          action: 'block',
          categoryId: 'doh',
          categoryName: 'Điểm cuối DoH',
          reason: 'Phát hiện & chặn điểm cuối DNS-over-HTTPS (NXDOMAIN)',
        },
        {
          timestamp: nowIso,
          domain: 'www.google.com',
          qtype: 'A',
          action: 'safesearch',
          categoryId: 'education',
          categoryName: 'Google SafeSearch',
          reason: 'CNAME → forcesafesearch.google.com',
        },
        {
          timestamp: nowIso,
          domain: 'play.roblox.com',
          qtype: 'A',
          action: 'block',
          categoryId: 'games',
          categoryName: 'Trò chơi',
          reason: 'Kế thừa chặn tên miền con từ roblox.com (NXDOMAIN)',
        },
      ],
    };
  }

  private createInitialState(): OgkStateSnapshot {
    const nowIso = new Date().toISOString();
    return {
      apps: INITIAL_APPS.map((a) => ({
        ...a,
        executableNames: a.executableNames ? [...a.executableNames] : [],
        sha256Hashes: a.sha256Hashes ? [...a.sha256Hashes] : [],
      })),
      webCategories: INITIAL_WEB_CATEGORIES.map((c) => ({ ...c })),
      safeSearchEnabled: true,
      requests: INITIAL_REQUESTS.map((r) => ({ ...r })),
      selectedAgeTier: '9-11',
      usedMinutesToday: 105,
      bonusMinutes: 0,
      entertainmentRemaining: 15,
      limitPausedToday: false,
      remoteNotice: null,
      agentOnline: true,
      agentPaired: true,
      deviceInfo: {
        childName: 'An',
        childAge: 11,
        deviceName: 'PC-Phòng-học',
        online: true,
        paired: true,
        lastSyncedText: '2 phút trước',
        consentDate: '02/06/2026',
        consentPending: false,
        consentChangeSummary: null,
        consentAcknowledgedAt: '09:00 · 02/06/2026',
      },
      weeklyUsage: WEEKLY_USAGE.map((d) => ({ ...d })),
      reports: {
        dailyDurationMinutes: 105,
        dailyDurationLabel: '1g 45p',
        weeklyTotalDuration: '11g 15p',
        topWeeklyApps: TOP_WEEKLY_APPS.map((t) => ({ ...t })),
        topDomains: MOCK_TOP_DOMAINS.map((d) => ({ ...d })),
        categoryDistribution: CATEGORY_DISTRIBUTION.map((c) => ({ ...c })),
        blockedAppsCount: 2,
        blockedDomainsCount: 11,
        totalBlockedCount: 13,
      },
      ageProfiles: AGE_PROFILES.map((p) => ({
        ...p,
        bullets: [...p.bullets],
      })),
      auditLogs: [
        {
          id: 'aud-seed-1',
          deviceId: 'pc-phong-hoc',
          actor: 'Bé An',
          actorIp: '127.0.0.1',
          action: 'child_consent_acknowledged',
          summary: 'Bé An đã nghe giải thích và đồng thuận sử dụng chế độ Cân bằng (9–11 tuổi).',
          timestampLabel: '09:00 · 02/06/2026',
          oldValue: null,
          newValue: { ageTier: '9-11', consent: true },
          details: {},
          createdAt: nowIso,
        },
      ],
      deviceId: 'pc-phong-hoc',
      childId: 'child-an',
      policyVersion: 1,
      policySignature: 'hmac-sha256-mock-verified-0001',
      signatureAlg: 'HMAC-SHA256',
      signedAt: nowIso,
      lockedByParent: false,
      quotaLocked: false,
      weekdayLimitMinutes: 120,
      weekendLimitMinutes: 120,
      activePolicyBullets: [...AGE_PROFILES[1].bullets],
      osEmergencyCallsAllowed: true,
      safetyExceptions: SAFETY_EXCEPTIONS.map((item) => ({
        ...item,
        examples: [...item.examples],
      })),
      scheduleMatrix: createDefaultScheduleMatrix(true),
      scheduleLocked: false,
      gracePeriodSeconds: 60,
      graceRemainingSeconds: 0,
      activeWarningLevel: null,
      idleSeconds: 0,
      isIdlePaused: false,
      clockTamperCount: 0,
      lastClockTamperMessage: null,
      categoryBudgets: this.createDefaultBudgets(),
      activeCategory: 'Học tập',
      tasks: [
        {
          id: 'task-seed-1',
          deviceId: 'pc-phong-hoc',
          title: 'Hoàn thành 5 bài Toán luyện tập',
          description: 'Làm xong bài tập Toán trên phần mềm học tập để được thưởng thêm giờ.',
          rewardMinutes: 20,
          status: 'assigned',
          childNote: null,
          createdAt: nowIso,
          completedAt: null,
          approvedAt: null,
        },
      ],
      blockedPopups: [],
      dnsStats: this.createDefaultDnsStats(),
    };
  }

  private resolveEffectiveLimits() {
    const profiles = this.state.ageProfiles ?? AGE_PROFILES;
    const activeProfile =
      profiles.find((p) => p.id === this.state.selectedAgeTier) ??
      profiles[1] ??
      AGE_PROFILES[1];
    const weekdayLimitMinutes =
      activeProfile.weekdayLimitMinutes ?? activeProfile.dailyLimitMinutes;
    const weekendLimitMinutes =
      activeProfile.weekendLimitMinutes ?? activeProfile.dailyLimitMinutes;
    const dayOfWeek = new Date().getDay();
    const isWeekend = dayOfWeek === 0 || dayOfWeek === 6;
    const todayBaseLimit = isWeekend ? weekendLimitMinutes : weekdayLimitMinutes;
    const effectiveDailyLimit = todayBaseLimit + this.state.bonusMinutes;
    return {
      activeProfile,
      weekdayLimitMinutes,
      weekendLimitMinutes,
      isWeekend,
      effectiveDailyLimit,
    };
  }

  private syncCategoryBudgetState(): void {
    const current = this.state.categoryBudgets ?? this.createDefaultBudgets();
    this.state.categoryBudgets = current.map((b) => {
      const sec = Math.max(0, this.categorySeconds[b.category] ?? b.usedSecondsToday);
      const locked = b.dailyLimitMinutes !== null && sec >= b.dailyLimitMinutes * 60;
      return {
        ...b,
        usedSecondsToday: sec,
        usedMinutesToday: Math.floor(sec / 60),
        locked,
      };
    });
    this.state.activeCategory = this.activeCategory;
  }

  private computeWarning(remainingSec: number, paused: boolean): WarningLevel | null {
    if (paused || this.state.quotaLocked) return null;
    if (this.graceRemainingSeconds > 0) return 0;
    if (remainingSec > 0 && remainingSec <= 60) return 1;
    if (remainingSec > 60 && remainingSec <= 300) return 5;
    if (remainingSec > 300 && remainingSec <= 600) return 10;
    return null;
  }

  private syncWeeklyOverLimitFlags(
    weekdayLimit: number,
    weekendLimit: number
  ): void {
    const weekly = this.state.weeklyUsage ?? [];
    if (weekly.length === 0) return;
    const jsDay = new Date().getDay();
    const todayIdx = jsDay === 0 ? 6 : jsDay - 1;
    this.state.weeklyUsage = weekly.map((entry, idx) => {
      const isWeekendDay = idx >= 5;
      const limitForDay = isWeekendDay
        ? weekendLimit
        : weekdayLimit + (idx === todayIdx ? this.state.bonusMinutes : 0);
      const mins = idx === todayIdx ? this.state.usedMinutesToday : entry.minutes;
      return {
        ...entry,
        minutes: mins,
        overLimit: !this.state.limitPausedToday && mins > limitForDay,
      };
    });
  }

  private reevaluateQuotaLock(emitOnTrigger = false, allowGrace = true): void {
    const {
      weekdayLimitMinutes,
      weekendLimitMinutes,
      effectiveDailyLimit,
    } = this.resolveEffectiveLimits();
    this.state.weekdayLimitMinutes = weekdayLimitMinutes;
    this.state.weekendLimitMinutes = weekendLimitMinutes;
    this.syncWeeklyOverLimitFlags(weekdayLimitMinutes, weekendLimitMinutes);
    this.syncCategoryBudgetState();

    const scheduleAllowed = isScheduleSlotAllowed(this.state.scheduleMatrix);
    const scheduleLocked = !scheduleAllowed && !this.state.limitPausedToday;
    this.state.scheduleLocked = scheduleLocked;

    if (this.state.limitPausedToday) {
      this.state.quotaLocked = false;
      this.graceRemainingSeconds = 0;
      this.state.graceRemainingSeconds = 0;
      this.state.activeWarningLevel = null;
      return;
    }

    const limitSeconds = Math.max(60, effectiveDailyLimit * 60);
    const exceeded = this.activeSecondsToday >= limitSeconds;
    const wasLocked = Boolean(this.state.quotaLocked);

    if (!exceeded) {
      this.state.quotaLocked = false;
      this.graceRemainingSeconds = 0;
    } else if (this.graceRemainingSeconds > 0) {
      this.state.quotaLocked = false;
    } else if (allowGrace && !wasLocked && this.graceRemainingSeconds === 0) {
      // Trigger 60s save-work grace period when crossing the threshold naturally
      this.graceRemainingSeconds = this.state.gracePeriodSeconds ?? 60;
      this.state.quotaLocked = false;
      const hhmm = new Date().toLocaleTimeString('vi-VN', {
        hour: '2-digit',
        minute: '2-digit',
      });
      this.state.remoteNotice = {
        id: `grace-${Date.now()}`,
        type: 'break_15',
        title: 'Hết giờ — Còn 60 giây ân hạn để lưu bài',
        message:
          'Hạn mức hôm nay vừa hết. Hệ thống cho con thêm 60 giây để lưu bài học/tài liệu trước khi tự động khóa máy.',
        sentAt: hhmm,
      };
      this.pushAuditLog(
        'Hệ thống',
        'grace_started',
        'Bắt đầu khoảng ân hạn 60 giây để trẻ lưu bài trước khi khóa máy.'
      );
    } else {
      this.state.quotaLocked = true;
    }

    this.state.graceRemainingSeconds = this.graceRemainingSeconds;
    const remainingSec = this.state.quotaLocked
      ? 0
      : Math.max(0, limitSeconds - this.activeSecondsToday);
    const warn = this.computeWarning(
      remainingSec,
      Boolean(this.state.lockedByParent) || scheduleLocked
    );
    this.state.activeWarningLevel = warn;

    if (warn && (warn === 10 || warn === 5 || warn === 1) && !this.warnedLevels.has(warn)) {
      this.warnedLevels.add(warn);
      const hhmm = new Date().toLocaleTimeString('vi-VN', {
        hour: '2-digit',
        minute: '2-digit',
      });
      this.state.remoteNotice = {
        id: `warn-${warn}-${Date.now()}`,
        type: 'break_15',
        title: `Cảnh báo còn ${warn} phút sử dụng`,
        message: `Thời gian sử dụng máy hôm nay chỉ còn ${warn} phút. Con hãy chuẩn bị lưu bài và hoàn tất công việc nhé.`,
        sentAt: hhmm,
      };
    }

    if (this.state.quotaLocked && !wasLocked) {
      const hhmm = new Date().toLocaleTimeString('vi-VN', {
        hour: '2-digit',
        minute: '2-digit',
      });
      this.state.remoteNotice = {
        id: `quota-lock-${Date.now()}`,
        type: 'lock_now',
        title: 'Hết hạn mức sử dụng hôm nay',
        message: `Con đã dùng hết ${effectiveDailyLimit} phút cho phép hôm nay nên máy tự động khóa đúng hạn. Cuộc gọi khẩn cấp của hệ điều hành (111, 112, 113, 114, 115) luôn mở.`,
        sentAt: hhmm,
      };
      this.pushAuditLog(
        'Hệ thống',
        'quota_limit_reached',
        `Tự động khóa máy do đã đạt hạn mức ${effectiveDailyLimit} phút/ngày.`
      );
      if (emitOnTrigger) {
        this.emit({
          type: 'remote:command',
          payload: structuredClone(this.state.remoteNotice),
        });
      }
    }
  }

  private advanceQuotaClock(overrideElapsedSec?: number): void {
    const nowPerf = performance.now();
    const todayKey = todayDateKey();
    if (todayKey !== this.usageDateKey) {
      this.usageDateKey = todayKey;
      this.activeSecondsToday = 0;
      this.state.usedMinutesToday = 0;
      this.state.quotaLocked = false;
      this.state.limitPausedToday = false;
      this.graceRemainingSeconds = 0;
      this.warnedLevels.clear();
      this.categorySeconds = {
        'Học tập': 0,
        'Trình duyệt': 0,
        'Giải trí': 0,
        Game: 0,
      };
      this.lastTickPerfMs = nowPerf;
      this.tickRemainderMs = 0;
      return;
    }

    let elapsedSec = 0;
    if (overrideElapsedSec !== undefined) {
      elapsedSec = Math.max(0, Math.floor(overrideElapsedSec));
      this.lastTickPerfMs = nowPerf;
      this.tickRemainderMs = 0;
    } else {
      const deltaMs = Math.max(0, nowPerf - this.lastTickPerfMs) + this.tickRemainderMs;
      this.lastTickPerfMs = nowPerf;
      elapsedSec = Math.floor(deltaMs / 1000);
      this.tickRemainderMs = deltaMs - elapsedSec * 1000;
    }

    const idleSec = this.idleSecondsOverride ?? 0;
    const isIdlePaused = idleSec > 300;
    this.state.idleSeconds = idleSec;
    this.state.isIdlePaused = isIdlePaused;

    const scheduleAllowed = isScheduleSlotAllowed(this.state.scheduleMatrix);
    const scheduleLocked = !scheduleAllowed && !this.state.limitPausedToday;
    this.state.scheduleLocked = scheduleLocked;

    const isPausedOrLocked =
      Boolean(this.state.lockedByParent) ||
      Boolean(this.state.quotaLocked) ||
      Boolean(this.state.limitPausedToday) ||
      scheduleLocked ||
      isIdlePaused;

    if (isPausedOrLocked) {
      this.reevaluateQuotaLock(true, true);
      return;
    }

    if (elapsedSec > 0) {
      const clamped = Math.min(elapsedSec, 600);
      if (this.graceRemainingSeconds > 0) {
        this.graceRemainingSeconds = Math.max(0, this.graceRemainingSeconds - clamped);
        if (this.graceRemainingSeconds === 0) {
          this.state.quotaLocked = true;
          this.pushAuditLog(
            'Hệ thống',
            'grace_expired',
            'Hết 60 giây ân hạn lưu bài — tự động khóa máy.'
          );
          this.reevaluateQuotaLock(true, false);
          return;
        }
      } else {
        this.activeSecondsToday += clamped;
        this.categorySeconds[this.activeCategory] =
          (this.categorySeconds[this.activeCategory] ?? 0) + clamped;
        this.state.usedMinutesToday = Math.floor(this.activeSecondsToday / 60);
      }
    }
    this.reevaluateQuotaLock(true, true);
  }

  private pushAuditLog(
    actor: string,
    action: string,
    summary: string,
    details: Record<string, unknown> = {},
    oldValue?: unknown,
    newValue?: unknown
  ): void {
    const nextVersion = (this.state.policyVersion ?? 1) + 1;
    this.state.policyVersion = nextVersion;
    this.state.policySignature = `hmac-sha256-mock-v${String(nextVersion).padStart(4, '0')}`;
    this.state.signedAt = new Date().toISOString();
    const entry: AuditLogEntry = {
      id: `aud-mock-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
      deviceId: this.state.deviceId ?? 'pc-phong-hoc',
      actor,
      actorIp: '127.0.0.1',
      action,
      summary,
      timestampLabel: formatNowViLabel(),
      oldValue: oldValue ?? null,
      newValue: newValue ?? null,
      details: { summary, ...details },
      createdAt: new Date().toISOString(),
    };
    this.state.auditLogs = [entry, ...(this.state.auditLogs ?? [])].slice(0, 50);
  }

  public reset(): void {
    this.mockTotpEnabled = false;
    this.activeSecondsToday = 105 * 60;
    this.lastTickPerfMs = performance.now();
    this.tickRemainderMs = 0;
    this.usageDateKey = todayDateKey();
    this.graceRemainingSeconds = 0;
    this.warnedLevels.clear();
    this.idleSecondsOverride = null;
    this.activeCategory = 'Học tập';
    this.categorySeconds = {
      'Học tập': 45 * 60,
      'Trình duyệt': 25 * 60,
      'Giải trí': 20 * 60,
      Game: 15 * 60,
    };
    this.state = this.createInitialState();
    this.seedChildrenAndDevices();
  }

  public setEventSink(sink: MockEventSink): void {
    this.eventSink = sink;
  }

  private emit(event: OgkServerEvent): void {
    this.eventSink?.(event);
  }

  public async getSnapshot(): Promise<OgkStateSnapshot> {
    this.advanceQuotaClock();
    return structuredClone(this.state);
  }

  public async getAgentStatus(): Promise<AgentStatusResponse> {
    this.advanceQuotaClock();
    const {
      activeProfile: profile,
      weekdayLimitMinutes,
      weekendLimitMinutes,
      effectiveDailyLimit: dailyLimitMinutes,
    } = this.resolveEffectiveLimits();
    const quotaLocked = Boolean(this.state.quotaLocked) && !this.state.limitPausedToday;
    const remainingSecondsToday = quotaLocked
      ? 0
      : Math.max(0, dailyLimitMinutes * 60 - this.activeSecondsToday);
    const remainingMinutesToday = quotaLocked
      ? 0
      : Math.max(0, dailyLimitMinutes - this.state.usedMinutesToday);

    const mathApp = this.state.apps.find((a) => a.id === 'app-math');
    const gameApp = this.state.apps.find((a) => a.id === 'app-puzzle');
    const blockedApps = this.state.apps.filter((a) => !a.enabled);
    const blockedOrCustomCats = this.state.webCategories.filter(
      (c) =>
        c.policy === 'block' ||
        (c.policy === 'limit' && Boolean(c.reason?.trim()))
    );

    const blockReasons: AgentBlockReason[] = [
      ...blockedApps.map((app) => ({
        kind: 'app' as const,
        targetName: app.name,
        reason:
          app.blockReason?.trim() ||
          app.scheduleText ||
          'Ứng dụng đang bị tắt quyền mở theo thỏa thuận gia đình.',
        durationLabel: app.blockDurationLabel ?? null,
        unlockHint: 'Con có thể gửi lời xin phép bố mẹ nếu cần dùng.',
      })),
      ...(gameApp?.enabled
        ? [
            {
              kind: 'app' as const,
              targetName: gameApp.name,
              reason: `Ngoài khung giờ cho phép (${gameApp.scheduleText}).`,
              durationLabel: gameApp.scheduleText,
              unlockHint: 'Mở lại T7 lúc 19:00 hoặc bấm Xin bố mẹ mở ngay.',
            },
          ]
        : []),
      ...blockedOrCustomCats.map((cat) => ({
        kind: 'web' as const,
        targetName:
          cat.policy === 'limit' ? `${cat.name} (Hạn chế)` : cat.name,
        reason:
          cat.reason?.trim() ||
          `Danh mục “${cat.name}” đang ở chế độ Chặn để bảo vệ an toàn trực tuyến.`,
        unlockHint: 'Không giải mã HTTPS, chỉ kiểm tra theo tên miền/danh mục.',
      })),
    ];

    const isLocked =
      Boolean(this.state.lockedByParent) ||
      Boolean(this.state.scheduleLocked) ||
      quotaLocked ||
      this.state.remoteNotice?.type === 'lock_now';
    const serviceStatus = isLocked
      ? 'locked'
      : this.state.limitPausedToday || this.state.isIdlePaused
      ? 'paused'
      : 'running';

    const budgets = this.state.categoryBudgets ?? [];
    const eduB = budgets.find((b) => b.category === 'Học tập');
    const entB = budgets.find((b) => b.category === 'Giải trí');
    const gameB = budgets.find((b) => b.category === 'Game');
    const gameRem =
      gameB && gameB.dailyLimitMinutes !== null
        ? Math.max(0, gameB.dailyLimitMinutes - gameB.usedMinutesToday)
        : null;

    return {
      childName: this.state.deviceInfo?.childName ?? 'An',
      childAge: this.state.deviceInfo?.childAge ?? 11,
      deviceName: this.state.deviceInfo?.deviceName ?? 'PC-Phòng-học',
      dateLabel: 'Thứ Bảy, 13/06/2026',
      usedMinutesToday: this.state.usedMinutesToday,
      dailyLimitMinutes,
      remainingMinutesToday,
      remainingSecondsToday,
      weekdayLimitMinutes,
      weekendLimitMinutes,
      quotaLocked,
      activePolicyBullets: [...profile.bullets],
      entertainmentRemaining: this.state.entertainmentRemaining,
      limitPausedToday: this.state.limitPausedToday,
      profileTier: profile.id,
      profileLabel: `${profile.title} (${profile.ageRange})`,
      serviceStatus,
      serviceStatusLabel:
        this.state.lockedByParent
          ? 'Đang khóa máy (Vẫn mở gọi khẩn cấp)'
          : this.state.scheduleLocked
          ? 'Ngoài khung giờ 7×48 — Đang khóa máy (Vẫn mở gọi khẩn cấp)'
          : quotaLocked
          ? 'Hết hạn mức hôm nay — Đang khóa máy (Vẫn mở gọi khẩn cấp)'
          : this.state.isIdlePaused
          ? 'Tạm dừng đếm (Không thao tác > 5 phút)'
          : serviceStatus === 'paused'
          ? 'Đang tạm dừng'
          : serviceStatus === 'locked'
          ? 'Sắp khóa máy'
          : 'Công khai',
      allowedCategories: [
        {
          id: 'cat-study',
          name: 'Phần mềm học tập',
          subtitle:
            eduB?.dailyLimitMinutes === null
              ? `Không giới hạn (đã dùng ${eduB?.usedMinutesToday ?? 0}p)`
              : `Đã dùng ${eduB?.usedMinutesToday ?? 0}/${eduB?.dailyLimitMinutes ?? 120}p`,
          statusLabel:
            mathApp?.enabled && !eduB?.locked
              ? eduB?.dailyLimitMinutes === null
                ? 'Không giới hạn'
                : 'Đang mở'
              : 'Đang đóng',
          statusTone: mathApp?.enabled && !eduB?.locked ? 'open' : 'closed',
          iconType: 'math',
        },
        {
          id: 'cat-entertainment',
          name: 'Giải trí',
          subtitle:
            entB && entB.dailyLimitMinutes !== null
              ? `Đã dùng ${entB.usedMinutesToday}/${entB.dailyLimitMinutes} phút`
              : `Còn ${this.state.entertainmentRemaining} phút hôm nay`,
          statusLabel: entB?.locked
            ? 'Hết ngân sách'
            : this.state.entertainmentRemaining <= 20
            ? 'Sắp hết'
            : 'Đang mở',
          statusTone: entB?.locked
            ? 'closed'
            : this.state.entertainmentRemaining <= 20
            ? 'warning'
            : 'open',
          iconType: 'video',
        },
        {
          id: 'cat-game',
          name: 'Game',
          subtitle:
            gameB && gameB.dailyLimitMinutes !== null
              ? `Đã dùng ${gameB.usedMinutesToday}/${gameB.dailyLimitMinutes} phút hôm nay`
              : 'Mở lại T7 lúc 19:00',
          statusLabel: gameB?.locked
            ? 'Hết ngân sách'
            : gameApp?.enabled
            ? gameRem !== null
              ? `Còn ${gameRem}p`
              : 'Đang mở'
            : 'Đã khóa',
          statusTone:
            gameB?.locked || !gameApp?.enabled
              ? 'closed'
              : gameRem !== null && gameRem <= 10
              ? 'warning'
              : 'open',
          iconType: 'game',
        },
      ],
      blockReasons: [
        ...budgets
          .filter((b) => b.locked && b.dailyLimitMinutes !== null)
          .map((b) => ({
            kind: 'app' as const,
            targetName: `Nhóm ${b.category}`,
            reason: `Đã hết ngân sách riêng ${b.dailyLimitMinutes} phút/ngày cho nhóm ${b.category} (nhóm khác vẫn độc lập).`,
            durationLabel: 'Hết hạn mức nhóm hôm nay',
            unlockHint: 'Con vẫn có thể dùng nhóm Học tập hoặc làm nhiệm vụ để thưởng giờ.',
          })),
        ...blockReasons,
      ],
      apps: structuredClone(this.state.apps),
      remoteNotice: structuredClone(this.state.remoteNotice),
      syncedAt: new Date().toISOString(),
      consentDate: this.state.deviceInfo?.consentDate ?? '02/06/2026',
      consentPending: Boolean(this.state.deviceInfo?.consentPending),
      consentChangeSummary: this.state.deviceInfo?.consentChangeSummary ?? null,
      consentAcknowledgedAt:
        this.state.deviceInfo?.consentAcknowledgedAt ?? null,
      weeklyUsage: structuredClone(this.state.weeklyUsage ?? []),
      reports: structuredClone(this.state.reports ?? null),
      auditLogs: structuredClone(this.state.auditLogs ?? []),
      paired: true,
      // Chế độ Mock là dữ liệu giả để xem thử → luôn cho hiện công cụ mô phỏng
      demoMode: true,
      deviceId: this.state.deviceId ?? 'pc-phong-hoc',
      childId: this.state.childId ?? 'child-an',
      policyVersion: this.state.policyVersion ?? 1,
      policySignature:
        this.state.policySignature ?? 'hmac-sha256-mock-verified-0001',
      signatureValid: true,
      visibleIndicatorActive: true,
      serverUrl: 'mock://ogk-server',
      unsyncedRequestCount: 0,
      osEmergencyCallsAllowed: true,
      safetyExceptions: SAFETY_EXCEPTIONS.map((item) => ({
        ...item,
        examples: [...item.examples],
      })),
      scheduleMatrix: structuredClone(this.state.scheduleMatrix),
      scheduleLocked: Boolean(this.state.scheduleLocked),
      gracePeriodSeconds: this.state.gracePeriodSeconds ?? 60,
      graceRemainingSeconds: this.graceRemainingSeconds,
      activeWarningLevel: this.state.activeWarningLevel ?? null,
      idleSeconds: this.idleSecondsOverride ?? 0,
      isIdlePaused: Boolean(this.state.isIdlePaused),
      clockTamperCount: this.state.clockTamperCount ?? 0,
      lastClockTamperMessage: this.state.lastClockTamperMessage ?? null,
      categoryBudgets: structuredClone(this.state.categoryBudgets ?? []),
      activeCategory: this.activeCategory,
      tasks: structuredClone(this.state.tasks ?? []),
      blockedPopups: structuredClone(this.state.blockedPopups ?? []),
      dnsStats: structuredClone(
        this.state.dnsStats ?? this.createDefaultDnsStats()
      ),
    };
  }

  public async listChildren(): Promise<ChildProfileItem[]> {
    return structuredClone(this.mockChildren);
  }

  public async createChild(
    payload: CreateChildProfilePayload
  ): Promise<ChildProfileItem> {
    const tier: AgeTierId =
      payload.ageTier ??
      (payload.age <= 8 ? '6-8' : payload.age <= 11 ? '9-11' : '12-14');
    const created: ChildProfileItem = {
      id: `child-${Date.now().toString(36)}`,
      parentId: 'parent-mock',
      name: payload.name.trim(),
      age: Math.max(3, Math.min(18, Math.round(payload.age))),
      ageTier: tier,
      deviceCount: 0,
      deviceIds: [],
      createdAt: new Date().toISOString(),
    };
    this.mockChildren = [...this.mockChildren, created];
    return structuredClone(created);
  }

  public async updateChild(
    childId: string,
    payload: UpdateChildProfilePayload
  ): Promise<ChildProfileItem> {
    let target: ChildProfileItem | undefined;
    this.mockChildren = this.mockChildren.map((child) => {
      if (child.id !== childId) return child;
      target = {
        ...child,
        name: payload.name?.trim() || child.name,
        age: payload.age ?? child.age,
        ageTier: payload.ageTier ?? child.ageTier,
      };
      return target;
    });
    if (!target) {
      throw new Error('Không tìm thấy hồ sơ trẻ.');
    }
    return structuredClone(target);
  }

  public async revokeDevice(
    deviceId: string
  ): Promise<{ ok: boolean; deviceId: string; revoked: boolean }> {
    this.mockDevices = this.mockDevices.filter((d) => d.deviceId !== deviceId);
    this.mockChildren = this.mockChildren.map((child) => {
      const nextIds = child.deviceIds.filter((id) => id !== deviceId);
      return {
        ...child,
        deviceIds: nextIds,
        deviceCount: nextIds.length,
      };
    });
    this.pushAuditLog(
      'Phụ huynh',
      'device_revoked',
      `Thu hồi chứng chỉ và gỡ thiết bị ${deviceId} khỏi tài khoản gia đình.`,
      { deviceId },
      { paired: true, deviceId },
      { paired: false, revoked: true }
    );
    return { ok: true, deviceId, revoked: true };
  }

  public async wipeChildData(childId: string): Promise<WipeChildDataResponse> {
    const activeTarget = childId || this.state.childId || 'child-an';
    this.activeSecondsToday = 0;
    this.state.usedMinutesToday = 0;
    this.state.bonusMinutes = 0;
    this.state.quotaLocked = false;
    this.graceRemainingSeconds = 0;
    this.state.graceRemainingSeconds = 0;
    this.state.clockTamperCount = 0;
    this.state.lastClockTamperMessage = null;
    this.categorySeconds = {
      'Học tập': 0,
      'Trình duyệt': 0,
      'Giải trí': 0,
      Game: 0,
    };
    this.syncCategoryBudgetState();
    this.state.weeklyUsage = (this.state.weeklyUsage ?? []).map((d) => ({
      ...d,
      minutes: 0,
      overLimit: false,
    }));
    this.state.reports = {
      dailyDurationMinutes: 0,
      dailyDurationLabel: '0p',
      weeklyTotalDuration: '0p',
      topWeeklyApps: [],
      topDomains: [],
      categoryDistribution: [],
      blockedAppsCount: 0,
      blockedDomainsCount: 0,
      totalBlockedCount: 0,
    };
    this.state.requests = [];
    this.state.tasks = [];
    this.state.auditLogs = [];
    this.state.blockedPopups = [];
    if (this.state.dnsStats) {
      this.state.dnsStats = {
        ...this.state.dnsStats,
        totalQueries: 0,
        allowedQueries: 0,
        blockedQueries: 0,
        safesearchRewrites: 0,
        dohBlockedQueries: 0,
        recentEvents: [],
      };
    }
    const snap = await this.getSnapshot();
    this.emit({ type: 'device:snapshot', payload: snap });
    return {
      ok: true,
      childId: activeTarget,
      deletedServerRecords: 18,
      dispatchedAgentDevices: [this.state.deviceId ?? 'pc-phong-hoc'],
      message:
        'Đã xóa toàn bộ nhật ký hoạt động, báo cáo, yêu cầu và bộ đệm Agent của trẻ.',
    };
  }

  public async listDevices(): Promise<ParentDeviceSummary[]> {
    return this.mockDevices.map((d) => ({
      ...d,
      deviceName:
        d.deviceId === (this.state.deviceId ?? 'pc-phong-hoc')
          ? this.state.deviceInfo?.deviceName ?? d.deviceName
          : d.deviceName,
      childName:
        d.deviceId === (this.state.deviceId ?? 'pc-phong-hoc')
          ? this.state.deviceInfo?.childName ?? d.childName
          : d.childName,
      childAge:
        d.deviceId === (this.state.deviceId ?? 'pc-phong-hoc')
          ? this.state.deviceInfo?.childAge ?? d.childAge
          : d.childAge,
      online: this.state.agentOnline,
      lastSyncedText: this.state.deviceInfo?.lastSyncedText ?? d.lastSyncedText,
      policyVersion: this.state.policyVersion ?? d.policyVersion,
    }));
  }

  public async createEnrollmentCode(): Promise<EnrollmentCodeResponse> {
    const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    let code = '';
    for (let i = 0; i < 8; i++) {
      code += chars[Math.floor(Math.random() * chars.length)];
    }
    return {
      code,
      expiresAt: new Date(Date.now() + 10 * 60 * 1000).toISOString(),
      expiresInSeconds: 600,
    };
  }

  public async getEnrollmentCodeStatus(
    code: string
  ): Promise<EnrollmentCodeStatusResponse> {
    return {
      code,
      status: 'pending',
      usedDeviceId: null,
      expiresAt: new Date(Date.now() + 10 * 60 * 1000).toISOString(),
    };
  }

  public async enrollDevice(
    payload: AgentEnrollPayload
  ): Promise<AgentEnrollResponse> {
    return {
      deviceId: 'pc-phong-hoc',
      accessToken: `mock-agent.${payload.code}.token`,
      refreshToken: 'mock-refresh-token',
      tokenType: 'Bearer',
      expiresIn: 1800,
      policyVersion: 1,
    };
  }

  public async toggleApp(
    appId: string,
    enabled?: boolean,
    options?: {
      reason?: string;
      durationLabel?: string;
      durationMinutes?: number;
      executableNames?: string[];
      sha256Hashes?: string[];
    }
  ): Promise<AppRule[]> {
    this.state.apps = this.state.apps.map((app) => {
      if (app.id !== appId) return app;
      const nextEnabled = enabled !== undefined ? enabled : !app.enabled;
      if (!nextEnabled && isProtectedAppName(app.name)) return app;
      const nextExecutableNames =
        options?.executableNames !== undefined
          ? options.executableNames.map((e) => e.trim().toLowerCase()).filter(Boolean)
          : app.executableNames;
      const nextSha256Hashes =
        options?.sha256Hashes !== undefined
          ? options.sha256Hashes
              .map((h) => h.trim().toLowerCase())
              .filter((h) => /^[0-9a-f]{64}$/.test(h))
          : app.sha256Hashes;
      if (nextEnabled) {
        return {
          ...app,
          enabled: true,
          executableNames: nextExecutableNames,
          sha256Hashes: nextSha256Hashes,
          blockReason: null,
          blockDurationLabel: null,
          blockUntil: null,
        };
      }
      const durationLabel =
        options?.durationLabel?.trim() ||
        (options?.durationMinutes
          ? `Trong ${options.durationMinutes} phút`
          : 'Cho đến khi phụ huynh mở lại');
      return {
        ...app,
        enabled: false,
        executableNames: nextExecutableNames,
        sha256Hashes: nextSha256Hashes,
        blockReason:
          options?.reason?.trim() ||
          'Tạm khóa để con tập trung học tập, xong bài có thể gửi lời xin mở lại.',
        blockDurationLabel: durationLabel,
        blockUntil: options?.durationMinutes
          ? new Date(Date.now() + options.durationMinutes * 60_000).toISOString()
          : null,
      };
    });
    const targetApp = this.state.apps.find((a) => a.id === appId);
    if (targetApp) {
      this.pushAuditLog(
        'Phụ huynh',
        'app_rule_toggled',
        targetApp.enabled
          ? `Cập nhật/mở quyền sử dụng “${targetApp.name}” (${targetApp.sha256Hashes?.length ?? 0} SHA-256).`
          : `Tạm chặn “${targetApp.name}” (${targetApp.blockDurationLabel || 'đến khi mở lại'}).`
      );
    }
    const snapshot = structuredClone(this.state.apps);
    this.emit({ type: 'rule:updated', payload: { apps: snapshot } });
    return snapshot;
  }

  public async updateWebPolicy(
    categoryId: string,
    policy: WebPolicy,
    reason?: string
  ): Promise<WebCategoryRule[]> {
    this.state.webCategories = this.state.webCategories.map((cat) => {
      if (cat.id !== categoryId) return cat;
      if (policy !== 'allow' && isProtectedWebCategoryName(cat.name)) return cat;
      const nextReason =
        policy === 'allow'
          ? null
          : reason !== undefined
          ? reason.trim() || null
          : policy === 'block'
          ? cat.reason ||
            `Danh mục web “${cat.name}” đang bị chặn theo thỏa thuận gia đình.`
          : cat.reason ?? null;
      return { ...cat, policy, reason: nextReason };
    });
    const targetCat = this.state.webCategories.find((c) => c.id === categoryId);
    if (targetCat) {
      const label =
        policy === 'block' ? 'Chặn' : policy === 'limit' ? 'Hạn chế' : 'Cho phép';
      this.pushAuditLog(
        'Phụ huynh',
        'web_category_updated',
        `Lọc web “${targetCat.name}”: ${label}${targetCat.reason ? ` — ${targetCat.reason}` : ''}.`
      );
    }
    const snapshot = structuredClone(this.state.webCategories);
    this.emit({ type: 'rule:updated', payload: { webCategories: snapshot } });
    return snapshot;
  }

  public async applyWebCategoryPreset(
    ageTier: AgeTierId
  ): Promise<WebCategoryRule[]> {
    const preset = getDefaultWebCategoriesForAge(ageTier);
    this.state.webCategories = preset;
    this.pushAuditLog(
      'Phụ huynh',
      'web_category_preset_applied',
      `Áp dụng bộ lọc web 6 nhóm mặc định cho lứa tuổi ${ageTier}.`
    );
    const snapshot = structuredClone(this.state.webCategories);
    this.emit({ type: 'rule:updated', payload: { webCategories: snapshot } });
    return snapshot;
  }

  public async getDnsStatus(): Promise<DnsProxyStats> {
    if (!this.state.dnsStats) {
      this.state.dnsStats = this.createDefaultDnsStats();
    }
    return structuredClone(this.state.dnsStats);
  }

  public async testDnsQuery(
    domain: string,
    qtype: 'A' | 'AAAA' | 'CNAME' = 'A'
  ): Promise<DnsTestResult> {
    const gameBudgetLocked = Boolean(
      (this.state.categoryBudgets ?? []).find((b) => b.category === 'Game')
        ?.locked
    );
    const decision = evaluateDomainPolicy({
      domain,
      webCategories: this.state.webCategories,
      safeSearchEnabled: this.state.safeSearchEnabled,
      ageTier: this.state.selectedAgeTier,
      blockDoh: true,
      gameBudgetLocked,
    });
    const stats = this.state.dnsStats ?? this.createDefaultDnsStats();
    stats.totalQueries += 1;
    const nowIso = new Date().toISOString();

    if (decision.action === 'block') {
      stats.blockedQueries += 1;
      if (decision.dohBypassDetected) {
        stats.dohBlockedQueries = (stats.dohBlockedQueries ?? 0) + 1;
      }
      stats.recentEvents = [
        {
          timestamp: nowIso,
          domain: decision.domain,
          qtype,
          action: 'block' as const,
          categoryId: decision.categoryId,
          categoryName: decision.categoryName,
          reason: decision.reason,
        },
        ...stats.recentEvents,
      ].slice(0, 25);
    } else if (decision.action === 'safesearch') {
      stats.safesearchRewrites += 1;
      stats.recentEvents = [
        {
          timestamp: nowIso,
          domain: decision.domain,
          qtype,
          action: 'safesearch' as const,
          categoryId: decision.categoryId,
          categoryName: decision.safeSearchProvider || 'SafeSearch',
          reason: `CNAME → ${decision.safeSearchTarget}`,
        },
        ...stats.recentEvents,
      ].slice(0, 25);
    } else {
      stats.allowedQueries += 1;
    }
    this.state.dnsStats = stats;

    const answers =
      decision.action === 'block'
        ? []
        : decision.action === 'safesearch'
        ? [
            {
              name: decision.domain,
              type: 'CNAME',
              ttl: '300',
              value: decision.safeSearchTarget || 'forcesafesearch.google.com',
            },
            ...(qtype === 'A' && decision.safeSearchIp
              ? [
                  {
                    name:
                      decision.safeSearchTarget || 'forcesafesearch.google.com',
                    type: 'A',
                    ttl: '300',
                    value: decision.safeSearchIp,
                  },
                ]
              : []),
          ]
        : [
            {
              name: decision.domain,
              type: qtype,
              ttl: '300',
              value: qtype === 'AAAA' ? '2606:4700::6810' : '104.18.2.20',
            },
          ];

    return {
      ...decision,
      wireResponse: {
        valid: true,
        txId: 4660,
        qname: decision.domain,
        qtype,
        rcode: decision.action === 'block' ? 3 : 0,
        rcodeLabel: decision.action === 'block' ? 'NXDOMAIN' : 'NOERROR',
        answers,
      },
      dnsStats: structuredClone(stats),
    };
  }

  public async runDnsBenchmark(): Promise<DnsBenchmarkResult> {
    const gameBudgetLocked = Boolean(
      (this.state.categoryBudgets ?? []).find((b) => b.category === 'Game')
        ?.locked
    );
    return runDnsBenchmarkSimulation({
      webCategories: this.state.webCategories,
      safeSearchEnabled: this.state.safeSearchEnabled,
      ageTier: this.state.selectedAgeTier,
      blockDoh: true,
      gameBudgetLocked,
    });
  }

  public async getDomainCatalog(): Promise<DomainCatalogResponse> {
    return {
      totalCount: DOMAIN_CLASSIFICATION_TABLE.length,
      categories: WEB_CATEGORIES_6.map((s) => ({
        id: s.id,
        name: s.name,
        description: s.description,
      })),
      ageDefaults: AGE_TIER_WEB_DEFAULTS,
      entries: DOMAIN_CLASSIFICATION_TABLE,
    };
  }

  public async acknowledgeBlockedPopup(
    popupId: string
  ): Promise<BlockedProcessPopup[]> {
    this.state.blockedPopups = (this.state.blockedPopups ?? []).map((p) =>
      p.id === popupId ? { ...p, acknowledged: true } : p
    );
    const updated = structuredClone(this.state.blockedPopups ?? []);
    this.emit({ type: 'device:snapshot', payload: await this.getSnapshot() });
    return updated;
  }

  public async toggleSafeSearch(): Promise<boolean> {
    this.state.safeSearchEnabled = !this.state.safeSearchEnabled;
    this.pushAuditLog(
      'Phụ huynh',
      'safesearch_toggled',
      this.state.safeSearchEnabled
        ? 'Bật SafeSearch & YouTube Hạn chế.'
        : 'Tắt SafeSearch & YouTube Hạn chế.'
    );
    this.emit({
      type: 'rule:updated',
      payload: { safeSearchEnabled: this.state.safeSearchEnabled },
    });
    return this.state.safeSearchEnabled;
  }

  public async submitChildRequest(
    payload: SubmitRequestPayload
  ): Promise<ChildRequest> {
    const newReq: ChildRequest = {
      id: `req-${Date.now()}`,
      type: payload.type,
      title: payload.title,
      reason: payload.reason,
      sender: 'Bé An',
      timestamp: 'Vừa xong',
      status: 'pending',
      minutesDelta: payload.minutesDelta,
      iconType: payload.type === 'extra_time' ? 'stopwatch' : 'puzzle',
    };
    this.state.requests = [newReq, ...this.state.requests];
    const cloned = structuredClone(newReq);
    this.emit({ type: 'request:created', payload: cloned });
    return cloned;
  }

  public async resolveRequest(
    id: string,
    decision: 'approved' | 'rejected'
  ): Promise<OgkStateSnapshot> {
    const target = this.state.requests.find((r) => r.id === id);
    this.state.requests = this.state.requests.map((r) =>
      r.id === id ? { ...r, status: decision } : r
    );

    if (decision === 'approved' && target) {
      if (target.type === 'extra_time' && target.minutesDelta) {
        this.state.bonusMinutes += target.minutesDelta;
        this.state.entertainmentRemaining += target.minutesDelta;
        this.reevaluateQuotaLock(false);
        if (!this.state.quotaLocked && this.state.remoteNotice?.id.startsWith('quota-lock-')) {
          this.state.remoteNotice = null;
        }
      } else if (target.type === 'open_app') {
        const titleLower = target.title.toLowerCase();
        let matched = false;
        this.state.apps = this.state.apps.map((app) => {
          if (titleLower.includes(app.name.toLowerCase())) {
            matched = true;
            return {
              ...app,
              enabled: true,
              blockReason: null,
              blockDurationLabel: null,
              blockUntil: null,
            };
          }
          return app;
        });
        this.state.webCategories = this.state.webCategories.map((cat) => {
          if (titleLower.includes(cat.name.toLowerCase())) {
            matched = true;
            return { ...cat, policy: 'allow', reason: null };
          }
          return cat;
        });
        if (!matched) {
          this.state.apps = this.state.apps.map((app) =>
            app.id === 'app-puzzle' ? { ...app, enabled: true } : app
          );
        }
      }
    }

    this.emit({ type: 'request:resolved', payload: { id, status: decision } });
    return this.getSnapshot();
  }

  public async sendRemoteCommand(
    type: RemoteCommandNotice['type'],
    options?: {
      reason?: string;
      durationLabel?: string;
      durationMinutes?: number;
    }
  ): Promise<RemoteCommandNotice> {
    const now = new Date();
    const sentAt = now.toLocaleTimeString('vi-VN', {
      hour: '2-digit',
      minute: '2-digit',
    });

    let notice: RemoteCommandNotice;
    if (type === 'break_15') {
      notice = {
        id: `cmd-${Date.now()}`,
        type,
        title: 'Cho nghỉ 15 phút',
        message:
          'Phụ huynh tạm dừng đồng hồ giới hạn 15 phút để con nghỉ ngơi mắt.',
        sentAt,
      };
    } else if (type === 'pause_today') {
      this.state.limitPausedToday = true;
      this.state.quotaLocked = false;
      this.state.scheduleLocked = false;
      this.graceRemainingSeconds = 0;
      this.state.graceRemainingSeconds = 0;
      notice = {
        id: `cmd-${Date.now()}`,
        type,
        title: 'Tạm dừng giới hạn hôm nay',
        message: 'Phụ huynh đã bỏ giới hạn thời gian cho riêng hôm nay.',
        sentAt,
      };
    } else if (type === 'unlock') {
      this.state.lockedByParent = false;
      if (this.state.quotaLocked || this.graceRemainingSeconds > 0) {
        this.state.quotaLocked = false;
        this.graceRemainingSeconds = 0;
        this.state.graceRemainingSeconds = 0;
        this.state.limitPausedToday = true;
      }
      this.lastTickPerfMs = performance.now();
      this.tickRemainderMs = 0;
      const cleanedReason = options?.reason?.trim();
      notice = {
        id: `cmd-${Date.now()}`,
        type,
        title: 'Mở khóa máy',
        message: cleanedReason
          ? `Phụ huynh đã mở khóa máy từ xa. Lý do: ${cleanedReason}`
          : 'Phụ huynh đã mở khóa máy từ xa để con tiếp tục học tập.',
        sentAt,
      };
    } else {
      this.state.lockedByParent = true;
      const cleanedReason = options?.reason?.trim();
      const cleanedDuration =
        options?.durationLabel?.trim() ||
        (options?.durationMinutes
          ? `Trong ${options.durationMinutes} phút`
          : '');
      const durationPart = cleanedDuration ? ` (${cleanedDuration})` : '';
      const reasonPart = cleanedReason ? ` Lý do: ${cleanedReason}.` : '';
      notice = {
        id: `cmd-${Date.now()}`,
        type,
        title: 'Khóa máy ngay',
        message:
          cleanedReason || cleanedDuration
            ? `Phụ huynh tạm khóa máy${durationPart}.${reasonPart} Con hãy lưu bài đang làm nhé. Cuộc gọi khẩn cấp của hệ điều hành (111, 112, 113, 114, 115) không bao giờ bị chặn.`
            : 'Phụ huynh yêu cầu khóa máy sau 60 giây — con hãy lưu bài đang làm nhé. Cuộc gọi khẩn cấp của hệ điều hành (111, 112, 113, 114, 115) không bao giờ bị chặn.',
        sentAt,
      };
    }

    this.state.remoteNotice = notice;
    this.pushAuditLog(
      'Phụ huynh',
      `remote_command:${type}`,
      `Phụ huynh gửi lệnh điều khiển từ xa: ${notice.title}`,
      {
        reason: options?.reason?.trim() || null,
        durationLabel: options?.durationLabel?.trim() || null,
      }
    );
    const cloned = structuredClone(notice);
    this.emit({ type: 'remote:command', payload: cloned });
    this.emit({ type: 'device:snapshot', payload: await this.getSnapshot() });
    return cloned;
  }

  public async dismissRemoteNotice(): Promise<void> {
    this.state.remoteNotice = null;
  }

  public async selectAgeTier(
    tierOrPayload: AgeTierId | UpdateAgeProfilePayload,
    note?: string
  ): Promise<OgkStateSnapshot> {
    const payload: UpdateAgeProfilePayload =
      typeof tierOrPayload === 'string'
        ? { ageTier: tierOrPayload, ...(note ? { note } : {}) }
        : tierOrPayload;
    const tier = payload.ageTier;
    const profiles = this.state.ageProfiles ?? AGE_PROFILES.map((p) => ({ ...p, bullets: [...p.bullets] }));
    const defaultProfile = AGE_PROFILES.find((p) => p.id === tier);
    const prevProfile = profiles.find((p) => p.id === this.state.selectedAgeTier);
    const targetIdx = profiles.findIndex((p) => p.id === tier);

    if (targetIdx >= 0 && defaultProfile) {
      const changedTier = tier !== this.state.selectedAgeTier;
      this.state.selectedAgeTier = tier;
      if (changedTier) {
        this.state.bonusMinutes = 0;
        this.state.limitPausedToday = false;
      }

      const currentTarget = profiles[targetIdx];
      const changes: string[] = [];

      if (payload.resetToDefault) {
        profiles[targetIdx] = {
          ...defaultProfile,
          bullets: [...defaultProfile.bullets],
        };
        changes.push(`Khôi phục mặc định chế độ ${defaultProfile.ageRange}`);
      } else {
        const nextTitle = payload.title?.trim() || currentTarget.title;
        const nextWd =
          payload.weekdayLimitMinutes !== undefined
            ? Math.max(1, Math.min(720, Math.round(payload.weekdayLimitMinutes)))
            : currentTarget.weekdayLimitMinutes;
        const nextWe =
          payload.weekendLimitMinutes !== undefined
            ? Math.max(1, Math.min(720, Math.round(payload.weekendLimitMinutes)))
            : currentTarget.weekendLimitMinutes;
        const nextBullets =
          payload.bullets && payload.bullets.filter((b) => b.trim()).length > 0
            ? payload.bullets.map((b) => b.trim()).filter(Boolean)
            : [...currentTarget.bullets];

        const dayOfWeek = new Date().getDay();
        const isWeekend = dayOfWeek === 0 || dayOfWeek === 6;
        profiles[targetIdx] = {
          ...currentTarget,
          title: nextTitle,
          weekdayLimitMinutes: nextWd,
          weekendLimitMinutes: nextWe,
          dailyLimitMinutes: isWeekend ? nextWe : nextWd,
          bullets: nextBullets,
        };

        if (
          nextWd !== currentTarget.weekdayLimitMinutes ||
          nextWe !== currentTarget.weekendLimitMinutes
        ) {
          changes.push(
            `Hạn mức: ngày thường ${nextWd}p/ngày, cuối tuần ${nextWe}p/ngày`
          );
        }
        if (
          nextTitle !== currentTarget.title ||
          JSON.stringify(nextBullets) !== JSON.stringify(currentTarget.bullets)
        ) {
          changes.push(`Cập nhật nội dung chính sách chế độ “${nextTitle}”`);
        }
      }

      this.state.ageProfiles = profiles;
      const updatedTarget = profiles[targetIdx];
      this.state.activePolicyBullets = [...updatedTarget.bullets];
      this.state.weekdayLimitMinutes = updatedTarget.weekdayLimitMinutes;
      this.state.weekendLimitMinutes = updatedTarget.weekendLimitMinutes;

      if (changedTier) {
        changes.unshift(
          `Chế độ độ tuổi: ${prevProfile?.title ?? this.state.selectedAgeTier} → ${updatedTarget.title} (${updatedTarget.ageRange} · T2–T6 ${updatedTarget.weekdayLimitMinutes}p, T7–CN ${updatedTarget.weekendLimitMinutes}p)`
        );
      }

      if (payload.resetUsageToday) {
        this.activeSecondsToday = 0;
        this.lastTickPerfMs = performance.now();
        this.tickRemainderMs = 0;
        this.graceRemainingSeconds = 0;
        this.state.graceRemainingSeconds = 0;
        this.state.activeWarningLevel = null;
        this.warnedLevels.clear();
        this.categorySeconds = {
          'Học tập': 0,
          'Trình duyệt': 0,
          'Giải trí': 0,
          Game: 0,
        };
        this.state.usedMinutesToday = 0;
        this.state.quotaLocked = false;
        if (this.state.remoteNotice?.id.startsWith('quota-lock-')) {
          this.state.remoteNotice = null;
        }
        changes.push('Đặt lại bộ đếm thời gian hôm nay về 0 phút');
      }

      this.reevaluateQuotaLock(false);

      const effectiveNote = payload.note?.trim() || note?.trim();
      const baseSummary =
        changes.length > 0
          ? changes.join('; ')
          : `Xác nhận chế độ ${updatedTarget.title} (${updatedTarget.ageRange})`;
      const fullSummary = effectiveNote
        ? `${baseSummary} — Ghi chú: ${effectiveNote}`
        : baseSummary;

      if (changes.length > 0 || effectiveNote) {
        if (this.state.deviceInfo) {
          this.state.deviceInfo = {
            ...this.state.deviceInfo,
            consentPending: true,
            consentChangeSummary: fullSummary,
          };
        }
        this.pushAuditLog('Phụ huynh', 'age_profile_updated', fullSummary, {
          note: effectiveNote || null,
        });
      }

      this.emit({
        type: 'rule:updated',
        payload: {
          ageTier: tier,
          ageProfiles: structuredClone(profiles),
        },
      });
      this.emit({ type: 'device:snapshot', payload: await this.getSnapshot() });
    }
    return this.getSnapshot();
  }

  public async updateDeviceProfile(
    payload: UpdateDeviceProfilePayload
  ): Promise<OgkStateSnapshot> {
    const info = this.state.deviceInfo ?? {
      childName: 'An',
      childAge: 11,
      deviceName: 'PC-Phòng-học',
      online: true,
      paired: true,
      lastSyncedText: 'Vừa xong',
      consentDate: '02/06/2026',
    };
    const changes: string[] = [];
    if (payload.childName.trim() !== info.childName) {
      changes.push(`Tên con: ${info.childName} → ${payload.childName.trim()}`);
    }
    if (payload.childAge !== info.childAge) {
      changes.push(`Tuổi: ${info.childAge} → ${payload.childAge}`);
    }
    if (payload.deviceName.trim() !== info.deviceName) {
      changes.push(
        `Tên thiết bị: ${info.deviceName} → ${payload.deviceName.trim()}`
      );
    }
    if (payload.ageTier && payload.ageTier !== this.state.selectedAgeTier) {
      const prevP = AGE_PROFILES.find(
        (p) => p.id === this.state.selectedAgeTier
      );
      const nextP = AGE_PROFILES.find((p) => p.id === payload.ageTier);
      changes.push(
        `Chế độ độ tuổi: ${prevP?.title ?? this.state.selectedAgeTier} → ${nextP?.title ?? payload.ageTier}`
      );
      this.state.selectedAgeTier = payload.ageTier;
      this.state.bonusMinutes = 0;
      this.state.limitPausedToday = false;
    }

    const baseSummary =
      changes.length > 0
        ? changes.join('; ')
        : `Cập nhật hồ sơ Bé ${payload.childName.trim()} (${payload.childAge} tuổi)`;
    const fullSummary = payload.note?.trim()
      ? `${baseSummary} — Ghi chú: ${payload.note.trim()}`
      : baseSummary;

    this.state.deviceInfo = {
      ...info,
      childName: payload.childName.trim(),
      childAge: payload.childAge,
      deviceName: payload.deviceName.trim(),
      consentPending: true,
      consentChangeSummary: fullSummary,
    };
    this.pushAuditLog('Phụ huynh', 'device_profile_updated', fullSummary);
    const snap = await this.getSnapshot();
    this.emit({ type: 'device:snapshot', payload: snap });
    return snap;
  }

  public async getAuditLogs(): Promise<AuditLogEntry[]> {
    return structuredClone(this.state.auditLogs ?? []);
  }

  public async acknowledgeConsent(note?: string): Promise<AgentStatusResponse> {
    const now = new Date();
    const dateStr = `${String(now.getDate()).padStart(2, '0')}/${String(
      now.getMonth() + 1
    ).padStart(2, '0')}/${now.getFullYear()}`;
    const ackStr = formatNowViLabel();
    const info = this.state.deviceInfo;
    const childName = info?.childName ?? 'An';
    const changeSummary = info?.consentChangeSummary;

    if (this.state.deviceInfo) {
      this.state.deviceInfo = {
        ...this.state.deviceInfo,
        consentPending: false,
        consentDate: dateStr,
        consentAcknowledgedAt: ackStr,
      };
    }
    this.pushAuditLog(
      `Bé ${childName}`,
      'child_consent_acknowledged',
      changeSummary
        ? `Bé ${childName} đã xem thay đổi (${changeSummary}) và đồng thuận.`
        : `Bé ${childName} đã xác nhận đồng thuận chế độ hiện tại.`,
      { note: note?.trim() || null, consentDate: dateStr }
    );
    this.emit({ type: 'device:snapshot', payload: await this.getSnapshot() });
    return this.getAgentStatus();
  }

  public async getParentProfile(): Promise<ParentAuthProfile> {
    return {
      id: 'parent-mock',
      username: 'phuhuynh@ogk.local',
      fullName: 'Phụ huynh (Mock)',
      totpEnabled: this.mockTotpEnabled,
    };
  }

  public async setupTotp(): Promise<TotpSetupBundle> {
    const secret = 'JBSWY3DPEHPK3PXP';
    return {
      secret,
      otpauthUri: `otpauth://totp/OGK%20Nguoi%20Ban%20Dong%20Hanh:phuhuynh%40ogk.local?secret=${secret}&issuer=OGK%20Nguoi%20Ban%20Dong%20Hanh`,
      issuer: 'OGK Nguoi Ban Dong Hanh',
      accountName: 'phuhuynh@ogk.local',
      totpEnabled: this.mockTotpEnabled,
    };
  }

  public async enableTotp(): Promise<ParentAuthProfile> {
    this.mockTotpEnabled = true;
    return this.getParentProfile();
  }

  public async disableTotp(): Promise<ParentAuthProfile> {
    this.mockTotpEnabled = false;
    return this.getParentProfile();
  }

  public async changePassword(): Promise<{ ok: boolean }> {
    return { ok: true };
  }

  public async updateScheduleMatrix(
    scheduleMatrix: boolean[][],
    note?: string
  ): Promise<OgkStateSnapshot> {
    this.state.scheduleMatrix = scheduleMatrix.map((row) => [...row]);
    const allowedSlots = scheduleMatrix
      .flat()
      .filter((cell) => Boolean(cell)).length;
    const summary = `Cập nhật ma trận lịch tuần 7×48 (${allowedSlots}/336 ô 30 phút cho phép)${
      note?.trim() ? ` — ${note.trim()}` : ''
    }`;
    if (this.state.deviceInfo) {
      this.state.deviceInfo = {
        ...this.state.deviceInfo,
        consentPending: true,
        consentChangeSummary: summary,
      };
    }
    this.pushAuditLog('Phụ huynh', 'schedule_matrix_updated', summary, {
      allowedSlots,
    });
    this.reevaluateQuotaLock(true, true);
    const snap = await this.getSnapshot();
    this.emit({ type: 'device:snapshot', payload: snap });
    return snap;
  }

  public async updateCategoryBudgets(
    budgets: CategoryBudgetInput[],
    note?: string
  ): Promise<OgkStateSnapshot> {
    const budgetMap = new Map(
      budgets.map((b) => [b.category, b.dailyLimitMinutes])
    );
    const current = this.state.categoryBudgets ?? this.createDefaultBudgets();
    this.state.categoryBudgets = current.map((item) => {
      const limit = budgetMap.has(item.category)
        ? budgetMap.get(item.category) ?? null
        : item.dailyLimitMinutes;
      const sec = this.categorySeconds[item.category] ?? item.usedSecondsToday;
      return {
        ...item,
        dailyLimitMinutes: limit,
        usedSecondsToday: sec,
        usedMinutesToday: Math.floor(sec / 60),
        locked: limit !== null && sec >= limit * 60,
      };
    });
    const desc = (this.state.categoryBudgets ?? [])
      .map(
        (b) =>
          `${b.category}: ${
            b.dailyLimitMinutes === null ? 'Không giới hạn' : `${b.dailyLimitMinutes}p`
          }`
      )
      .join(', ');
    const summary = `Ngân sách nhóm ứng dụng: ${desc}${
      note?.trim() ? ` — ${note.trim()}` : ''
    }`;
    if (this.state.deviceInfo) {
      this.state.deviceInfo = {
        ...this.state.deviceInfo,
        consentPending: true,
        consentChangeSummary: summary,
      };
    }
    this.pushAuditLog('Phụ huynh', 'category_budgets_updated', summary);
    const snap = await this.getSnapshot();
    this.emit({ type: 'device:snapshot', payload: snap });
    return snap;
  }

  public async createTask(
    payload: CreateTaskRewardPayload
  ): Promise<OgkStateSnapshot> {
    const task: TaskRewardItem = {
      id: `task-${Date.now()}`,
      deviceId: 'pc-phong-hoc',
      title: payload.title.trim(),
      description: payload.description?.trim() ?? '',
      rewardMinutes: Math.max(1, Math.round(payload.rewardMinutes)),
      status: 'assigned',
      childNote: null,
      createdAt: new Date().toISOString(),
      completedAt: null,
      approvedAt: null,
    };
    this.state.tasks = [task, ...(this.state.tasks ?? [])];
    this.pushAuditLog(
      'Phụ huynh',
      'task_reward_created',
      `Giao nhiệm vụ “${task.title}” (+${task.rewardMinutes} phút khi hoàn thành).`
    );
    const snap = await this.getSnapshot();
    this.emit({ type: 'device:snapshot', payload: snap });
    return snap;
  }

  public async reviewTask(
    taskId: string,
    decision: 'approved' | 'rejected'
  ): Promise<OgkStateSnapshot> {
    const target = (this.state.tasks ?? []).find((t) => t.id === taskId);
    if (target && target.status !== 'approved') {
      const nowIso = new Date().toISOString();
      this.state.tasks = (this.state.tasks ?? []).map((t) =>
        t.id === taskId
          ? {
              ...t,
              status: decision,
              approvedAt: decision === 'approved' ? nowIso : t.approvedAt,
            }
          : t
      );
      if (decision === 'approved') {
        this.state.bonusMinutes += target.rewardMinutes;
        this.state.entertainmentRemaining += target.rewardMinutes;
        this.graceRemainingSeconds = 0;
        this.state.graceRemainingSeconds = 0;
        this.reevaluateQuotaLock(false, false);
        if (
          !this.state.quotaLocked &&
          this.state.remoteNotice?.id.startsWith('quota-lock-')
        ) {
          this.state.remoteNotice = null;
        }
        this.pushAuditLog(
          'Phụ huynh',
          'task_reward_approved',
          `Duyệt nhiệm vụ “${target.title}” — thưởng +${target.rewardMinutes} phút sử dụng.`
        );
      } else {
        this.pushAuditLog(
          'Phụ huynh',
          'task_reward_rejected',
          `Nhắc con làm lại nhiệm vụ “${target.title}” trước khi cộng giờ.`
        );
      }
    }
    const snap = await this.getSnapshot();
    this.emit({ type: 'device:snapshot', payload: snap });
    return snap;
  }

  public async deleteTask(taskId: string): Promise<OgkStateSnapshot> {
    this.state.tasks = (this.state.tasks ?? []).filter((t) => t.id !== taskId);
    const snap = await this.getSnapshot();
    this.emit({ type: 'device:snapshot', payload: snap });
    return snap;
  }

  public async completeTask(
    taskId: string,
    childNote?: string
  ): Promise<TaskRewardItem> {
    const nowIso = new Date().toISOString();
    let updated: TaskRewardItem | undefined;
    this.state.tasks = (this.state.tasks ?? []).map((t) => {
      if (t.id !== taskId) return t;
      updated = {
        ...t,
        status: 'submitted',
        childNote: childNote?.trim() || null,
        completedAt: nowIso,
      };
      return updated;
    });
    if (!updated) {
      throw new Error('Không tìm thấy nhiệm vụ.');
    }
    const childName = this.state.deviceInfo?.childName ?? 'An';
    this.pushAuditLog(
      `Bé ${childName}`,
      'task_reward_submitted',
      `Bé ${childName} báo đã hoàn thành “${updated.title}” — chờ duyệt +${updated.rewardMinutes} phút.`
    );
    this.emit({ type: 'device:snapshot', payload: await this.getSnapshot() });
    return structuredClone(updated);
  }

  public async simulateDemo(
    action: DemoSimulateAction,
    options?: { value?: number | null; category?: AppCategory | null }
  ): Promise<AgentStatusResponse> {
    const { effectiveDailyLimit } = this.resolveEffectiveLimits();
    const limitSec = Math.max(60, effectiveDailyLimit * 60);

    if (action === 'set_remaining_seconds') {
      const rem = Math.max(1, Math.round(options?.value ?? 60));
      this.activeSecondsToday = Math.max(0, limitSec - rem);
      this.state.usedMinutesToday = Math.floor(this.activeSecondsToday / 60);
      this.state.quotaLocked = false;
      this.graceRemainingSeconds = 0;
      this.warnedLevels.clear();
      this.idleSecondsOverride = null;
      this.lastTickPerfMs = performance.now();
      this.reevaluateQuotaLock(true, true);
    } else if (action === 'trigger_grace') {
      this.activeSecondsToday = limitSec;
      this.state.usedMinutesToday = effectiveDailyLimit;
      this.state.quotaLocked = false;
      this.graceRemainingSeconds = 0;
      this.idleSecondsOverride = null;
      this.lastTickPerfMs = performance.now();
      this.reevaluateQuotaLock(true, true);
    } else if (action === 'fast_forward_grace') {
      this.advanceQuotaClock(options?.value ?? 60);
    } else if (action === 'clock_jump') {
      const jumpSec = options?.value ?? -10800;
      const absHours = Math.max(1, Math.round(Math.abs(jumpSec) / 3600));
      const msg = `Phát hiện chỉnh đồng hồ hệ thống lùi ~${absHours} giờ (${jumpSec}s). Hạn mức ${effectiveDailyLimit} phút vẫn giữ nguyên nhờ đồng hồ đơn điệu.`;
      this.state.clockTamperCount = (this.state.clockTamperCount ?? 0) + 1;
      this.state.lastClockTamperMessage = msg;
      this.pushAuditLog('Hệ thống', 'clock_tamper_detected', msg, {
        jumpSeconds: jumpSec,
        direction: jumpSec < 0 ? 'backward' : 'forward',
      });
    } else if (action === 'set_idle_seconds') {
      this.idleSecondsOverride =
        options?.value === null || options?.value === undefined
          ? null
          : Math.max(0, Math.round(options.value));
      this.advanceQuotaClock(0);
    } else if (action === 'set_active_category' && options?.category) {
      this.activeCategory = options.category;
      this.state.activeCategory = options.category;
      this.syncCategoryBudgetState();
    } else if (action === 'advance_category_seconds') {
      const cat = options?.category ?? this.activeCategory;
      const secs = Math.max(1, Math.round(options?.value ?? 60));
      this.activeCategory = cat;
      this.categorySeconds[cat] = (this.categorySeconds[cat] ?? 0) + secs;
      this.syncCategoryBudgetState();
      const matched = (this.state.categoryBudgets ?? []).find(
        (b) => b.category === cat
      );
      if (matched?.locked && matched.dailyLimitMinutes !== null) {
        this.pushAuditLog(
          'Hệ thống',
          'category_budget_locked',
          `Đã hết ngân sách riêng ${matched.dailyLimitMinutes} phút/ngày cho nhóm ${cat} (các nhóm khác vẫn độc lập).`
        );
      }
    } else if (action === 'simulate_renamed_process') {
      const puzzleApp = this.state.apps.find((a) => a.id === 'app-puzzle');
      const matchedSha =
        puzzleApp?.sha256Hashes?.[0] ||
        'a8b9c0d1e2f30415263748596a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f7';
      const popup: BlockedProcessPopup = {
        id: `blk-${Date.now()}`,
        appId: puzzleApp?.id ?? 'app-puzzle',
        appName: `${puzzleApp?.name ?? 'Game xếp hình'} (đổi tên notepad.exe → game.exe)`,
        processName: 'game.exe',
        executablePath: 'C:\\Users\\An\\Desktop\\game.exe',
        matchedBy: 'sha256',
        matchedSha256: matchedSha,
        pid: 4812,
        reason:
          puzzleApp?.blockReason?.trim() ||
          'Phát hiện mã băm SHA-256 trùng khớp với tệp thực thi bị chặn dù tệp đã được đổi tên từ notepad.exe sang game.exe. Tiến trình đã bị đóng để bảo vệ kỷ luật học tập.',
        durationLabel:
          puzzleApp?.blockDurationLabel ?? 'Chặn theo mã băm SHA-256',
        occurredAt: new Date().toISOString(),
        terminated: true,
        acknowledged: false,
      };
      const existing = (this.state.blockedPopups ?? []).filter(
        (p) => !(p.processName === popup.processName && !p.acknowledged)
      );
      this.state.blockedPopups = [popup, ...existing].slice(0, 20);
      this.pushAuditLog(
        'Hệ thống',
        'process_renamed_detected',
        `Kết thúc tiến trình “game.exe” (đổi tên từ notepad.exe) nhờ đối chiếu SHA-256 (${matchedSha.slice(0, 12)}…) và hiển thị hộp thoại giải thích.`
      );
    }

    this.emit({ type: 'device:snapshot', payload: await this.getSnapshot() });
    return this.getAgentStatus();
  }
}
