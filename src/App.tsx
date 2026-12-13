/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  AuditLogEntry,
  CategoryBudgetInput,
  ChildProfileItem,
  CreateChildProfilePayload,
  CreateTaskRewardPayload,
  DeviceSummaryInfo,
  DnsBenchmarkResult,
  DnsProxyStats,
  DnsTestResult,
  DomainCatalogResponse,
  OgkHttpError,
  OgkServerEvent,
  OgkStateSnapshot,
  ParentAuthProfile,
  ParentDeviceSummary,
  ParentReportSummary,
  UpdateAgeProfilePayload,
  UpdateDeviceProfilePayload,
  readLaunchMode,
  useOgkClient,
} from './client';
import { ChildAgent } from './components/ChildAgent';
import { ParentApp } from './components/ParentApp';
import { ParentConfigModal } from './components/ParentConfigModal';
import { ParentLoginGate } from './components/ParentLoginGate';
import { ParentPairingModal } from './components/ParentPairingModal';
import { ParentSecurityModal } from './components/ParentSecurityModal';
import { TopShell } from './components/TopShell';
import { AGE_PROFILES } from './data/initialData';
import {
  AgeProfileOption,
  AgeTierId,
  AppCategory,
  AppMode,
  AppRule,
  CategoryBudgetRule,
  ChildRequest,
  createDefaultScheduleMatrix,
  ParentTab,
  RemoteCommandNotice,
  TaskRewardItem,
  WarningLevel,
  WebCategoryRule,
  WebPolicy,
  WeeklyUsageDay,
} from './types';

const EMPTY_DEVICE_INFO: DeviceSummaryInfo = {
  childName: '',
  childAge: 0,
  deviceName: '',
  online: false,
  paired: false,
  lastSyncedText: 'Chưa ghép đôi',
  consentDate: '',
};

const EMPTY_REPORTS: ParentReportSummary = {
  weeklyTotalDuration: '0p',
  topWeeklyApps: [],
  categoryDistribution: [],
};

function formatParentApiError(err: unknown, fallback: string): string {
  if (err instanceof OgkHttpError) {
    if (err.status === 401 || err.status === 403) {
      return `OGK-Server từ chối phiên đăng nhập (HTTP ${err.status}). Vui lòng đăng nhập lại.`;
    }
    return err.message;
  }
  return err instanceof Error ? err.message : fallback;
}

export default function App() {
  const [mode, setMode] = useState<AppMode>(() => readLaunchMode() ?? 'parent');
  const [activeTab, setActiveTab] = useState<ParentTab>('overview');
  const [isConfigModalOpen, setIsConfigModalOpen] = useState<boolean>(false);
  const [isPairingModalOpen, setIsPairingModalOpen] = useState<boolean>(false);
  const [isSecurityModalOpen, setIsSecurityModalOpen] = useState<boolean>(false);
  const [parentDevices, setParentDevices] = useState<ParentDeviceSummary[]>([]);
  const [childrenList, setChildrenList] = useState<ChildProfileItem[]>([]);
  const [selectedChildId, setSelectedChildId] = useState<string>('');
  const [parentProfile, setParentProfile] = useState<ParentAuthProfile | null>(null);
  const [policyVersion, setPolicyVersion] = useState<number>(1);
  const [policySignature, setPolicySignature] = useState<string | null>(null);

  const [apps, setApps] = useState<AppRule[]>([]);
  const [webCategories, setWebCategories] = useState<WebCategoryRule[]>([]);
  const [safeSearchEnabled, setSafeSearchEnabled] = useState<boolean>(true);
  const [requests, setRequests] = useState<ChildRequest[]>([]);
  const [selectedAgeTier, setSelectedAgeTier] = useState<AgeTierId>('9-11');

  const [usedMinutesToday, setUsedMinutesToday] = useState<number>(0);
  const [bonusMinutes, setBonusMinutes] = useState<number>(0);
  const [entertainmentRemaining, setEntertainmentRemaining] =
    useState<number>(0);
  const [limitPausedToday, setLimitPausedToday] = useState<boolean>(false);
  const [lockedByParent, setLockedByParent] = useState<boolean>(false);
  const [quotaLocked, setQuotaLocked] = useState<boolean>(false);
  const [weekdayLimitMinutes, setWeekdayLimitMinutes] = useState<number>(120);
  const [weekendLimitMinutes, setWeekendLimitMinutes] = useState<number>(120);
  const [remoteNotice, setRemoteNotice] = useState<RemoteCommandNotice | null>(
    null
  );

  const [deviceInfo, setDeviceInfo] =
    useState<DeviceSummaryInfo>(EMPTY_DEVICE_INFO);
  const [weeklyUsage, setWeeklyUsage] = useState<WeeklyUsageDay[]>([]);
  const [reports, setReports] = useState<ParentReportSummary>(EMPTY_REPORTS);
  const [ageProfiles, setAgeProfiles] =
    useState<AgeProfileOption[]>(AGE_PROFILES);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);

  const [scheduleMatrix, setScheduleMatrix] = useState<boolean[][]>(() =>
    createDefaultScheduleMatrix(true)
  );
  const [scheduleLocked, setScheduleLocked] = useState<boolean>(false);
  const [graceRemainingSeconds, setGraceRemainingSeconds] =
    useState<number>(0);
  const [activeWarningLevel, setActiveWarningLevel] =
    useState<WarningLevel | null>(null);
  const [isIdlePaused, setIsIdlePaused] = useState<boolean>(false);
  const [clockTamperCount, setClockTamperCount] = useState<number>(0);
  const [lastClockTamperMessage, setLastClockTamperMessage] = useState<
    string | null
  >(null);
  const [categoryBudgets, setCategoryBudgets] = useState<CategoryBudgetRule[]>(
    []
  );
  const [activeCategory, setActiveCategory] = useState<AppCategory | null>(
    null
  );
  const [tasks, setTasks] = useState<TaskRewardItem[]>([]);
  const [dnsStats, setDnsStats] = useState<DnsProxyStats | null>(null);

  const [parentSyncState, setParentSyncState] = useState<
    'loading' | 'ready' | 'error'
  >('ready');
  const [parentSyncError, setParentSyncError] = useState<string | null>(null);
  const [pendingActionKey, setPendingActionKey] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);
  const [authErrorMessage, setAuthErrorMessage] = useState<string | null>(null);

  const clearParentData = useCallback(() => {
    setApps([]);
    setWebCategories([]);
    setSafeSearchEnabled(true);
    setRequests([]);
    setSelectedAgeTier('9-11');
    setUsedMinutesToday(0);
    setBonusMinutes(0);
    setEntertainmentRemaining(0);
    setLimitPausedToday(false);
    setLockedByParent(false);
    setQuotaLocked(false);
    setWeekdayLimitMinutes(120);
    setWeekendLimitMinutes(120);
    setRemoteNotice(null);
    setDeviceInfo(EMPTY_DEVICE_INFO);
    setWeeklyUsage([]);
    setReports(EMPTY_REPORTS);
    setAgeProfiles(AGE_PROFILES);
    setAuditLogs([]);
    setScheduleMatrix(createDefaultScheduleMatrix(true));
    setScheduleLocked(false);
    setGraceRemainingSeconds(0);
    setActiveWarningLevel(null);
    setIsIdlePaused(false);
    setClockTamperCount(0);
    setLastClockTamperMessage(null);
    setCategoryBudgets([]);
    setActiveCategory(null);
    setTasks([]);
    setDnsStats(null);
    setPolicyVersion(1);
    setPolicySignature(null);
  }, []);

  const showActionSuccess = useCallback((msg: string) => {
    setActionError(null);
    setActionSuccess(msg);
    window.setTimeout(() => {
      setActionSuccess((curr) => (curr === msg ? null : curr));
    }, 4000);
  }, []);

  const showActionError = useCallback((msg: string) => {
    setActionSuccess(null);
    setActionError(msg);
  }, []);

  const applySnapshot = useCallback((snapshot: OgkStateSnapshot) => {
    setApps(snapshot.apps);
    setWebCategories(snapshot.webCategories);
    setSafeSearchEnabled(snapshot.safeSearchEnabled);
    setRequests(snapshot.requests);
    setSelectedAgeTier(snapshot.selectedAgeTier);
    setUsedMinutesToday(snapshot.usedMinutesToday);
    setBonusMinutes(snapshot.bonusMinutes);
    setEntertainmentRemaining(snapshot.entertainmentRemaining);
    setLimitPausedToday(snapshot.limitPausedToday);
    setLockedByParent(Boolean(snapshot.lockedByParent));
    setQuotaLocked(Boolean(snapshot.quotaLocked));
    if (snapshot.weekdayLimitMinutes !== undefined) {
      setWeekdayLimitMinutes(snapshot.weekdayLimitMinutes);
    }
    if (snapshot.weekendLimitMinutes !== undefined) {
      setWeekendLimitMinutes(snapshot.weekendLimitMinutes);
    }
    setRemoteNotice(snapshot.remoteNotice);
    if (snapshot.deviceInfo) {
      setDeviceInfo({
        ...snapshot.deviceInfo,
        paired: snapshot.deviceInfo.paired ?? snapshot.agentPaired,
      });
    } else {
      setDeviceInfo((prev) => ({
        ...prev,
        online: snapshot.agentOnline,
        paired: snapshot.agentPaired ?? prev.paired,
      }));
    }
    if (snapshot.weeklyUsage) setWeeklyUsage(snapshot.weeklyUsage);
    if (snapshot.reports) setReports(snapshot.reports);
    if (snapshot.ageProfiles) setAgeProfiles(snapshot.ageProfiles);
    if (snapshot.auditLogs) setAuditLogs(snapshot.auditLogs);
    if (snapshot.scheduleMatrix) setScheduleMatrix(snapshot.scheduleMatrix);
    setScheduleLocked(Boolean(snapshot.scheduleLocked));
    setGraceRemainingSeconds(snapshot.graceRemainingSeconds ?? 0);
    setActiveWarningLevel(snapshot.activeWarningLevel ?? null);
    setIsIdlePaused(Boolean(snapshot.isIdlePaused));
    setClockTamperCount(snapshot.clockTamperCount ?? 0);
    setLastClockTamperMessage(snapshot.lastClockTamperMessage ?? null);
    if (snapshot.categoryBudgets) setCategoryBudgets(snapshot.categoryBudgets);
    setActiveCategory(snapshot.activeCategory ?? null);
    if (snapshot.tasks) setTasks(snapshot.tasks);
    if (snapshot.dnsStats !== undefined) setDnsStats(snapshot.dnsStats);
    if (snapshot.policyVersion !== undefined) setPolicyVersion(snapshot.policyVersion);
    if (snapshot.policySignature !== undefined) {
      setPolicySignature(snapshot.policySignature ?? null);
    }
    if (snapshot.childId) {
      setSelectedChildId(snapshot.childId);
    }
  }, []);

  const handleServerEvent = useCallback(
    (event: OgkServerEvent) => {
      switch (event.type) {
        case 'agent:status':
          setDeviceInfo((prev) => ({
            ...prev,
            online: event.payload.online,
            paired: event.payload.paired ?? prev.paired,
            lastSyncedText: event.payload.lastSeenAt || prev.lastSyncedText,
          }));
          break;
        case 'usage:updated':
          setUsedMinutesToday(event.payload.usedMinutesToday);
          setEntertainmentRemaining(event.payload.entertainmentRemaining);
          if (event.payload.weeklyUsage) {
            setWeeklyUsage(event.payload.weeklyUsage);
          }
          break;
        case 'request:created':
          setRequests((prev) =>
            prev.some((r) => r.id === event.payload.id)
              ? prev
              : [event.payload, ...prev]
          );
          break;
        case 'request:resolved':
          setRequests((prev) =>
            prev.map((r) =>
              r.id === event.payload.id
                ? { ...r, status: event.payload.status }
                : r
            )
          );
          break;
        case 'remote:command':
          setRemoteNotice(event.payload);
          if (event.payload.type === 'pause_today') {
            setLimitPausedToday(true);
            setQuotaLocked(false);
          } else if (event.payload.type === 'lock_now') {
            setLockedByParent(true);
          } else if (event.payload.type === 'unlock') {
            setLockedByParent(false);
            setQuotaLocked(false);
          }
          break;
        case 'rule:updated':
          if (event.payload.apps) setApps(event.payload.apps);
          if (event.payload.webCategories)
            setWebCategories(event.payload.webCategories);
          if (event.payload.safeSearchEnabled !== undefined)
            setSafeSearchEnabled(event.payload.safeSearchEnabled);
          if (event.payload.ageTier) setSelectedAgeTier(event.payload.ageTier);
          if (event.payload.ageProfiles)
            setAgeProfiles(event.payload.ageProfiles);
          if (event.payload.limitPausedToday !== undefined)
            setLimitPausedToday(event.payload.limitPausedToday);
          break;
        case 'report:updated':
          setReports(event.payload);
          break;
        case 'device:snapshot':
          applySnapshot(event.payload);
          break;
      }
    },
    [applySnapshot]
  );

  // Only require Parent login for OGK-Server; Agent connects directly via 127.0.0.1 + X-OGK-Local-Token
  const [shouldConnectParentWs, setShouldConnectParentWs] = useState<boolean>(
    false
  );

  const {
    client,
    config,
    isMockMode,
    wsStatus,
    wsAttempt,
    wsError,
    updateConfig,
    reconnectWs,
  } = useOgkClient({
    mode: mode === 'child' ? 'agent' : 'parent',
    autoConnectWs: shouldConnectParentWs,
    onServerEvent: handleServerEvent,
  });

  const isParentAuthenticated =
    isMockMode || Boolean(config.parentToken && config.serverUrl);

  useEffect(() => {
    if (!isParentAuthenticated) {
      setParentDevices([]);
      setChildrenList([]);
      setSelectedChildId('');
      setParentProfile(null);
      clearParentData();
    }
  }, [isParentAuthenticated, clearParentData]);

  useEffect(() => {
    setShouldConnectParentWs(
      mode === 'parent' &&
        isParentAuthenticated &&
        (isMockMode || Boolean(config.deviceId))
    );
  }, [mode, isParentAuthenticated, isMockMode, config.deviceId]);

  const handleParentUnauthorized = useCallback(
    (err: unknown): boolean => {
      if (
        !isMockMode &&
        err instanceof OgkHttpError &&
        (err.status === 401 || err.status === 403)
      ) {
        setAuthErrorMessage(
          `Phiên đăng nhập OGK-Server đã hết hạn hoặc không hợp lệ (HTTP ${err.status}). Vui lòng đăng nhập lại.`
        );
        updateConfig({ parentToken: '', deviceId: '' });
        setParentDevices([]);
        setChildrenList([]);
        setSelectedChildId('');
        setParentProfile(null);
        clearParentData();
        return true;
      }
      return false;
    },
    [isMockMode, updateConfig, clearParentData]
  );

  const syncParentState = useCallback(
    async (signal?: AbortSignal) => {
      if (!isParentAuthenticated) {
        setParentSyncState('ready');
        setParentSyncError(null);
        return;
      }

      setParentSyncState('loading');
      setParentSyncError(null);

      try {
        if (isMockMode) {
          const [snapshot, devList, childRows, profile] = await Promise.all([
            client.parent.getState(signal),
            client.parent.listDevices(signal).catch(() => []),
            client.parent.listChildren(signal).catch(() => []),
            client.parent.getProfile(signal).catch(() => null),
          ]);
          if (signal?.aborted) return;
          applySnapshot(snapshot);
          setParentDevices(devList);
          setChildrenList(childRows);
          if (!selectedChildId && childRows.length > 0) {
            setSelectedChildId(childRows[0].id);
          }
          if (profile) setParentProfile(profile);
          setParentSyncState('ready');
          return;
        }

        const [devList, childRows, profile] = await Promise.all([
          client.parent.listDevices(signal),
          client.parent.listChildren(signal).catch(() => []),
          client.parent.getProfile(signal).catch(() => null),
        ]);
        if (signal?.aborted) return;
        setParentDevices(devList);
        setChildrenList(childRows);
        if (!selectedChildId && childRows.length > 0) {
          setSelectedChildId(childRows[0].id);
        }
        if (profile) setParentProfile(profile);

        if (devList.length === 0) {
          if (client.getConfig().deviceId !== '') {
            updateConfig({ deviceId: '' });
          }
          clearParentData();
          setParentSyncState('ready');
          return;
        }

        const currentId = client.getConfig().deviceId;
        const targetId =
          currentId && devList.some((d) => d.deviceId === currentId)
            ? currentId
            : devList[0].deviceId;

        if (targetId !== currentId) {
          updateConfig({ deviceId: targetId });
          return;
        }

        const snapshot = await client.parent.getState(signal);
        if (signal?.aborted) return;
        applySnapshot(snapshot);
        setParentSyncState('ready');
      } catch (err) {
        if (signal?.aborted) return;
        if (handleParentUnauthorized(err)) {
          setParentSyncState('ready');
          return;
        }
        setParentSyncState('error');
        setParentSyncError(
          formatParentApiError(
            err,
            'Không thể tải dữ liệu từ OGK-Server.'
          )
        );
      }
    },
    [
      client,
      isMockMode,
      isParentAuthenticated,
      selectedChildId,
      applySnapshot,
      clearParentData,
      updateConfig,
      handleParentUnauthorized,
    ]
  );

  const handleSelectDevice = useCallback(
    (nextDeviceId: string) => {
      const matched = parentDevices.find((d) => d.deviceId === nextDeviceId);
      if (matched?.childId) {
        setSelectedChildId(matched.childId);
      }
      updateConfig({ deviceId: nextDeviceId });
    },
    [parentDevices, updateConfig]
  );

  const handleSelectChild = useCallback(
    (nextChildId: string) => {
      setSelectedChildId(nextChildId);
      const devForChild = parentDevices.find((d) => d.childId === nextChildId);
      if (devForChild && devForChild.deviceId !== config.deviceId) {
        updateConfig({ deviceId: devForChild.deviceId });
      }
    },
    [parentDevices, config.deviceId, updateConfig]
  );

  // Initial REST load in Parent mode (re-runs when deviceId changes too)
  useEffect(() => {
    if (mode !== 'parent' || !isParentAuthenticated) return;
    const controller = new AbortController();
    syncParentState(controller.signal);
    return () => controller.abort();
  }, [mode, isParentAuthenticated, config.deviceId, syncParentState]);

  // Re-sync REST state when WebSocket recovers from a reconnect
  const prevWsStatusRef = useRef(wsStatus);
  useEffect(() => {
    const prev = prevWsStatusRef.current;
    prevWsStatusRef.current = wsStatus;
    if (
      mode === 'parent' &&
      isParentAuthenticated &&
      !isMockMode &&
      config.serverUrl &&
      wsStatus === 'connected' &&
      (prev === 'reconnecting' || prev === 'connecting')
    ) {
      const controller = new AbortController();
      syncParentState(controller.signal);
      return () => controller.abort();
    }
  }, [
    mode,
    isParentAuthenticated,
    isMockMode,
    config.serverUrl,
    wsStatus,
    syncParentState,
  ]);

  // Keep mock mode parent view synced with real-time quota countdown ticks
  useEffect(() => {
    if (mode !== 'parent' || !isParentAuthenticated || !isMockMode) return;
    const timer = window.setInterval(() => {
      client.parent
        .getState()
        .then(applySnapshot)
        .catch(() => {});
    }, 2000);
    return () => window.clearInterval(timer);
  }, [mode, isParentAuthenticated, isMockMode, client, applySnapshot]);

  const activeAgeProfile =
    ageProfiles.find((p) => p.id === selectedAgeTier) ??
    ageProfiles[1] ??
    AGE_PROFILES[1];
  const dayOfWeek = new Date().getDay();
  const isWeekendToday = dayOfWeek === 0 || dayOfWeek === 6;
  const todayBaseLimit = isWeekendToday
    ? activeAgeProfile.weekendLimitMinutes ??
      weekendLimitMinutes ??
      activeAgeProfile.dailyLimitMinutes
    : activeAgeProfile.weekdayLimitMinutes ??
      weekdayLimitMinutes ??
      activeAgeProfile.dailyLimitMinutes;
  const dailyLimitMinutes = todayBaseLimit + bonusMinutes;

  const handleJumpToFeature = (tab: ParentTab) => {
    setMode('parent');
    setActiveTab(tab);
  };

  const handleToggleApp = async (
    id: string,
    options?: {
      enabled?: boolean;
      reason?: string;
      durationLabel?: string;
      durationMinutes?: number;
      executableNames?: string[];
      sha256Hashes?: string[];
    }
  ) => {
    const prevApps = apps;
    const target = apps.find((a) => a.id === id);
    const nextEnabled =
      options?.enabled !== undefined
        ? options.enabled
        : target
        ? !target.enabled
        : true;

    setApps((prev) =>
      prev.map((app) => {
        if (app.id !== id) return app;
        const nextExe = options?.executableNames ?? app.executableNames;
        const nextHashes = options?.sha256Hashes ?? app.sha256Hashes;
        if (nextEnabled) {
          return {
            ...app,
            enabled: true,
            executableNames: nextExe,
            sha256Hashes: nextHashes,
            blockReason: null,
            blockDurationLabel: null,
            blockUntil: null,
          };
        }
        return {
          ...app,
          enabled: false,
          executableNames: nextExe,
          sha256Hashes: nextHashes,
          blockReason:
            options?.reason?.trim() ||
            'Tạm khóa để con tập trung học tập, xong bài có thể gửi lời xin mở lại.',
          blockDurationLabel:
            options?.durationLabel?.trim() ||
            (options?.durationMinutes
              ? `Trong ${options.durationMinutes} phút`
              : 'Cho đến khi phụ huynh mở lại'),
        };
      })
    );
    setPendingActionKey(`app-${id}`);

    try {
      const updated = await client.parent.toggleApp(id, nextEnabled, options);
      setApps(updated);
      client.parent.getAuditLogs().then(setAuditLogs).catch(() => {});
      showActionSuccess(
        `Đã ${nextEnabled ? 'cho phép' : 'chặn'} “${target?.name ?? 'ứng dụng'}”.`
      );
    } catch (err) {
      if (!isMockMode && config.serverUrl) {
        setApps(prevApps);
        if (!handleParentUnauthorized(err)) {
          showActionError(
            formatParentApiError(
              err,
              'Không thể lưu cấu hình ứng dụng lên OGK-Server.'
            )
          );
        }
      }
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleChangeWebPolicy = async (
    id: string,
    policy: WebPolicy,
    reason?: string
  ) => {
    const prevCategories = webCategories;
    setWebCategories((prev) =>
      prev.map((cat) =>
        cat.id === id
          ? {
              ...cat,
              policy,
              reason:
                policy === 'allow'
                  ? null
                  : reason !== undefined
                  ? reason.trim() || null
                  : cat.reason ?? null,
            }
          : cat
      )
    );
    setPendingActionKey(`web-${id}`);

    try {
      const updated = await client.parent.updateWebPolicy(id, policy, reason);
      setWebCategories(updated);
      client.parent.getAuditLogs().then(setAuditLogs).catch(() => {});
      showActionSuccess('Đã cập nhật chính sách lọc web và lý do lên OGK-Server.');
    } catch (err) {
      if (!isMockMode && config.serverUrl) {
        setWebCategories(prevCategories);
        if (!handleParentUnauthorized(err)) {
          showActionError(
            formatParentApiError(err, 'Không thể cập nhật chính sách lọc web.')
          );
        }
      }
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleToggleSafeSearch = async () => {
    const prevValue = safeSearchEnabled;
    const next = !safeSearchEnabled;
    setSafeSearchEnabled(next);
    setPendingActionKey('safesearch');

    try {
      const confirmed = await client.parent.toggleSafeSearch(next);
      setSafeSearchEnabled(confirmed);
      client.parent.getAuditLogs().then(setAuditLogs).catch(() => {});
      showActionSuccess(
        `Đã ${confirmed ? 'bật' : 'tắt'} SafeSearch & YouTube Hạn chế.`
      );
    } catch (err) {
      if (!isMockMode && config.serverUrl) {
        setSafeSearchEnabled(prevValue);
        if (!handleParentUnauthorized(err)) {
          showActionError(
            formatParentApiError(err, 'Không thể cập nhật SafeSearch.')
          );
        }
      }
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleApplyWebPreset = async (ageTier: AgeTierId) => {
    setPendingActionKey(`web-preset-${ageTier}`);
    try {
      const updated = await client.parent.applyWebCategoryPreset(ageTier);
      setWebCategories(updated);
      client.parent.getAuditLogs().then(setAuditLogs).catch(() => {});
      showActionSuccess(
        `Đã áp dụng chính sách lọc web 6 nhóm mặc định cho lứa tuổi ${ageTier}.`
      );
    } catch (err) {
      if (!handleParentUnauthorized(err)) {
        showActionError(
          formatParentApiError(err, 'Không thể áp dụng bộ lọc web mặc định.')
        );
      }
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleTestDns = async (
    domain: string,
    qtype: 'A' | 'AAAA' | 'CNAME' = 'A'
  ): Promise<DnsTestResult> => {
    const res = await client.parent.testDnsQuery(domain, qtype);
    if (res.dnsStats) {
      setDnsStats(res.dnsStats);
    }
    return res;
  };

  const handleRunDnsBenchmark = async (): Promise<DnsBenchmarkResult> => {
    return client.parent.runDnsBenchmark();
  };

  const handleGetDomainCatalog = async (): Promise<DomainCatalogResponse> => {
    return client.parent.getDomainCatalog();
  };

  const handleResolveRequest = async (
    id: string,
    decision: 'approved' | 'rejected'
  ) => {
    const prevRequests = requests;
    const prevBonus = bonusMinutes;
    const prevEntertainment = entertainmentRemaining;
    const prevApps = apps;

    const target = requests.find((r) => r.id === id);
    setRequests((prev) =>
      prev.map((r) => (r.id === id ? { ...r, status: decision } : r))
    );

    if (decision === 'approved' && target) {
      if (target.type === 'extra_time' && target.minutesDelta) {
        setBonusMinutes((prev) => prev + target.minutesDelta!);
        setEntertainmentRemaining((prev) => prev + target.minutesDelta!);
      } else if (target.type === 'open_app') {
        setApps((prev) =>
          prev.map((app) =>
            app.id === 'app-puzzle' ? { ...app, enabled: true } : app
          )
        );
      }
    }

    setPendingActionKey(id);

    try {
      const snapshot = await client.parent.resolveRequest(id, decision);
      applySnapshot(snapshot);
      showActionSuccess(
        decision === 'approved'
          ? `Đã duyệt yêu cầu “${target?.title ?? ''}” và đồng bộ xuống máy con.`
          : `Đã từ chối yêu cầu “${target?.title ?? ''}”.`
      );
    } catch (err) {
      if (!isMockMode && config.serverUrl) {
        setRequests(prevRequests);
        setBonusMinutes(prevBonus);
        setEntertainmentRemaining(prevEntertainment);
        setApps(prevApps);
        if (!handleParentUnauthorized(err)) {
          showActionError(
            formatParentApiError(err, 'Không thể gửi quyết định duyệt/từ chối.')
          );
        }
      }
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleSendRemoteCommand = async (
    type: RemoteCommandNotice['type'],
    options?: {
      reason?: string;
      durationLabel?: string;
      durationMinutes?: number;
    }
  ): Promise<boolean> => {
    const prevNotice = remoteNotice;
    const prevPaused = limitPausedToday;
    const prevLocked = lockedByParent;

    const labelMap: Record<RemoteCommandNotice['type'], string> = {
      break_15: 'Cho nghỉ 15 phút',
      pause_today: 'Tạm dừng giới hạn hôm nay',
      lock_now: 'Khóa máy ngay',
      unlock: 'Mở khóa máy',
    };

    const now = new Date();
    const timeLabel = now.toLocaleTimeString('vi-VN', {
      hour: '2-digit',
      minute: '2-digit',
    });

    if (type === 'pause_today') {
      setLimitPausedToday(true);
      setQuotaLocked(false);
    } else if (type === 'lock_now') {
      setLockedByParent(true);
    } else if (type === 'unlock') {
      setLockedByParent(false);
      if (quotaLocked) {
        setQuotaLocked(false);
        setLimitPausedToday(true);
      }
    }
    const lockDurationText =
      options?.durationLabel?.trim() ||
      (options?.durationMinutes ? `Trong ${options.durationMinutes} phút` : '');
    const lockReasonText = options?.reason?.trim();
    const lockMessage =
      lockDurationText || lockReasonText
        ? `Phụ huynh tạm khóa máy${lockDurationText ? ` (${lockDurationText})` : ''}.${lockReasonText ? ` Lý do: ${lockReasonText}.` : ''} Con hãy lưu bài đang làm nhé. Cuộc gọi khẩn cấp của hệ điều hành (111, 112, 113, 114, 115) không bao giờ bị chặn.`
        : 'Phụ huynh yêu cầu khóa máy sau 60 giây — con hãy lưu bài đang làm nhé. Cuộc gọi khẩn cấp của hệ điều hành (111, 112, 113, 114, 115) không bao giờ bị chặn.';

    setRemoteNotice({
      id: `cmd-${Date.now()}`,
      type,
      title: labelMap[type],
      message:
        type === 'break_15'
          ? 'Phụ huynh tạm dừng đồng hồ giới hạn 15 phút để con nghỉ ngơi mắt.'
          : type === 'pause_today'
          ? 'Phụ huynh đã bỏ giới hạn thời gian cho riêng hôm nay.'
          : type === 'unlock'
          ? 'Phụ huynh đã mở khóa máy từ xa để con tiếp tục học tập.'
          : lockMessage,
      sentAt: timeLabel,
    });

    setPendingActionKey(`remote-${type}`);

    try {
      const notice = await client.parent.sendRemoteCommand(type, options);
      setRemoteNotice(notice);
      client.parent.getState().then(applySnapshot).catch(() => {});
      showActionSuccess(
        `Đã gửi lệnh “${labelMap[type]}” — hiển thị công khai trên máy Bé ${deviceInfo.childName}.`
      );
      return true;
    } catch (err) {
      if (!isMockMode && config.serverUrl) {
        setRemoteNotice(prevNotice);
        setLimitPausedToday(prevPaused);
        setLockedByParent(prevLocked);
        if (!handleParentUnauthorized(err)) {
          showActionError(
            formatParentApiError(err, 'Không thể gửi lệnh điều khiển từ xa.')
          );
        }
        return false;
      }
      showActionSuccess(
        `Đã gửi lệnh “${labelMap[type]}” — hiển thị công khai trên máy Bé ${deviceInfo.childName}.`
      );
      return true;
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleSelectAgeTier = async (
    tierOrPayload: AgeTierId | UpdateAgeProfilePayload,
    note?: string
  ) => {
    const payload: UpdateAgeProfilePayload =
      typeof tierOrPayload === 'string'
        ? { ageTier: tierOrPayload, ...(note ? { note } : {}) }
        : tierOrPayload;
    const tier = payload.ageTier;
    const prevTier = selectedAgeTier;
    const prevBonus = bonusMinutes;
    const prevPaused = limitPausedToday;

    setSelectedAgeTier(tier);
    if (tier !== prevTier) {
      setBonusMinutes(0);
      setLimitPausedToday(false);
    }
    setPendingActionKey(`tier-${tier}`);

    try {
      const snapshot = await client.parent.selectAgeTier(payload, note);
      applySnapshot(snapshot);
      showActionSuccess(
        payload.resetToDefault
          ? 'Đã khôi phục mặc định chính sách & hạn mức độ tuổi, đồng thời ghi nhật ký cho con.'
          : 'Đã cập nhật chính sách, hạn mức theo ngày & ghi nhật ký để con xem và đồng thuận.'
      );
    } catch (err) {
      if (!isMockMode && config.serverUrl) {
        setSelectedAgeTier(prevTier);
        setBonusMinutes(prevBonus);
        setLimitPausedToday(prevPaused);
        if (!handleParentUnauthorized(err)) {
          showActionError(
            formatParentApiError(err, 'Không thể cập nhật hồ sơ độ tuổi.')
          );
        }
      }
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleUpdateDeviceProfile = async (
    payload: UpdateDeviceProfilePayload
  ): Promise<boolean> => {
    setPendingActionKey('device-profile');
    try {
      const snapshot = await client.parent.updateDeviceProfile(payload);
      applySnapshot(snapshot);
      if (snapshot.deviceInfo) {
        setParentDevices((prev) =>
          prev.map((d) =>
            d.deviceId === config.deviceId
              ? {
                  ...d,
                  childName: snapshot.deviceInfo!.childName,
                  childAge: snapshot.deviceInfo!.childAge,
                  deviceName: snapshot.deviceInfo!.deviceName,
                }
              : d
          )
        );
      }
      showActionSuccess(
        'Đã cập nhật thông tin hồ sơ & ghi nhật ký thay đổi để con xem và đồng thuận.'
      );
      return true;
    } catch (err) {
      if (!isMockMode && config.serverUrl) {
        if (!handleParentUnauthorized(err)) {
          showActionError(
            formatParentApiError(err, 'Không thể cập nhật hồ sơ trẻ.')
          );
        }
      }
      return false;
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleRefreshAuditLogs = useCallback(async () => {
    if (!isParentAuthenticated) return;
    try {
      const logs = await client.parent.getAuditLogs();
      setAuditLogs(logs);
    } catch (err) {
      if (!handleParentUnauthorized(err)) {
        showActionError(
          formatParentApiError(err, 'Không thể tải nhật ký thay đổi.')
        );
      }
    }
  }, [client, isParentAuthenticated, handleParentUnauthorized, showActionError]);

  const handleUpdateScheduleMatrix = async (
    nextMatrix: boolean[][],
    note?: string
  ): Promise<boolean> => {
    const prevMatrix = scheduleMatrix;
    setScheduleMatrix(nextMatrix);
    setPendingActionKey('schedule-matrix');
    try {
      const snapshot = await client.parent.updateScheduleMatrix(
        nextMatrix,
        note
      );
      applySnapshot(snapshot);
      showActionSuccess(
        'Đã lưu ma trận lịch tuần 7×48 (bước 30 phút) và đồng bộ xuống máy con.'
      );
      return true;
    } catch (err) {
      if (!isMockMode && config.serverUrl) {
        setScheduleMatrix(prevMatrix);
        if (!handleParentUnauthorized(err)) {
          showActionError(
            formatParentApiError(err, 'Không thể lưu lịch tuần 7×48.')
          );
        }
      }
      return false;
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleUpdateCategoryBudgets = async (
    budgets: CategoryBudgetInput[],
    note?: string
  ): Promise<boolean> => {
    setPendingActionKey('category-budgets');
    try {
      const snapshot = await client.parent.updateCategoryBudgets(budgets, note);
      applySnapshot(snapshot);
      showActionSuccess(
        'Đã lưu ngân sách độc lập theo nhóm ứng dụng xuống OGK-Agent.'
      );
      return true;
    } catch (err) {
      if (!isMockMode && config.serverUrl) {
        if (!handleParentUnauthorized(err)) {
          showActionError(
            formatParentApiError(
              err,
              'Không thể lưu ngân sách theo nhóm ứng dụng.'
            )
          );
        }
      }
      return false;
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleCreateTask = async (
    payload: CreateTaskRewardPayload
  ): Promise<boolean> => {
    setPendingActionKey('create-task');
    try {
      const snapshot = await client.parent.createTask(payload);
      applySnapshot(snapshot);
      showActionSuccess(
        `Đã giao nhiệm vụ “${payload.title}” (+${payload.rewardMinutes} phút thưởng) cho con.`
      );
      return true;
    } catch (err) {
      if (!isMockMode && config.serverUrl) {
        if (!handleParentUnauthorized(err)) {
          showActionError(
            formatParentApiError(err, 'Không thể tạo nhiệm vụ thưởng giờ.')
          );
        }
      }
      return false;
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleReviewTask = async (
    taskId: string,
    decision: 'approved' | 'rejected'
  ): Promise<void> => {
    setPendingActionKey(`task-${taskId}`);
    try {
      const snapshot = await client.parent.reviewTask(taskId, decision);
      applySnapshot(snapshot);
      showActionSuccess(
        decision === 'approved'
          ? 'Đã duyệt hoàn thành nhiệm vụ và cộng thưởng phút dùng máy cho con.'
          : 'Đã nhắc con hoàn thành thêm nhiệm vụ.'
      );
    } catch (err) {
      if (!isMockMode && config.serverUrl) {
        if (!handleParentUnauthorized(err)) {
          showActionError(
            formatParentApiError(err, 'Không thể duyệt nhiệm vụ.')
          );
        }
      }
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleCreateChild = async (
    payload: CreateChildProfilePayload
  ): Promise<boolean> => {
    setPendingActionKey('create-child');
    try {
      const created = await client.parent.createChild(payload);
      setChildrenList((prev) => [...prev, created]);
      setSelectedChildId(created.id);
      showActionSuccess(
        `Đã thêm hồ sơ Bé ${created.name} (${created.age} tuổi). Bạn có thể tạo mã ghép đôi cho các thiết bị của bé.`
      );
      return true;
    } catch (err) {
      if (!handleParentUnauthorized(err)) {
        showActionError(
          formatParentApiError(err, 'Không thể tạo hồ sơ trẻ mới.')
        );
      }
      return false;
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleRevokeDevice = async (deviceId: string): Promise<void> => {
    setPendingActionKey(`revoke-${deviceId}`);
    try {
      await client.parent.revokeDevice(deviceId);
      const nextDevices = parentDevices.filter((d) => d.deviceId !== deviceId);
      setParentDevices(nextDevices);
      client.parent.listChildren().then(setChildrenList).catch(() => {});
      if (config.deviceId === deviceId) {
        const nextId = nextDevices[0]?.deviceId ?? '';
        updateConfig({ deviceId: nextId });
        if (!nextId) clearParentData();
      }
      showActionSuccess(
        `Đã gỡ thiết bị ${deviceId} và thu hồi toàn bộ chứng chỉ truy cập của thiết bị này.`
      );
    } catch (err) {
      if (!handleParentUnauthorized(err)) {
        showActionError(
          formatParentApiError(err, 'Không thể gỡ thiết bị.')
        );
      }
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleWipeChildData = async (childId?: string): Promise<void> => {
    const targetId =
      childId ||
      selectedChildId ||
      parentDevices.find((d) => d.deviceId === config.deviceId)?.childId ||
      childrenList[0]?.id ||
      '';
    if (!targetId) {
      showActionError('Chưa xác định được hồ sơ trẻ để xóa dữ liệu.');
      return;
    }
    setPendingActionKey(`wipe-${targetId}`);
    try {
      const res = await client.parent.wipeChildData(targetId);
      if (config.deviceId || isMockMode) {
        const snap = await client.parent.getState().catch(() => null);
        if (snap) applySnapshot(snap);
      }
      showActionSuccess(
        `${res.message} (Đã xóa ${res.deletedServerRecords} bản ghi server và gửi lệnh xóa cache tới ${res.dispatchedAgentDevices.length} thiết bị).`
      );
    } catch (err) {
      if (!handleParentUnauthorized(err)) {
        showActionError(
          formatParentApiError(err, 'Không thể xóa dữ liệu của trẻ.')
        );
      }
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleDeleteTask = async (taskId: string): Promise<void> => {
    setPendingActionKey(`task-del-${taskId}`);
    try {
      const snapshot = await client.parent.deleteTask(taskId);
      applySnapshot(snapshot);
      showActionSuccess('Đã xóa nhiệm vụ.');
    } catch (err) {
      if (!isMockMode && config.serverUrl) {
        if (!handleParentUnauthorized(err)) {
          showActionError(
            formatParentApiError(err, 'Không thể xóa nhiệm vụ.')
          );
        }
      }
    } finally {
      setPendingActionKey(null);
    }
  };

  return (
    <div className="min-h-screen bg-[#F2F6F9] py-5 px-4 sm:px-6 lg:px-8">
      <div className="max-w-[1240px] mx-auto space-y-5">
        <TopShell
          mode={mode}
          onModeChange={setMode}
          activeTab={activeTab}
          onJumpToFeature={handleJumpToFeature}
          showFeatureMap={mode === 'parent' && isParentAuthenticated}
        />

        {mode === 'parent' ? (
          isParentAuthenticated ? (
            <ParentApp
              activeTab={activeTab}
              onSelectTab={setActiveTab}
              apps={apps}
              onToggleApp={handleToggleApp}
              webCategories={webCategories}
              onChangeWebPolicy={handleChangeWebPolicy}
              safeSearchEnabled={safeSearchEnabled}
              onToggleSafeSearch={handleToggleSafeSearch}
              requests={requests}
              onResolveRequest={handleResolveRequest}
              onSendRemoteCommand={handleSendRemoteCommand}
              lastRemoteCommand={remoteNotice}
              lockedByParent={lockedByParent}
              quotaLocked={quotaLocked}
              weekdayLimitMinutes={weekdayLimitMinutes}
              weekendLimitMinutes={weekendLimitMinutes}
              selectedAgeTier={selectedAgeTier}
              onSelectAgeTier={handleSelectAgeTier}
              usedMinutesToday={usedMinutesToday}
              dailyLimitMinutes={dailyLimitMinutes}
              entertainmentRemaining={entertainmentRemaining}
              limitPausedToday={limitPausedToday}
              deviceInfo={deviceInfo}
              weeklyUsage={weeklyUsage}
              reports={reports}
              ageProfiles={ageProfiles}
              auditLogs={auditLogs}
              onUpdateDeviceProfile={handleUpdateDeviceProfile}
              onRefreshAuditLogs={handleRefreshAuditLogs}
              scheduleMatrix={scheduleMatrix}
              scheduleLocked={scheduleLocked}
              graceRemainingSeconds={graceRemainingSeconds}
              activeWarningLevel={activeWarningLevel}
              isIdlePaused={isIdlePaused}
              clockTamperCount={clockTamperCount}
              lastClockTamperMessage={lastClockTamperMessage}
              categoryBudgets={categoryBudgets}
              activeCategory={activeCategory}
              tasks={tasks}
              onUpdateScheduleMatrix={handleUpdateScheduleMatrix}
              onUpdateCategoryBudgets={handleUpdateCategoryBudgets}
              onCreateTask={handleCreateTask}
              onReviewTask={handleReviewTask}
              onDeleteTask={handleDeleteTask}
              dnsStats={dnsStats}
              onApplyWebPreset={handleApplyWebPreset}
              onTestDns={handleTestDns}
              onRunDnsBenchmark={handleRunDnsBenchmark}
              onGetDomainCatalog={handleGetDomainCatalog}
              parentSyncState={parentSyncState}
              parentSyncError={parentSyncError}
              onRetrySync={() => syncParentState()}
              pendingActionKey={pendingActionKey}
              actionError={actionError}
              actionSuccess={actionSuccess}
              isMockMode={isMockMode}
              wsStatus={wsStatus}
              serverUrl={config.serverUrl}
              activeDeviceId={config.deviceId}
              devices={parentDevices}
              childrenList={childrenList}
              selectedChildId={selectedChildId}
              policyVersion={policyVersion}
              policySignature={policySignature}
              onSelectDevice={handleSelectDevice}
              onSelectChild={handleSelectChild}
              onCreateChild={handleCreateChild}
              onRevokeDevice={handleRevokeDevice}
              onWipeChildData={handleWipeChildData}
              onOpenPairingModal={() => setIsPairingModalOpen(true)}
              onOpenConnectionConfig={() => setIsConfigModalOpen(true)}
              onOpenSecurityModal={() => setIsSecurityModalOpen(true)}
              parentProfile={parentProfile}
              onLogout={async () => {
                await client.parent.logout().catch(() => {});
                if (isMockMode) {
                  client.mockAdapter.reset();
                }
                updateConfig({ parentToken: '', deviceId: '', useMock: false });
                setParentDevices([]);
                setChildrenList([]);
                setSelectedChildId('');
                setParentProfile(null);
                clearParentData();
                setAuthErrorMessage(null);
                setActionError(null);
                setActionSuccess(null);
                setParentSyncError(null);
              }}
            />
          ) : (
            <ParentLoginGate
              client={client}
              config={config}
              initialError={authErrorMessage}
              onApplyConfig={updateConfig}
              onAuthenticated={(snapshot, devices, profile) => {
                setAuthErrorMessage(null);
                setParentDevices(devices);
                setParentProfile(profile ?? null);
                if (snapshot) {
                  applySnapshot(snapshot);
                } else {
                  clearParentData();
                }
                setParentSyncState('ready');
                setParentSyncError(null);
              }}
              onEnterMockMode={() => {
                setAuthErrorMessage(null);
                updateConfig({ useMock: true });
              }}
            />
          )
        ) : (
          <ChildAgent
            client={client}
            config={config}
            onApplyConfig={updateConfig}
            onRequestSubmitted={(created) => {
              if (isMockMode) {
                setRequests((prev) =>
                  prev.some((r) => r.id === created.id)
                    ? prev
                    : [created, ...prev]
                );
              }
            }}
            onNoticeDismissed={() => setRemoteNotice(null)}
          />
        )}

        <ParentConfigModal
          isOpen={isConfigModalOpen}
          onClose={() => setIsConfigModalOpen(false)}
          client={client}
          config={config}
          wsStatus={wsStatus}
          wsAttempt={wsAttempt}
          wsError={wsError}
          onApplyConfig={updateConfig}
          onReconnectWs={reconnectWs}
          onStateSynced={(snapshot, devices, profile) => {
            setParentDevices(devices);
            if (profile !== undefined) {
              setParentProfile(profile);
            }
            if (snapshot) {
              applySnapshot(snapshot);
            } else {
              clearParentData();
            }
            setParentSyncState('ready');
            setParentSyncError(null);
          }}
        />

        <ParentPairingModal
          isOpen={isPairingModalOpen}
          onClose={() => setIsPairingModalOpen(false)}
          client={client}
          selectedChild={
            childrenList.find((c) => c.id === selectedChildId) ?? null
          }
          onDevicesUpdated={(nextDevices) => {
            setParentDevices(nextDevices);
            client.parent.listChildren().then(setChildrenList).catch(() => {});
          }}
          onDevicePaired={(newDeviceId) => {
            updateConfig({ deviceId: newDeviceId });
            showActionSuccess(
              `Đã ghép đôi thành công và chuyển sang thiết bị ${newDeviceId}.`
            );
          }}
        />

        <ParentSecurityModal
          isOpen={isSecurityModalOpen}
          onClose={() => setIsSecurityModalOpen(false)}
          client={client}
          profile={parentProfile}
          isMockMode={isMockMode}
          onProfileUpdated={(updated) => {
            setParentProfile(updated);
          }}
        />
      </div>
    </div>
  );
}
