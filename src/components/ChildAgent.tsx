import React, { useState } from 'react';
import {
  AlertCircle,
  Award,
  BellRing,
  Calendar,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Fingerprint,
  Globe,
  Info,
  KeyRound,
  Link2,
  Loader2,
  Lock,
  PauseCircle,
  PhoneCall,
  RefreshCw,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  WifiOff,
  X,
} from 'lucide-react';
import {
  OgkClient,
  OgkHttpError,
  OgkResolvedConfig,
  OgkRuntimeConfig,
  useAgentStatus,
} from '../client';
import { LOCK_EMERGENCY_NOTICE } from '../data/safetyPolicy';
import type { AppCategory, ChildRequest } from '../types';
import { AppIconTile } from './AppIconTile';

interface ChildAgentProps {
  client: OgkClient;
  config: Readonly<OgkResolvedConfig>;
  onApplyConfig: (next: OgkRuntimeConfig) => void;
  onRequestSubmitted?: (created: ChildRequest) => void;
  onNoticeDismissed?: () => void;
}

function formatDuration(mins: number): string {
  const h = Math.floor(mins / 60);
  const m = mins % 60;
  if (h === 0) return `${m}p`;
  if (m === 0) return `${h}g`;
  return `${h}g ${m}p`;
}

function formatFriendlySubmitError(err: unknown, agentBaseUrl: string): string {
  if (err instanceof OgkHttpError) {
    if (err.status === 401 || err.status === 403) {
      return `Không thể gửi yêu cầu: Token cục bộ (X-OGK-Local-Token) không hợp lệ (HTTP ${err.status}).`;
    }
    if (err.status === 0) {
      return `Không kết nối được tới OGK-Agent Service tại ${agentBaseUrl}. Vui lòng kiểm tra dịch vụ đang chạy.`;
    }
    return err.message;
  }
  return err instanceof Error
    ? err.message
    : 'Đã xảy ra lỗi khi gửi yêu cầu lên OGK-Agent Service.';
}

export function ChildAgent({
  client,
  config,
  onApplyConfig,
  onRequestSubmitted,
  onNoticeDismissed,
}: ChildAgentProps) {
  const {
    status,
    connectionState,
    connectionError,
    isLoading,
    refreshStatus,
    submitRequest,
    dismissNotice,
    acknowledgeConsent,
    completeTask,
    acknowledgeBlockPopup,
    simulateDemo,
  } = useAgentStatus({
    client,
    enabled: true,
    pollIntervalMs: 2000,
    configSignature: `${config.useMock}:${config.agentPort}:${config.localToken}`,
  });

  const [activeModal, setActiveModal] = useState<
    | null
    | 'what_is_this'
    | 'request_time'
    | 'request_unblock'
    | 'child_report'
    | 'change_log'
    | 'pair_device'
    | 'agent_config'
  >(null);

  // Local OGK-Agent HTTP config modal states
  const [agentPortInput, setAgentPortInput] = useState<string>(
    String(config.agentPort)
  );
  const [localTokenInput, setLocalTokenInput] = useState<string>(
    config.localToken
  );
  const [agentMockInput, setAgentMockInput] = useState<boolean>(config.useMock);

  // Pairing modal states (8-char enrollment code)
  const [pairCodeInput, setPairCodeInput] = useState<string>('');
  const [pairServerUrlInput, setPairServerUrlInput] = useState<string>(
    config.serverUrl || 'https://127.0.0.1:8443'
  );
  const [pairDeviceNameInput, setPairDeviceNameInput] =
    useState<string>('PC-Hoc-Tap');
  const [pairAllowInsecureTls, setPairAllowInsecureTls] =
    useState<boolean>(true);
  const [pairSubmitState, setPairSubmitState] = useState<
    'idle' | 'submitting' | 'success' | 'error'
  >('idle');
  const [pairSubmitMessage, setPairSubmitMessage] = useState<string | null>(
    null
  );

  const [selectedMinutes, setSelectedMinutes] = useState<number>(20);
  const [isCustomMinutes, setIsCustomMinutes] = useState<boolean>(false);
  const [customMinutesInput, setCustomMinutesInput] = useState<string>('45');
  const [requestReason, setRequestReason] = useState<string>(
    'Con cần hoàn thành nốt bài tập nhóm trên lớp ạ.'
  );

  // Unblock app/web request modal states
  const [unblockTargetName, setUnblockTargetName] = useState<string>('');
  const [unblockTargetKind, setUnblockTargetKind] = useState<'app' | 'web'>('web');
  const [unblockReason, setUnblockReason] = useState<string>('');

  // Submission states for "Xin thêm giờ" & "Xin bố mẹ mở"
  const [submitState, setSubmitState] = useState<
    'idle' | 'submitting' | 'success' | 'error'
  >('idle');
  const [submitMessage, setSubmitMessage] = useState<string | null>(null);
  const [requestSentToast, setRequestSentToast] = useState<string | null>(null);
  const [consentSubmitting, setConsentSubmitting] = useState<boolean>(false);
  const [consentError, setConsentError] = useState<string | null>(null);
  const [taskNoteInputs, setTaskNoteInputs] = useState<Record<string, string>>(
    {}
  );
  const [completingTaskId, setCompletingTaskId] = useState<string | null>(null);
  const [demoDrawerOpen, setDemoDrawerOpen] = useState<boolean>(false);
  const [demoBusy, setDemoBusy] = useState<boolean>(false);

  const usedMinutesToday = status?.usedMinutesToday ?? 0;
  const dailyLimitMinutes = status?.dailyLimitMinutes ?? 120;
  const remainingMinutes = status?.remainingMinutesToday ?? 0;
  const remainingSeconds = status?.remainingSecondsToday ?? null;
  const limitPausedToday = status?.limitPausedToday ?? false;
  const isQuotaLocked = Boolean(status?.quotaLocked) && !limitPausedToday;
  const isScheduleLocked = Boolean(status?.scheduleLocked) && !limitPausedToday;
  const graceRemainingSeconds = status?.graceRemainingSeconds ?? 0;
  const activeWarningLevel = status?.activeWarningLevel ?? null;
  const isIdlePaused = Boolean(status?.isIdlePaused);
  const clockTamperCount = status?.clockTamperCount ?? 0;

  const formatCountdownDisplay = () => {
    if (!status) return '--';
    if (limitPausedToday) return 'Mở';
    if (isQuotaLocked) return '0p';
    if (remainingSeconds !== null && remainingSeconds > 0 && remainingSeconds <= 300) {
      const m = Math.floor(remainingSeconds / 60);
      const s = remainingSeconds % 60;
      return `${m}:${String(s).padStart(2, '0')}`;
    }
    return `${remainingMinutes}p`;
  };

  const usedRatio = !status
    ? 0
    : limitPausedToday
    ? 0.35
    : isQuotaLocked
    ? 1
    : remainingSeconds !== null
    ? Math.min(
        1,
        Math.max(
          0,
          (dailyLimitMinutes * 60 - remainingSeconds) /
            Math.max(60, dailyLimitMinutes * 60)
        )
      )
    : Math.min(1, usedMinutesToday / Math.max(1, dailyLimitMinutes));

  const radius = 58;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference * (1 - usedRatio);

  const openRequestModal = () => {
    setSubmitState('idle');
    setSubmitMessage(null);
    setActiveModal('request_time');
  };

  const openUnblockModal = (
    targetName = '',
    kind: 'app' | 'web' = 'web'
  ) => {
    setUnblockTargetName(targetName);
    setUnblockTargetKind(kind);
    setUnblockReason('');
    setSubmitState('idle');
    setSubmitMessage(null);
    setActiveModal('request_unblock');
  };

  const openAgentConfigModal = () => {
    setAgentPortInput(String(config.agentPort));
    setLocalTokenInput(config.localToken);
    setAgentMockInput(config.useMock);
    setActiveModal('agent_config');
  };

  const handleSaveAgentConfig = (e: React.FormEvent) => {
    e.preventDefault();
    if (!agentMockInput) {
      client.mockAdapter.reset();
      setRequestSentToast(null);
      setSubmitMessage(null);
    }
    const parsedPort = Number.parseInt(agentPortInput, 10);
    onApplyConfig({
      agentPort:
        Number.isInteger(parsedPort) && parsedPort > 0 && parsedPort <= 65535
          ? parsedPort
          : 17890,
      localToken: localTokenInput.trim(),
      useMock: agentMockInput,
    });
    setActiveModal(null);
    window.setTimeout(() => {
      refreshStatus();
    }, 60);
  };

  const openPairDeviceModal = () => {
    setPairCodeInput('');
    setPairServerUrlInput(
      status?.serverUrl || config.serverUrl || 'https://127.0.0.1:8443'
    );
    setPairDeviceNameInput(status?.deviceName || 'PC-Hoc-Tap');
    setPairAllowInsecureTls(true);
    setPairSubmitState('idle');
    setPairSubmitMessage(null);
    setActiveModal('pair_device');
  };

  const handleEnrollSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanedCode = pairCodeInput
      .trim()
      .toUpperCase()
      .replace(/[^A-Z0-9]/g, '');
    if (cleanedCode.length !== 8 || pairSubmitState === 'submitting') {
      setPairSubmitState('error');
      setPairSubmitMessage(
        'Vui lòng nhập đủ 8 ký tự mã ghép đôi lấy từ máy Phụ huynh.'
      );
      return;
    }

    setPairSubmitState('submitting');
    setPairSubmitMessage(null);

    try {
      const pendingBefore = status?.unsyncedRequestCount ?? 0;
      const res = await client.agent.enroll({
        code: cleanedCode,
        deviceName: pairDeviceNameInput.trim() || undefined,
        serverUrl: pairServerUrlInput.trim() || undefined,
        allowInsecureTls: pairAllowInsecureTls,
      });
      const syncedNote =
        pendingBefore > 0
          ? ` Đã tự động gửi ${pendingBefore} yêu cầu đang chờ lên Phụ huynh.`
          : '';
      setPairSubmitState('success');
      setPairSubmitMessage(
        `Ghép đôi thành công! ID thiết bị: ${res.deviceId}.${syncedNote}`
      );
      setRequestSentToast(
        `Đã ghép đôi máy trẻ với OGK-Server (${res.deviceId}).${syncedNote}`
      );
      await refreshStatus();

      window.setTimeout(() => {
        setActiveModal((curr) => (curr === 'pair_device' ? null : curr));
        setPairSubmitState('idle');
      }, 1200);
      window.setTimeout(() => setRequestSentToast(null), 6000);
    } catch (err) {
      setPairSubmitState('error');
      setPairSubmitMessage(
        formatFriendlySubmitError(err, client.getConfig().agentBaseUrl)
      );
    }
  };

  const trimmedCustomMinutes = customMinutesInput.trim();
  const parsedCustomMinutes = /^\d+$/.test(trimmedCustomMinutes)
    ? Number.parseInt(trimmedCustomMinutes, 10)
    : Number.NaN;
  const isCustomMinutesValid =
    Number.isInteger(parsedCustomMinutes) &&
    parsedCustomMinutes >= 1 &&
    parsedCustomMinutes <= 240;
  const effectiveExtraMinutes = isCustomMinutes
    ? parsedCustomMinutes
    : selectedMinutes;

  const handleSendExtraTime = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!requestReason.trim() || submitState === 'submitting') return;

    if (isCustomMinutes && !isCustomMinutesValid) {
      setSubmitState('error');
      setSubmitMessage('Vui lòng nhập số phút xin thêm từ 1 đến 240 phút.');
      return;
    }

    const minutesToRequest = isCustomMinutes
      ? parsedCustomMinutes
      : selectedMinutes;

    setSubmitState('submitting');
    setSubmitMessage(null);

    try {
      const created = await submitRequest({
        type: 'extra_time',
        title: `Xin thêm ${minutesToRequest} phút`,
        reason: requestReason.trim(),
        minutesDelta: minutesToRequest,
      });

      const isPairedOrMock = config.useMock || status?.paired !== false;
      setSubmitState('success');
      setSubmitMessage(
        isPairedOrMock
          ? `Đã gửi yêu cầu “Xin thêm ${minutesToRequest} phút” lên Phụ huynh!`
          : `Đã lưu yêu cầu “Xin thêm ${minutesToRequest} phút” cục bộ. Hãy ghép đôi mã 8 ký tự để gửi lên Phụ huynh.`
      );
      setRequestSentToast(
        isPairedOrMock
          ? `Đã gửi yêu cầu “Xin thêm ${minutesToRequest} phút” lên Phụ huynh (OGK-Server).`
          : `Đã lưu tạm trên máy trẻ — hãy bấm “Ghép đôi mã 8 ký tự” để gửi lên Phụ huynh.`
      );
      onRequestSubmitted?.(created);
      await refreshStatus();

      window.setTimeout(() => {
        setActiveModal((curr) => (curr === 'request_time' ? null : curr));
        setSubmitState('idle');
      }, 900);
      window.setTimeout(() => setRequestSentToast(null), 6000);
    } catch (err) {
      setSubmitState('error');
      setSubmitMessage(
        formatFriendlySubmitError(err, client.getConfig().agentBaseUrl)
      );
    }
  };

  const handleSendUnblockRequest = async (e: React.FormEvent) => {
    e.preventDefault();
    const target = unblockTargetName.trim();
    const reason = unblockReason.trim();
    if (!target || !reason || submitState === 'submitting') return;

    setSubmitState('submitting');
    setSubmitMessage(null);

    const requestTitle = `Xin mở “${target}”`;

    try {
      const created = await submitRequest({
        type: 'open_app',
        title: requestTitle,
        reason,
      });

      const isPairedOrMock = config.useMock || status?.paired !== false;
      setSubmitState('success');
      setSubmitMessage(
        isPairedOrMock
          ? `Đã gửi yêu cầu “${requestTitle}” lên Phụ huynh!`
          : `Đã lưu yêu cầu “${requestTitle}” cục bộ — hãy ghép đôi mã 8 ký tự để gửi lên Phụ huynh.`
      );
      setRequestSentToast(
        isPairedOrMock
          ? `Đã gửi yêu cầu “${requestTitle}” kèm lý do lên Phụ huynh (OGK-Server).`
          : `Đã lưu tạm yêu cầu “${requestTitle}” — hãy bấm “Ghép đôi mã 8 ký tự” để gửi lên Phụ huynh.`
      );
      onRequestSubmitted?.(created);
      await refreshStatus();

      window.setTimeout(() => {
        setActiveModal((curr) => (curr === 'request_unblock' ? null : curr));
        setSubmitState('idle');
      }, 900);
      window.setTimeout(() => setRequestSentToast(null), 6000);
    } catch (err) {
      setSubmitState('error');
      setSubmitMessage(
        formatFriendlySubmitError(err, client.getConfig().agentBaseUrl)
      );
    }
  };

  const handleDismissNotice = async () => {
    if (!status?.remoteNotice) return;
    try {
      await dismissNotice(status.remoteNotice.id);
      onNoticeDismissed?.();
    } catch {
      // ignore if offline
    }
  };

  const handleAcknowledgeConsent = async () => {
    if (consentSubmitting) return;
    setConsentSubmitting(true);
    setConsentError(null);
    try {
      await acknowledgeConsent();
      await refreshStatus();
      setRequestSentToast(
        'Đã ghi nhận đồng thuận của con và cập nhật lên máy Phụ huynh.'
      );
      window.setTimeout(() => setRequestSentToast(null), 5000);
    } catch (err) {
      setConsentError(
        formatFriendlySubmitError(err, client.getConfig().agentBaseUrl)
      );
    } finally {
      setConsentSubmitting(false);
    }
  };

  const handleCompleteTask = async (taskId: string) => {
    if (completingTaskId) return;
    setCompletingTaskId(taskId);
    try {
      await completeTask(taskId, taskNoteInputs[taskId]?.trim() || undefined);
      setTaskNoteInputs((prev) => {
        const next = { ...prev };
        delete next[taskId];
        return next;
      });
      setRequestSentToast(
        'Đã báo hoàn thành nhiệm vụ lên bố mẹ — chờ duyệt để cộng giờ thưởng!'
      );
      window.setTimeout(() => setRequestSentToast(null), 5000);
    } catch (err) {
      setRequestSentToast(
        formatFriendlySubmitError(err, client.getConfig().agentBaseUrl)
      );
      window.setTimeout(() => setRequestSentToast(null), 5000);
    } finally {
      setCompletingTaskId(null);
    }
  };

  const runDemoAction = async (
    action: Parameters<typeof simulateDemo>[0],
    options?: { value?: number | null; category?: AppCategory | null },
    toast?: string
  ) => {
    if (demoBusy) return;
    setDemoBusy(true);
    try {
      await simulateDemo(action, options);
      if (toast) {
        setRequestSentToast(toast);
        window.setTimeout(() => setRequestSentToast(null), 5000);
      }
    } catch (err) {
      setRequestSentToast(
        formatFriendlySubmitError(err, client.getConfig().agentBaseUrl)
      );
      window.setTimeout(() => setRequestSentToast(null), 5000);
    } finally {
      setDemoBusy(false);
    }
  };

  const headerServiceLabel =
    connectionState === 'disconnected'
      ? 'Chưa kết nối'
      : connectionState === 'connecting' && !status
      ? 'Đang kết nối...'
      : status?.serviceStatusLabel ?? 'Công khai';

  return (
    <div className="max-w-5xl mx-auto">
      {/* Desktop Window Bezel in Deep Ocean Slate */}
      <div className="rounded-[26px] bg-gradient-to-b from-[#163652] to-[#0F273D] p-3 sm:p-4 shadow-[0_20px_48px_-14px_rgba(16,42,67,0.4)] border border-[#285073]">
        <div className="bg-white rounded-[18px] overflow-hidden">
          {/* Agent Top Header */}
          <div className="bg-gradient-to-r from-[#0F4C5C] to-[#0F766E] text-white px-5 sm:px-7 py-3.5 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <div
                className="w-7 h-7 rounded-lg shrink-0 flex items-center justify-center shadow-sm border border-amber-200/40"
                style={{
                  background:
                    'linear-gradient(135deg, #FEF3C7 0%, #FBBF24 50%, #EA580C 100%)',
                }}
                aria-hidden="true"
              >
                <div className="w-2.5 h-2.5 rounded-full bg-white/95" />
              </div>
              <span className="font-display font-semibold text-[14.5px] sm:text-[15.5px] text-white">
                Người Bạn Đồng Hành —{' '}
                {connectionState === 'disconnected'
                  ? 'mất kết nối dịch vụ'
                  : status?.serviceStatus === 'locked'
                  ? 'đang khóa máy'
                  : status?.serviceStatus === 'paused'
                  ? 'đang tạm dừng'
                  : 'đang chạy'}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-[12.5px] font-medium ${
                  connectionState === 'disconnected'
                    ? 'bg-rose-500/25 text-rose-100'
                    : 'bg-white/12 text-[#CCFBF1]'
                }`}
              >
                {connectionState === 'disconnected' ? (
                  <WifiOff className="w-3.5 h-3.5 text-rose-200" aria-hidden="true" />
                ) : (
                  <ShieldCheck className="w-3.5 h-3.5 text-[#5EEAD4]" aria-hidden="true" />
                )}
                {headerServiceLabel}
              </span>
              {connectionState === 'connected' && !config.useMock && status && (
                <button
                  type="button"
                  onClick={openPairDeviceModal}
                  title={
                    status.paired
                      ? `Đã ghép đôi thiết bị ${status.deviceId ?? ''} — bấm để ghép đôi lại`
                      : 'Chưa ghép đôi với OGK-Server — bấm để nhập mã 8 ký tự'
                  }
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-[12.5px] font-semibold transition-colors cursor-pointer whitespace-nowrap ${
                    status.paired === false
                      ? 'bg-amber-400 hover:bg-amber-300 text-[#102A43]'
                      : 'bg-emerald-400/20 hover:bg-emerald-400/30 text-[#CCFBF1]'
                  }`}
                >
                  <Link2 className="w-3.5 h-3.5" />
                  <span>
                    {status.paired === false ? 'Chưa ghép đôi' : 'Đã ghép đôi'}
                  </span>
                </button>
              )}
              <button
                type="button"
                onClick={openAgentConfigModal}
                title="Cấu hình kết nối OGK-Agent cục bộ (127.0.0.1 + X-OGK-Local-Token)"
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-white/15 hover:bg-white/25 text-white text-[12.5px] font-semibold transition-colors cursor-pointer whitespace-nowrap"
              >
                <Settings2 className="w-3.5 h-3.5" />
                <span className="font-mono-num">
                  {config.useMock ? 'Mock' : `127.0.0.1:${config.agentPort}`}
                </span>
              </button>
              <button
                type="button"
                onClick={() => setActiveModal('what_is_this')}
                className="px-3.5 py-1.5 rounded-xl bg-white hover:bg-[#F0FDFA] text-[#102A43] text-[13px] font-semibold transition-colors cursor-pointer whitespace-nowrap shadow-xs"
              >
                Phần mềm này làm gì?
              </button>
            </div>
          </div>

          {/* Agent Body */}
          <div className="p-6 sm:p-8 space-y-6">
            {/* Greeting */}
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-4 border-b border-[#E2E8F0]">
              <div>
                <h2 className="font-display text-2xl sm:text-[26px] font-bold text-[#102A43] tracking-tight">
                  Xin chào, {status?.childName || 'con'} 👋
                </h2>
                <p className="text-[13.5px] text-[#64748B] mt-0.5">
                  {status?.dateLabel ?? 'Hôm nay'}
                  {status?.childAge && status.childAge > 0
                    ? ` · ${status.childAge} tuổi`
                    : ''}{' '}
                  · Máy “
                  {status?.deviceName || client.getConfig().deviceId || 'OGK-Agent cục bộ'}”
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2 self-start sm:self-auto">
                <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[#F0FDFA] border border-[#CCFBF1] text-[#0F766E] text-[12.5px] font-semibold">
                  Chế độ: {status?.profileLabel ?? 'Đang đồng bộ...'}
                </span>
                <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[#EFF6FF] border border-[#BFDBFE] text-[#1E3A8A] text-[12px] font-semibold font-mono-num">
                  <Globe className="w-3.5 h-3.5 text-[#0284C7]" />
                  <span>
                    DNS {status?.dnsStats?.host ?? '127.0.0.1'}:
                    {status?.dnsStats?.port ?? 53} · Chặn DoH · SHA-256
                  </span>
                </span>
                {status?.policySignature && (
                  <span
                    className={`inline-flex items-center gap-1 px-2.5 py-1.5 rounded-xl border text-[11.5px] font-semibold font-mono-num ${
                      status.signatureValid === false
                        ? 'bg-[#FFF1F2] border-[#FECDD3] text-[#BE123C]'
                        : 'bg-[#ECFDF5] border-[#A7F3D0] text-[#065F46]'
                    }`}
                  >
                    <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                    <span>
                      {status.signatureValid === false
                        ? 'Cảnh báo chữ ký chính sách'
                        : `Chính sách HMAC v${status.policyVersion ?? 1}`}
                    </span>
                  </span>
                )}
              </div>
            </div>

            {/* Non-Silent Blocked Process Explanation Card (Triggered when ProcessMonitor terminates a blocked / renamed exe) */}
            {(() => {
              const activePopup = (status?.blockedPopups ?? []).find(
                (p) => !p.acknowledged
              );
              if (!activePopup) return null;
              return (
                <div
                  role="alertdialog"
                  aria-labelledby="child-blocked-proc-title"
                  className="rounded-2xl bg-gradient-to-br from-[#FFF1F2] to-[#FFFFFF] border-2 border-[#E11D48] p-5 space-y-3 shadow-md"
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex items-start gap-3">
                      <div className="w-10 h-10 rounded-xl bg-[#E11D48] text-white flex items-center justify-center shrink-0 mt-0.5 shadow-xs">
                        <ShieldAlert className="w-5 h-5" />
                      </div>
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="px-2 py-0.5 rounded-md bg-[#FFE4E6] text-[#9F1239] text-[11px] font-bold uppercase tracking-wide">
                            Đã đóng ứng dụng bị chặn (Không im lặng)
                          </span>
                          {activePopup.matchedBy === 'sha256' && (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-[#EEF2FF] border border-[#C7D2FE] text-[#3730A3] text-[11px] font-bold">
                              <Fingerprint className="w-3 h-3" />
                              <span>Đối chiếu mã băm SHA-256 (chống đổi tên)</span>
                            </span>
                          )}
                        </div>
                        <h3
                          id="child-blocked-proc-title"
                          className="font-display font-bold text-[16.5px] text-[#881337]"
                        >
                          {activePopup.appName} đã tạm dừng mở
                        </h3>
                        <p className="text-[13.5px] text-[#334155] leading-relaxed">
                          <strong className="font-semibold text-[#102A43]">
                            Lý do:
                          </strong>{' '}
                          {activePopup.reason}
                        </p>
                        <div className="flex flex-wrap gap-2 pt-1 text-[11.5px] font-mono-num text-[#64748B]">
                          <span className="px-2 py-0.5 rounded bg-white border border-[#E2E8F0]">
                            Tiến trình: {activePopup.processName}
                            {activePopup.pid ? ` (PID ${activePopup.pid})` : ''}
                          </span>
                          {activePopup.matchedSha256 && (
                            <span
                              title={activePopup.matchedSha256}
                              className="px-2 py-0.5 rounded bg-white border border-[#E2E8F0]"
                            >
                              SHA-256: {activePopup.matchedSha256.slice(0, 14)}…
                            </span>
                          )}
                          {activePopup.durationLabel && (
                            <span className="px-2 py-0.5 rounded bg-[#FEF3C7] text-[#92400E] font-sans font-semibold">
                              ⏱ {activePopup.durationLabel}
                            </span>
                          )}
                        </div>
                      </div>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center justify-end gap-2.5 pt-2 border-t border-[#FECDD3]/60">
                    <button
                      type="button"
                      onClick={async () => {
                        await acknowledgeBlockPopup(activePopup.id);
                        openUnblockModal(activePopup.appName, 'app');
                      }}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-white hover:bg-[#F0FDFA] border border-[#CBD5E1] text-[#0F766E] text-[13px] font-semibold cursor-pointer"
                    >
                      <span aria-hidden="true">✋</span>
                      <span>Xin bố mẹ mở ứng dụng</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => acknowledgeBlockPopup(activePopup.id)}
                      className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-[#BE123C] hover:bg-[#9F1239] text-white text-[13px] font-semibold cursor-pointer"
                    >
                      <CheckCircle2 className="w-4 h-4" />
                      <span>Con đã hiểu (Đóng thông báo)</span>
                    </button>
                  </div>
                </div>
              );
            })()}

            {/* One-Time Child Consent Prompt when Parent updates Profile or Mode */}
            {status?.consentPending && (
              <div
                role="status"
                className="rounded-2xl bg-gradient-to-r from-[#FFFBEB] to-[#F0FDFA] border-2 border-[#F59E0B] p-4 sm:p-5 space-y-3 shadow-xs"
              >
                <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                  <div className="space-y-1">
                    <div className="inline-flex items-center gap-2 text-[12px] font-bold uppercase tracking-wide text-[#B45309]">
                      <span>Thông báo thay đổi mới từ bố mẹ</span>
                    </div>
                    <h3 className="font-display font-bold text-[16px] text-[#102A43]">
                      Bố mẹ vừa cập nhật hồ sơ / chế độ của con
                    </h3>
                    {status.consentChangeSummary && (
                      <p className="text-[13.5px] font-medium text-[#334155]">
                        Thay đổi: {status.consentChangeSummary}
                      </p>
                    )}
                    <p className="text-[13px] text-[#475569] leading-relaxed">
                      Chế độ hiện đang áp dụng là{' '}
                      <strong className="font-semibold text-[#0F766E]">
                        {status.profileLabel}
                      </strong>{' '}
                      (ngày thường{' '}
                      <strong className="font-semibold text-[#102A43]">
                        {status.weekdayLimitMinutes ?? dailyLimitMinutes}p/ngày
                      </strong>
                      , cuối tuần{' '}
                      <strong className="font-semibold text-[#102A43]">
                        {status.weekendLimitMinutes ?? dailyLimitMinutes}p/ngày
                      </strong>
                      ). Con hãy xem lại và bấm đồng thuận một lần để ghi nhận nhé.
                    </p>
                    {(status.activePolicyBullets ?? []).length > 0 && (
                      <ul className="mt-1.5 flex flex-wrap gap-1.5">
                        {(status.activePolicyBullets ?? []).map((b, i) => (
                          <li
                            key={`consent-bullet-${i}`}
                            className="px-2.5 py-0.5 rounded-lg bg-white border border-[#E2E8F0] text-[12px] font-medium text-[#334155]"
                          >
                            • {b}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                </div>

                {consentError && (
                  <div className="rounded-xl bg-[#FFF1F2] border border-[#FECDD3] px-3 py-2 text-[12.5px] font-medium text-[#BE123C]">
                    {consentError}
                  </div>
                )}

                <div className="flex flex-wrap items-center gap-2.5 pt-0.5">
                  <button
                    type="button"
                    disabled={consentSubmitting}
                    onClick={handleAcknowledgeConsent}
                    className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[13.5px] font-semibold transition-colors cursor-pointer shadow-xs disabled:opacity-60"
                  >
                    {consentSubmitting ? (
                      <Loader2 className="w-4 h-4 animate-spin" />
                    ) : (
                      <CheckCircle2 className="w-4 h-4" />
                    )}
                    <span>
                      {consentSubmitting
                        ? 'Đang ghi nhận...'
                        : 'Con đồng thuận & đã hiểu'}
                    </span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setActiveModal('change_log')}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-white hover:bg-[#F8FAFC] border border-[#CBD5E1] text-[#102A43] text-[13px] font-semibold transition-colors cursor-pointer"
                  >
                    <span aria-hidden="true">📜</span>
                    <span>Xem nhật ký thay đổi</span>
                  </button>
                </div>
              </div>
            )}

            {/* Friendly Unpaired Banner when OGK-Agent is running locally but not paired to OGK-Server */}
            {connectionState === 'connected' &&
              !config.useMock &&
              status &&
              status.paired === false && (
                <div
                  role="status"
                  className="rounded-2xl bg-[#FFFBEB] border border-[#FCD34D] px-4 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                >
                  <div className="flex items-start gap-3">
                    <div className="w-9 h-9 rounded-xl bg-[#FEF3C7] text-[#B45309] flex items-center justify-center shrink-0 mt-0.5">
                      <Link2 className="w-4 h-4" />
                    </div>
                    <div>
                      <div className="font-display font-bold text-[14.5px] text-[#78350F]">
                        Máy trẻ chưa ghép đôi với Phụ huynh (OGK-Server)
                      </div>
                      <p className="text-[13px] text-[#92400E] mt-0.5 leading-relaxed">
                        OGK-Agent mới chạy cục bộ nên yêu cầu “Xin thêm giờ” chưa thể đẩy lên máy Phụ huynh.
                        {(status.unsyncedRequestCount ?? 0) > 0 && (
                          <strong className="font-semibold">
                            {' '}
                            Hiện có {status.unsyncedRequestCount} yêu cầu đang chờ đồng bộ — sẽ tự động gửi ngay sau khi ghép đôi.
                          </strong>
                        )}
                      </p>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={openPairDeviceModal}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[13px] font-semibold transition-colors cursor-pointer shrink-0 self-start sm:self-center"
                  >
                    <Link2 className="w-3.5 h-3.5" />
                    <span>Ghép đôi mã 8 ký tự</span>
                  </button>
                </div>
              )}

            {/* Friendly Disconnected Banner when OGK-Agent Service is unreachable */}
            {connectionState === 'disconnected' && (
              <div
                role="alert"
                className="rounded-2xl bg-[#FFFBEB] border border-[#FCD34D] px-4 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              >
                <div className="flex items-start gap-3">
                  <div className="w-9 h-9 rounded-xl bg-[#FEF3C7] text-[#B45309] flex items-center justify-center shrink-0 mt-0.5">
                    <WifiOff className="w-4 h-4" />
                  </div>
                  <div>
                    <div className="font-display font-bold text-[14.5px] text-[#78350F]">
                      Chưa kết nối được tới OGK-Agent Service
                    </div>
                    <p className="text-[13px] text-[#92400E] mt-0.5 leading-relaxed">
                      {connectionError ??
                        `Không thể liên hệ dịch vụ cục bộ tại ${client.getConfig().agentBaseUrl}.`}
                    </p>
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2 shrink-0 self-start sm:self-center">
                  <button
                    type="button"
                    onClick={() => refreshStatus()}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-white hover:bg-[#FEF3C7] border border-[#F59E0B]/40 text-[#92400E] text-[13px] font-semibold transition-colors cursor-pointer"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                    <span>Thử kết nối lại</span>
                  </button>
                  <button
                    type="button"
                    onClick={openAgentConfigModal}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[13px] font-semibold transition-colors cursor-pointer"
                  >
                    <Settings2 className="w-3.5 h-3.5" />
                    <span>Cấu hình cổng / Token</span>
                  </button>
                </div>
              </div>
            )}

            {/* Transparent Remote Command Banner */}
            {status?.remoteNotice && (
              <div className="rounded-xl bg-[#EFF6FF] border border-[#BFDBFE] px-4 py-3.5 flex items-start justify-between gap-3">
                <div className="flex items-start gap-3">
                  <Info className="w-5 h-5 text-[#0284C7] shrink-0 mt-0.5" />
                  <div>
                    <div className="font-semibold text-[14px] text-[#0C4A6E]">
                      Thông báo công khai từ Phụ huynh:{' '}
                      {status.remoteNotice.title}
                    </div>
                    <p className="text-[13px] text-[#1E3A8A] mt-0.5">
                      {status.remoteNotice.message} (gửi lúc{' '}
                      {status.remoteNotice.sentAt})
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={handleDismissNotice}
                  className="p-1 rounded-lg hover:bg-white/70 text-[#1E3A8A] cursor-pointer"
                  aria-label="Đóng thông báo"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            )}

            {/* 60s Save-Work Grace Period Countdown Banner */}
            {graceRemainingSeconds > 0 && (
              <div
                role="alert"
                className="rounded-2xl bg-gradient-to-r from-[#FFFBEB] to-[#FFF1F2] border-2 border-[#F59E0B] px-4 py-4 space-y-2 shadow-xs"
              >
                <div className="flex items-center justify-between gap-3">
                  <div className="flex items-center gap-2.5">
                    <div className="w-9 h-9 rounded-xl bg-[#FEF3C7] text-[#B45309] flex items-center justify-center shrink-0">
                      <Clock className="w-5 h-5" />
                    </div>
                    <div>
                      <div className="font-display font-bold text-[15px] text-[#78350F]">
                        Ân hạn lưu bài: Còn {graceRemainingSeconds} giây trước khi khóa máy!
                      </div>
                      <p className="text-[12.5px] text-[#92400E]">
                        Con hãy nhanh chóng lưu bài tập hoặc tài liệu đang làm. Có thể bấm “Xin thêm giờ” nếu cần.
                      </p>
                    </div>
                  </div>
                  <span className="font-display font-extrabold text-[22px] text-[#BE123C] tabular-nums shrink-0">
                    {graceRemainingSeconds}s
                  </span>
                </div>
                <div className="h-2 w-full rounded-full bg-[#FDE68A] overflow-hidden">
                  <div
                    className="h-full rounded-full bg-[#E11D48] transition-all duration-500"
                    style={{
                      width: `${Math.min(
                        100,
                        Math.round((graceRemainingSeconds / 60) * 100)
                      )}%`,
                    }}
                  />
                </div>
              </div>
            )}

            {/* Progressive 10 / 5 / 1 minute warning banner */}
            {graceRemainingSeconds === 0 &&
              activeWarningLevel !== null &&
              activeWarningLevel > 0 &&
              !isQuotaLocked &&
              !limitPausedToday && (
                <div
                  role="status"
                  className={`rounded-xl border px-4 py-3 flex items-center justify-between gap-3 ${
                    activeWarningLevel === 1
                      ? 'bg-[#FFF1F2] border-[#FDA4AF] text-[#881337]'
                      : 'bg-[#FFFBEB] border-[#FCD34D] text-[#78350F]'
                  }`}
                >
                  <div className="flex items-center gap-2.5 text-[13.5px] font-semibold">
                    <BellRing className="w-4 h-4 shrink-0" />
                    <span>
                      Cảnh báo còn {activeWarningLevel} phút dùng máy hôm nay — chuẩn bị lưu bài đang làm nhé (sẽ có thêm 60 giây ân hạn trước khi khóa).
                    </span>
                  </div>
                </div>
              )}

            {/* Idle (>5 min inactive) pause indicator */}
            {isIdlePaused && (
              <div
                role="status"
                className="rounded-xl bg-[#EFF6FF] border border-[#BFDBFE] px-4 py-2.5 flex items-center gap-2.5 text-[13px] text-[#1E3A8A]"
              >
                <PauseCircle className="w-4 h-4 text-[#0284C7] shrink-0" />
                <span>
                  <strong className="font-semibold">Đang tạm dừng đồng hồ:</strong>{' '}
                  Máy không có thao tác quá 5 phút nên thời gian không bị trừ.
                </span>
              </div>
            )}

            {/* Anti-clock-tampering notice */}
            {clockTamperCount > 0 && (
              <div
                role="status"
                className="rounded-xl bg-[#FFF1F2] border border-[#FDA4AF] px-4 py-3 flex items-start gap-2.5 text-[13px] text-[#881337]"
              >
                <ShieldAlert className="w-4 h-4 text-[#BE123C] shrink-0 mt-0.5" />
                <span>
                  <strong className="font-semibold">
                    Phát hiện chỉnh đồng hồ hệ thống ({clockTamperCount} lần):
                  </strong>{' '}
                  {status?.lastClockTamperMessage ||
                    'Quota vẫn giữ nguyên theo bộ đếm độc lập và đã gửi cảnh báo tới Phụ huynh.'}
                </span>
              </div>
            )}

            {/* Locked Device Reassurance Banner: OS Emergency Calls Never Blocked */}
            {(status?.serviceStatus === 'locked' ||
              isScheduleLocked ||
              status?.remoteNotice?.type === 'lock_now') && (
              <div
                role="status"
                className="rounded-2xl bg-[#FFF1F2] border border-[#FECDD3] px-4 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              >
                <div className="flex items-start gap-3">
                  <div className="w-9 h-9 rounded-xl bg-[#FFE4E6] text-[#BE123C] flex items-center justify-center shrink-0 mt-0.5">
                    {isScheduleLocked ? (
                      <Calendar className="w-4 h-4" />
                    ) : (
                      <Lock className="w-4 h-4" />
                    )}
                  </div>
                  <div className="space-y-1">
                    <div className="font-display font-bold text-[14.5px] text-[#881337]">
                      {isScheduleLocked
                        ? 'Ngoài khung giờ cho phép trên lịch tuần 7×48 — Cuộc gọi khẩn cấp luôn mở'
                        : isQuotaLocked
                        ? 'Máy đã tạm khóa do hết hạn mức hôm nay — Cuộc gọi khẩn cấp luôn mở'
                        : 'Máy đang tạm khóa — Cuộc gọi khẩn cấp luôn mở'}
                    </div>
                    <p className="text-[13px] text-[#9F1239] leading-relaxed">
                      {isScheduleLocked
                        ? 'Hiện đang nằm ngoài ô 30 phút cho phép do phụ huynh thiết lập. '
                        : isQuotaLocked
                        ? `Con đã dùng hết ${formatDuration(dailyLimitMinutes)} được phép hôm nay nên máy tự khóa đúng hạn. Con có thể bấm “Xin thêm giờ” nếu cần làm nốt bài học. `
                        : ''}
                      {LOCK_EMERGENCY_NOTICE} Khi cần trợ giúp, con vẫn gọi được{' '}
                      <strong className="font-semibold">111</strong> (Bảo vệ trẻ em),{' '}
                      <strong className="font-semibold">113</strong> (Công an),{' '}
                      <strong className="font-semibold">114</strong> (PCCC),{' '}
                      <strong className="font-semibold">115</strong> (Cấp cứu) hoặc{' '}
                      <strong className="font-semibold">112</strong> ngay trên màn hình khóa hệ điều hành.
                    </p>
                  </div>
                </div>
                <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[#ECFDF5] border border-[#A7F3D0] text-[#065F46] text-[12px] font-semibold shrink-0 self-start sm:self-center">
                  <PhoneCall className="w-3.5 h-3.5" />
                  <span>Gọi khẩn cấp OS: Mở</span>
                </span>
              </div>
            )}

            {/* Request Sent Toast */}
            {requestSentToast && (
              <div className="rounded-xl bg-[#ECFDF5] border border-[#A7F3D0] px-4 py-3 flex items-center gap-2.5 text-[13.5px] font-medium text-[#065F46]">
                <CheckCircle2 className="w-4 h-4 shrink-0" />
                <span>{requestSentToast}</span>
              </div>
            )}

            {/* Radial Gauge + Summary Card */}
            {isLoading && !status ? (
              <div className="rounded-2xl bg-[#F8FAFC] border border-[#DCE8EB] p-6 flex items-center gap-4 text-[14px] text-[#475569]">
                <Loader2 className="w-5 h-5 animate-spin text-[#0F766E]" />
                <span>Đang đồng bộ trạng thái từ OGK-Agent Service...</span>
              </div>
            ) : (
              <div className="rounded-2xl bg-gradient-to-br from-[#F8FAFC] to-[#F0FDFA] border border-[#DCE8EB] p-5 sm:p-6 flex flex-col sm:flex-row sm:items-center gap-6 sm:gap-8">
                <div className="relative w-36 h-36 shrink-0 flex items-center justify-center mx-auto sm:mx-0">
                  <svg
                    className="w-36 h-36 -rotate-90"
                    viewBox="0 0 144 144"
                    aria-hidden="true"
                  >
                    <defs>
                      <linearGradient
                        id="childRingGrad"
                        x1="0%"
                        y1="0%"
                        x2="100%"
                        y2="100%"
                      >
                        <stop offset="0%" stopColor="#0F766E" />
                        <stop offset="100%" stopColor="#14B8A6" />
                      </linearGradient>
                    </defs>
                    <circle
                      cx="72"
                      cy="72"
                      r={radius}
                      fill="none"
                      stroke="#E2E8F0"
                      strokeWidth="14"
                    />
                    <circle
                      cx="72"
                      cy="72"
                      r={radius}
                      fill="none"
                      stroke={
                        isQuotaLocked
                          ? '#E11D48'
                          : limitPausedToday
                          ? '#F59E0B'
                          : 'url(#childRingGrad)'
                      }
                      strokeWidth="14"
                      strokeLinecap="round"
                      strokeDasharray={circumference}
                      strokeDashoffset={strokeDashoffset}
                      className="transition-all duration-500"
                    />
                  </svg>
                  <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
                    <span className="font-display text-[28px] font-extrabold text-[#102A43] leading-none tabular-nums">
                      {formatCountdownDisplay()}
                    </span>
                    <span className="text-[11.5px] font-medium text-[#64748B] mt-1">
                      {!status
                        ? 'chưa đồng bộ'
                        : isQuotaLocked
                        ? 'đã hết giờ hôm nay'
                        : limitPausedToday
                        ? 'đang tạm dừng'
                        : 'còn lại hôm nay'}
                    </span>
                  </div>
                </div>

                <div className="space-y-2.5 flex-1">
                  <h3 className="font-display text-lg font-bold text-[#102A43]">
                    Thời gian dùng máy hôm nay
                  </h3>
                  <p className="text-[14px] text-[#475569] leading-relaxed max-w-xl">
                    {!status ? (
                      <span>
                        Chưa có dữ liệu thời lượng do chưa kết nối được với
                        OGK-Agent Service cục bộ.
                      </span>
                    ) : limitPausedToday ? (
                      <>
                        Phụ huynh đã{' '}
                        <strong className="font-semibold text-[#102A43]">
                          tạm dừng giới hạn hôm nay
                        </strong>
                        . Con đã dùng{' '}
                        <strong className="font-semibold text-[#102A43]">
                          {formatDuration(usedMinutesToday)}
                        </strong>
                        .
                      </>
                    ) : (
                      <>
                        Con đã dùng{' '}
                        <strong className="font-semibold text-[#102A43]">
                          {formatDuration(usedMinutesToday)}
                        </strong>{' '}
                        trong tổng{' '}
                        <strong className="font-semibold text-[#102A43]">
                          {formatDuration(dailyLimitMinutes)}
                        </strong>{' '}
                        hôm nay (T2–T6:{' '}
                        <strong className="font-semibold text-[#102A43]">
                          {status.weekdayLimitMinutes ?? dailyLimitMinutes}p
                        </strong>
                        , T7–CN:{' '}
                        <strong className="font-semibold text-[#102A43]">
                          {status.weekendLimitMinutes ?? dailyLimitMinutes}p
                        </strong>
                        ). Hệ thống sẽ tự động khóa đúng hạn khi hết giờ.
                      </>
                    )}
                  </p>

                  {status && (status.activePolicyBullets ?? []).length > 0 && (
                    <div className="flex flex-wrap gap-1.5 pt-0.5">
                      {(status.activePolicyBullets ?? []).map((bullet, idx) => (
                        <span
                          key={`active-policy-${idx}`}
                          className="inline-flex items-center px-2.5 py-0.5 rounded-lg bg-white/90 border border-[#CBD5E1] text-[12px] font-medium text-[#334155]"
                        >
                          • {bullet}
                        </span>
                      ))}
                    </div>
                  )}

                  <div className="flex items-center gap-5 pt-1 text-[13px] text-[#475569]">
                    <span className="inline-flex items-center gap-2">
                      <span className="w-3 h-3 rounded-xs bg-[#0F766E]" />
                      Đã dùng
                    </span>
                    <span className="inline-flex items-center gap-2">
                      <span className="w-3 h-3 rounded-xs bg-[#E2E8F0]" />
                      Còn lại
                    </span>
                  </div>
                </div>
              </div>
            )}

            {/* Synchronized Kid-Friendly Activity Card: Hôm nay em đã dùng gì */}
            {status && (
              <div className="rounded-2xl border border-[#DCE8EB] bg-white p-5 space-y-4 shadow-2xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="font-display font-bold text-[16px] text-[#102A43] flex items-center gap-2">
                      <span aria-hidden="true">📘</span>
                      <span>Hôm nay em đã dùng gì</span>
                    </h3>
                    <p className="text-[12.5px] text-[#64748B] mt-0.5">
                      Số liệu giống hệt trên máy bố mẹ — chỉ lưu tên ứng dụng và tên miền gốc, không chụp màn hình hay xem tin nhắn.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => setActiveModal('child_report')}
                    className="px-3 py-1.5 rounded-xl bg-[#F0FDFA] hover:bg-[#CCFBF1] border border-[#99F6E4] text-[#0F766E] text-[12px] font-semibold cursor-pointer"
                  >
                    Xem toàn bộ biểu đồ tuần →
                  </button>
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
                  <div className="rounded-xl bg-[#F8FAFC] border border-[#E2E8F0] p-3">
                    <div className="text-[11px] font-semibold text-[#64748B]">
                      ⏰ Thời gian hôm nay
                    </div>
                    <div className="font-display font-extrabold text-[17px] text-[#102A43] tabular-nums mt-0.5">
                      {status.reports?.dailyDurationLabel ??
                        formatDuration(usedMinutesToday)}
                    </div>
                  </div>
                  <div className="rounded-xl bg-[#F0FDFA] border border-[#CCFBF1] p-3">
                    <div className="text-[11px] font-semibold text-[#0F766E]">
                      📅 Tổng cả tuần
                    </div>
                    <div className="font-display font-extrabold text-[17px] text-[#0F766E] tabular-nums mt-0.5">
                      {status.reports?.weeklyTotalDuration ?? '0p'}
                    </div>
                  </div>
                  <div className="rounded-xl bg-[#FFF1F2] border border-[#FECDD3] p-3">
                    <div className="text-[11px] font-semibold text-[#BE123C]">
                      🛡️ Đã nhắc / chặn
                    </div>
                    <div className="font-display font-extrabold text-[17px] text-[#BE123C] tabular-nums mt-0.5">
                      {status.reports?.totalBlockedCount ?? 0} lần
                    </div>
                  </div>
                  <div className="rounded-xl bg-[#EFF6FF] border border-[#BFDBFE] p-3">
                    <div className="text-[11px] font-semibold text-[#1D4ED8]">
                      🌐 Trang hay vào
                    </div>
                    <div className="font-display font-extrabold text-[14px] text-[#1E3A8A] truncate mt-1 font-mono-num">
                      {status.reports?.topDomains?.[0]?.domain ?? 'Chưa có'}
                    </div>
                  </div>
                </div>

                {(status.reports?.topWeeklyApps?.length ?? 0) === 0 &&
                (status.reports?.topDomains?.length ?? 0) === 0 ? (
                  <div className="rounded-xl border border-dashed border-[#CBD5E1] bg-[#F8FAFC] px-4 py-4 text-center text-[13px] text-[#64748B]">
                    Chưa có hoạt động nào được ghi nhận (hoặc dữ liệu vừa được làm sạch theo yêu cầu của gia đình).
                  </div>
                ) : (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
                    <div className="rounded-xl border border-[#E2E8F0] bg-[#FAFDFE] p-3.5 space-y-2">
                      <div className="text-[11.5px] font-bold uppercase tracking-wide text-[#475569]">
                        🖥️ Ứng dụng em dùng nhiều nhất
                      </div>
                      {(status.reports?.topWeeklyApps ?? [])
                        .slice(0, 4)
                        .map((app) => (
                          <div
                            key={`today-app-${app.id}`}
                            className="flex items-center justify-between gap-2 text-[13px]"
                          >
                            <span className="flex items-center gap-2 min-w-0 font-medium text-[#102A43] truncate">
                              <AppIconTile type={app.iconType} size="sm" />
                              <span className="truncate">{app.name}</span>
                            </span>
                            <span className="font-bold text-[#0F766E] tabular-nums shrink-0">
                              {app.duration}
                            </span>
                          </div>
                        ))}
                    </div>

                    <div className="rounded-xl border border-[#E2E8F0] bg-[#FAFDFE] p-3.5 space-y-2">
                      <div className="text-[11.5px] font-bold uppercase tracking-wide text-[#475569]">
                        🌍 Trang web em ghé thăm (tên miền gốc)
                      </div>
                      {(status.reports?.topDomains ?? []).length === 0 ? (
                        <div className="text-[12.5px] text-[#64748B] py-2">
                          Chưa ghi nhận truy vấn tên miền.
                        </div>
                      ) : (
                        (status.reports?.topDomains ?? [])
                          .slice(0, 4)
                          .map((dom) => (
                            <div
                              key={`today-dom-${dom.domain}`}
                              className="flex items-center justify-between gap-2 text-[13px]"
                            >
                              <span className="font-mono-num font-medium text-[#102A43] truncate">
                                {dom.domain}
                              </span>
                              <span className="text-[12px] font-semibold text-[#475569] tabular-nums shrink-0">
                                {dom.queryCount} lượt
                                {dom.blockedCount > 0
                                  ? ` · chặn ${dom.blockedCount}`
                                  : ''}
                              </span>
                            </div>
                          ))
                      )}
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* Today's Allowed Categories from API */}
            <div className="space-y-3">
              <h3 className="font-display text-[13px] font-bold tracking-wide text-[#102A43] uppercase">
                Hôm nay con được dùng
              </h3>

              <div className="space-y-2.5">
                {(status?.allowedCategories ?? []).map((item) => {
                  const badgeClass =
                    item.statusTone === 'open'
                      ? 'bg-[#D1FAE5] text-[#065F46]'
                      : item.statusTone === 'warning'
                      ? 'bg-[#FEF3C7] text-[#B45309]'
                      : 'bg-[#E2E8F0] text-[#475569]';

                  return (
                    <div
                      key={item.id}
                      className="flex items-center justify-between gap-3 px-4 py-3.5 rounded-xl border border-[#E2E8F0] bg-white hover:border-[#99F6E4] transition-colors"
                    >
                      <div className="flex items-center gap-3.5 min-w-0">
                        <AppIconTile type={item.iconType} size="sm" />
                        <div className="min-w-0">
                          <div className="font-semibold text-[14.5px] text-[#102A43] truncate">
                            {item.name}
                          </div>
                          <div className="text-[12.5px] text-[#64748B] tabular-nums">
                            {item.subtitle}
                          </div>
                        </div>
                      </div>
                      <span
                        className={`px-3 py-1 rounded-full text-[12px] font-semibold whitespace-nowrap shrink-0 ${badgeClass}`}
                      >
                        {item.statusLabel}
                      </span>
                    </div>
                  );
                })}

                {!status && (
                  <div className="px-4 py-4 rounded-xl border border-dashed border-[#CBD5E1] bg-[#F8FAFC] text-[13.5px] text-[#64748B]">
                    Danh sách quyền sử dụng ứng dụng sẽ hiển thị khi kết nối
                    OGK-Agent Service.
                  </div>
                )}
              </div>
            </div>

            {/* App / Web Block Reasons + Request Unblock */}
            {status && (
              <div className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="font-display text-[13px] font-bold tracking-wide text-[#102A43] uppercase">
                    Lý do app / web đang tạm chặn
                  </h3>
                  <button
                    type="button"
                    onClick={() => openUnblockModal('', 'web')}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[#F0FDFA] hover:bg-[#CCFBF1]/70 border border-[#99F6E4] text-[#0F766E] text-[12.5px] font-semibold transition-colors cursor-pointer"
                  >
                    <span aria-hidden="true">✋</span>
                    <span>Xin mở trang / app khác</span>
                  </button>
                </div>

                {status.blockReasons.length === 0 ? (
                  <div className="rounded-xl border border-dashed border-[#CBD5E1] bg-[#F8FAFC] px-4 py-3.5 text-[13px] text-[#64748B]">
                    Hiện không có ứng dụng hay danh mục web nào đang bị chặn. Nếu có trang bị chặn nhầm, con có thể bấm “Xin mở trang / app khác” để gửi lý do cho bố mẹ.
                  </div>
                ) : (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    {status.blockReasons.map((item, idx) => (
                      <div
                        key={`${item.kind}-${item.targetName}-${idx}`}
                        className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-4 flex flex-col justify-between gap-3"
                      >
                        <div className="flex items-start gap-3">
                          <div
                            className={`w-8 h-8 rounded-lg flex items-center justify-center shrink-0 mt-0.5 ${
                              item.kind === 'web'
                                ? 'bg-[#FFE4E6] text-[#BE123C]'
                                : 'bg-[#EEF2FF] text-[#4338CA]'
                            }`}
                          >
                            <ShieldAlert className="w-4 h-4" />
                          </div>
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="font-semibold text-[13.5px] text-[#102A43]">
                                {item.targetName}
                              </span>
                              <span className="text-[12px] font-normal text-[#64748B]">
                                ({item.kind === 'web' ? 'Web' : 'Ứng dụng'})
                              </span>
                              {item.durationLabel && (
                                <span className="inline-flex items-center px-2 py-0.5 rounded-md bg-[#FEF3C7] text-[#92400E] text-[11px] font-semibold">
                                  ⏱ {item.durationLabel}
                                </span>
                              )}
                            </div>
                            <p className="text-[12.5px] text-[#334155] mt-1 leading-snug">
                              <strong className="font-semibold text-[#102A43]">
                                Lý do:
                              </strong>{' '}
                              {item.reason}
                            </p>
                            {item.unlockHint && (
                              <p className="text-[11.5px] text-[#64748B] mt-1 leading-snug">
                                {item.unlockHint}
                              </p>
                            )}
                          </div>
                        </div>
                        <div className="flex justify-end pt-1 border-t border-[#E2E8F0]/80">
                          <button
                            type="button"
                            onClick={() => openUnblockModal(item.targetName, item.kind)}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white hover:bg-[#F0FDFA] border border-[#CBD5E1] hover:border-[#0F766E] text-[#0F766E] text-[12.5px] font-semibold transition-colors cursor-pointer"
                          >
                            <span aria-hidden="true">✋</span>
                            <span>Xin bố mẹ mở</span>
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}

                <div className="rounded-xl bg-[#ECFDF5] border border-[#A7F3D0] px-4 py-2.5 flex items-start gap-2.5 text-[12.5px] text-[#065F46]">
                  <PhoneCall className="w-4 h-4 text-[#059669] shrink-0 mt-0.5" />
                  <span>
                    <strong className="font-semibold">Luôn được truy cập:</strong>{' '}
                    Cổng thông tin trường học (*.edu.vn), Tổng đài quốc gia bảo vệ trẻ em{' '}
                    <strong className="font-semibold">111</strong>, dịch vụ cứu hộ khẩn cấp (112, 113, 114, 115) và cuộc gọi khẩn cấp của hệ điều hành không bao giờ bị chặn.
                  </span>
                </div>
              </div>
            )}

            {/* Independent Per-Category Budgets */}
            {status && (status.categoryBudgets ?? []).length > 0 && (
              <div className="space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="font-display text-[13px] font-bold tracking-wide text-[#102A43] uppercase">
                    Ngân sách theo nhóm ứng dụng (độc lập)
                  </h3>
                  {status.activeCategory && (
                    <span className="text-[12px] font-semibold text-[#0F766E]">
                      Đang dùng nhóm: {status.activeCategory}
                    </span>
                  )}
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
                  {(status.categoryBudgets ?? []).map((b) => {
                    const isActive = status.activeCategory === b.category;
                    return (
                      <div
                        key={`child-budget-${b.category}`}
                        className={`rounded-xl border p-3 space-y-1 ${
                          b.locked
                            ? 'border-[#FDA4AF] bg-[#FFF1F2]'
                            : isActive
                            ? 'border-[#0F766E] bg-[#F0FDFA]'
                            : 'border-[#E2E8F0] bg-white'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-1.5">
                          <span className="font-semibold text-[13.5px] text-[#102A43]">
                            {b.category}
                          </span>
                          {b.locked ? (
                            <span className="text-[11px] font-bold text-[#BE123C]">
                              Đã khóa
                            </span>
                          ) : b.dailyLimitMinutes === null ? (
                            <span className="text-[11px] font-bold text-[#059669]">
                              Không giới hạn
                            </span>
                          ) : (
                            <span className="text-[11px] font-semibold text-[#475569] tabular-nums">
                              {b.usedMinutesToday}/{b.dailyLimitMinutes}p
                            </span>
                          )}
                        </div>
                        <div className="text-[11.5px] text-[#64748B] tabular-nums">
                          {b.dailyLimitMinutes === null
                            ? `Đã học ${b.usedMinutesToday}p (${b.usedSecondsToday}s)`
                            : `Còn ${Math.max(
                                0,
                                b.dailyLimitMinutes - b.usedMinutesToday
                              )}p · ${b.usedSecondsToday}s`}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {/* Task Rewards Section */}
            {status && (status.tasks ?? []).length > 0 && (
              <div className="space-y-2.5">
                <h3 className="font-display text-[13px] font-bold tracking-wide text-[#102A43] uppercase flex items-center gap-1.5">
                  <Award className="w-4 h-4 text-[#D97706]" />
                  <span>Nhiệm vụ nhận thưởng giờ từ bố mẹ</span>
                </h3>
                <div className="space-y-2.5">
                  {(status.tasks ?? []).map((task) => {
                    const canSubmit =
                      task.status === 'assigned' || task.status === 'rejected';
                    return (
                      <div
                        key={`child-task-${task.id}`}
                        className="rounded-xl border border-[#E2E8F0] bg-[#FAFDFE] p-4 space-y-2.5"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-display font-bold text-[14.5px] text-[#102A43]">
                              {task.title}
                            </span>
                            <span className="px-2 py-0.5 rounded-md bg-[#FEF3C7] text-[#B45309] text-[11.5px] font-bold tabular-nums">
                              +{task.rewardMinutes} phút thưởng
                            </span>
                          </div>
                          <span
                            className={`px-2.5 py-0.5 rounded-full text-[11px] font-bold ${
                              task.status === 'approved'
                                ? 'bg-[#D1FAE5] text-[#065F46]'
                                : task.status === 'submitted'
                                ? 'bg-[#FEF3C7] text-[#B45309]'
                                : task.status === 'rejected'
                                ? 'bg-[#FFE4E6] text-[#BE123C]'
                                : 'bg-[#E2E8F0] text-[#475569]'
                            }`}
                          >
                            {task.status === 'approved'
                              ? `Đã thưởng +${task.rewardMinutes}p`
                              : task.status === 'submitted'
                              ? 'Đã báo xong · Chờ bố mẹ duyệt'
                              : task.status === 'rejected'
                              ? 'Bố mẹ nhắc làm thêm'
                              : 'Chưa hoàn thành'}
                          </span>
                        </div>
                        {task.description && (
                          <p className="text-[12.5px] text-[#475569]">
                            {task.description}
                          </p>
                        )}
                        {canSubmit && (
                          <div className="flex flex-col sm:flex-row gap-2 pt-0.5">
                            <input
                              type="text"
                              maxLength={200}
                              value={taskNoteInputs[task.id] ?? ''}
                              onChange={(e) =>
                                setTaskNoteInputs((prev) => ({
                                  ...prev,
                                  [task.id]: e.target.value,
                                }))
                              }
                              placeholder="Lời nhắn cho bố mẹ (VD: Con đã làm xong trang 12 ạ)..."
                              className="flex-1 rounded-xl border border-[#CBD5E1] bg-white px-3 py-1.5 text-[13px] text-[#102A43] focus:outline-none focus:border-[#0F766E]"
                            />
                            <button
                              type="button"
                              disabled={completingTaskId === task.id}
                              onClick={() => handleCompleteTask(task.id)}
                              className="inline-flex items-center justify-center gap-1.5 px-3.5 py-1.5 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[12.5px] font-semibold cursor-pointer shrink-0 disabled:opacity-60"
                            >
                              {completingTaskId === task.id ? (
                                <Loader2 className="w-3.5 h-3.5 animate-spin" />
                              ) : (
                                <CheckCircle2 className="w-3.5 h-3.5" />
                              )}
                              <span>
                                Báo đã hoàn thành (+{task.rewardMinutes}p)
                              </span>
                            </button>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {/* Child Primary Actions */}
            <div className="flex flex-wrap items-center gap-3 pt-1">
              <button
                type="button"
                onClick={openRequestModal}
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[14px] font-semibold transition-colors cursor-pointer shadow-xs"
              >
                <span aria-hidden="true">✋</span>
                <span>Xin thêm giờ</span>
              </button>
              <button
                type="button"
                onClick={() => setActiveModal('child_report')}
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-white hover:bg-[#F8FAFC] border border-[#CBD5E1] text-[#102A43] text-[14px] font-semibold transition-colors cursor-pointer"
              >
                <span aria-hidden="true">📊</span>
                <span>Báo cáo của con</span>
              </button>
              <button
                type="button"
                onClick={() => setActiveModal('change_log')}
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-white hover:bg-[#F8FAFC] border border-[#CBD5E1] text-[#102A43] text-[14px] font-semibold transition-colors cursor-pointer"
              >
                <span aria-hidden="true">📜</span>
                <span>Nhật ký thay đổi</span>
                {status?.consentPending && (
                  <span className="w-2 h-2 rounded-full bg-[#F59E0B]" />
                )}
              </button>
            </div>

            {/* Collapsible Demo Verification Drawer — CHỈ hiện khi agent chạy OGK_DEMO_MODE=true.
                Trên máy thật của trẻ, khung này bị ẩn và endpoint /agent/demo/simulate trả 403,
                để trẻ không thể tự bấm đặt lại số phút còn lại. */}
            {status?.demoMode && (
              <div className="rounded-xl border border-[#DCE8EB] bg-[#F8FAFC] overflow-hidden">
                <button
                  type="button"
                  onClick={() => setDemoDrawerOpen((v) => !v)}
                  className="w-full px-4 py-2.5 flex items-center justify-between text-[12.5px] font-semibold text-[#475569] hover:text-[#102A43] cursor-pointer"
                >
                  <span className="inline-flex items-center gap-2">
                    <Sliders className="w-3.5 h-3.5 text-[#0F766E]" />
                    <span>
                      Mô phỏng nhanh kịch bản kiểm thử (Cảnh báo 10/5/1p · Ân hạn 60s · Lùi đồng hồ -3h · Idle &gt;5p · Ngân sách nhóm)
                    </span>
                  </span>
                  {demoDrawerOpen ? (
                    <ChevronUp className="w-4 h-4" />
                  ) : (
                    <ChevronDown className="w-4 h-4" />
                  )}
                </button>
                {demoDrawerOpen && (
                  <div className="px-4 pb-4 pt-2 border-t border-[#E2E8F0] space-y-2.5 bg-white">
                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        disabled={demoBusy}
                        onClick={() =>
                          runDemoAction(
                            'set_remaining_seconds',
                            { value: 600 },
                            'Đã đặt còn 10 phút — kích hoạt cảnh báo mốc 10 phút.'
                          )
                        }
                        className="px-2.5 py-1.5 rounded-lg border border-[#CBD5E1] bg-[#FFFBEB] hover:bg-[#FEF3C7] text-[12px] font-semibold text-[#92400E] cursor-pointer"
                      >
                        Còn 10p
                      </button>
                      <button
                        type="button"
                        disabled={demoBusy}
                        onClick={() =>
                          runDemoAction(
                            'set_remaining_seconds',
                            { value: 300 },
                            'Đã đặt còn 5 phút — kích hoạt cảnh báo mốc 5 phút.'
                          )
                        }
                        className="px-2.5 py-1.5 rounded-lg border border-[#CBD5E1] bg-[#FFFBEB] hover:bg-[#FEF3C7] text-[12px] font-semibold text-[#92400E] cursor-pointer"
                      >
                        Còn 5p
                      </button>
                      <button
                        type="button"
                        disabled={demoBusy}
                        onClick={() =>
                          runDemoAction(
                            'set_remaining_seconds',
                            { value: 60 },
                            'Đã đặt còn 1 phút — kích hoạt cảnh báo mốc 1 phút.'
                          )
                        }
                        className="px-2.5 py-1.5 rounded-lg border border-[#FDA4AF] bg-[#FFF1F2] hover:bg-[#FFE4E6] text-[12px] font-semibold text-[#BE123C] cursor-pointer"
                      >
                        Còn 1p
                      </button>
                      <button
                        type="button"
                        disabled={demoBusy}
                        onClick={() =>
                          runDemoAction(
                            'trigger_grace',
                            undefined,
                            'Đã kích hoạt 60 giây ân hạn lưu bài!'
                          )
                        }
                        className="px-2.5 py-1.5 rounded-lg border border-[#F59E0B] bg-[#FEF3C7] text-[12px] font-semibold text-[#78350F] cursor-pointer"
                      >
                        Kích hoạt 60s ân hạn
                      </button>
                      <button
                        type="button"
                        disabled={demoBusy}
                        onClick={() =>
                          runDemoAction(
                            'fast_forward_grace',
                            undefined,
                            'Đã tua hết 60s ân hạn — máy khóa cứng.'
                          )
                        }
                        className="px-2.5 py-1.5 rounded-lg border border-[#E11D48] bg-[#FFE4E6] text-[12px] font-semibold text-[#9F1239] cursor-pointer"
                      >
                        Hết 60s ân hạn (Khóa)
                      </button>
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        disabled={demoBusy}
                        onClick={() =>
                          runDemoAction(
                            'clock_jump',
                            { value: -10800 },
                            'Đã giả lập lùi đồng hồ -3 giờ: quota giữ nguyên và đã ghi nhận sự kiện chống gian lận.'
                          )
                        }
                        className="px-2.5 py-1.5 rounded-lg border border-[#FDA4AF] bg-[#FFF1F2] text-[12px] font-semibold text-[#881337] cursor-pointer"
                      >
                        Lùi đồng hồ -3 giờ
                      </button>
                      <button
                        type="button"
                        disabled={demoBusy}
                        onClick={() =>
                          runDemoAction(
                            'set_idle_seconds',
                            { value: isIdlePaused ? 0 : 360 },
                            isIdlePaused
                              ? 'Đã khôi phục thao tác người dùng (0s idle).'
                              : 'Đã đặt không thao tác 6 phút (360s) — tạm dừng đếm quota.'
                          )
                        }
                        className="px-2.5 py-1.5 rounded-lg border border-[#BFDBFE] bg-[#EFF6FF] text-[12px] font-semibold text-[#1E3A8A] cursor-pointer"
                      >
                        {isIdlePaused
                          ? 'Có thao tác lại (0s)'
                          : 'Không thao tác >5p (360s)'}
                      </button>
                      <button
                        type="button"
                        disabled={demoBusy}
                        onClick={() =>
                          runDemoAction(
                            'set_active_category',
                            { category: 'Học tập' },
                            'Đã chuyển nhóm đang dùng sang Học tập.'
                          )
                        }
                        className="px-2.5 py-1.5 rounded-lg border border-[#A7F3D0] bg-[#ECFDF5] text-[12px] font-semibold text-[#065F46] cursor-pointer"
                      >
                        Dùng: Học tập
                      </button>
                      <button
                        type="button"
                        disabled={demoBusy}
                        onClick={() =>
                          runDemoAction(
                            'set_active_category',
                            { category: 'Game' },
                            'Đã chuyển nhóm đang dùng sang Game.'
                          )
                        }
                        className="px-2.5 py-1.5 rounded-lg border border-[#CBD5E1] bg-[#F8FAFC] text-[12px] font-semibold text-[#102A43] cursor-pointer"
                      >
                        Dùng: Game
                      </button>
                      <button
                        type="button"
                        disabled={demoBusy}
                        onClick={() =>
                          runDemoAction(
                            'advance_category_seconds',
                            {
                              value: 300,
                              category: status.activeCategory || 'Game',
                            },
                            `Đã cộng +5 phút cho bộ đếm nhóm ${
                              status.activeCategory || 'Game'
                            }.`
                          )
                        }
                        className="px-2.5 py-1.5 rounded-lg border border-[#CBD5E1] bg-white text-[12px] font-semibold text-[#0F766E] cursor-pointer"
                      >
                        +5p nhóm hiện tại
                      </button>
                      <button
                        type="button"
                        disabled={demoBusy}
                        onClick={() =>
                          runDemoAction(
                            'simulate_renamed_process',
                            undefined,
                            'Đã bắt tiến trình đổi tên notepad.exe → game.exe nhờ mã băm SHA-256, đóng tiến trình và hiển thị giải thích!'
                          )
                        }
                        className="px-2.5 py-1.5 rounded-lg border border-[#C7D2FE] bg-[#EEF2FF] hover:bg-[#E0E7FF] text-[12px] font-semibold text-[#3730A3] cursor-pointer"
                      >
                        Test đổi tên notepad.exe → game.exe (SHA-256 + Popup)
                      </button>
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Modal 1: Phần mềm này làm gì? */}
      {activeModal === 'what_is_this' && (
        <ModalWrapper
          title="Phần mềm này làm gì?"
          onClose={() => setActiveModal(null)}
        >
          <div className="space-y-4 text-[14px] text-[#334155] leading-relaxed">
            <p>
              Chào con!{' '}
              <strong>Người Bạn Đồng Hành</strong> giúp con và bố mẹ cùng thỏa
              thuận thời gian dùng máy tính hợp lý để giữ sức khỏe và tập trung
              học tập.
            </p>
            <div className="rounded-xl bg-[#F0FDFA] border border-[#99F6E4] p-4 space-y-2">
              <div className="font-bold text-[#0F766E]">✓ Phần mềm CÓ làm:</div>
              <ul className="list-disc pl-5 space-y-1 text-[#115E59]">
                <li>Hiển thị công khai thời gian con đã dùng trong ngày.</li>
                <li>Nhắc trước 10 phút khi sắp hết giờ để con kịp lưu bài.</li>
                <li>Cho phép con gửi lời xin thêm giờ kèm lý do tới bố mẹ.</li>
                <li>
                  Luôn giữ mở cổng thông tin trường học, Tổng đài trẻ em 111, dịch vụ cứu hộ khẩn cấp và cuộc gọi khẩn cấp của hệ điều hành ngay cả khi khóa máy.
                </li>
              </ul>
            </div>
            <div className="rounded-xl bg-[#FFF1F2] border border-[#FECDD3] p-4 space-y-2">
              <div className="font-bold text-[#BE123C]">
                ✕ Phần mềm KHÔNG làm:
              </div>
              <ul className="list-disc pl-5 space-y-1 text-[#881337]">
                <li>Không chụp lén màn hình hay ghi âm, bật webcam.</li>
                <li>Không đọc tin nhắn riêng tư hay lưu lịch sử từng trang web.</li>
                <li>Không bao giờ chặn cuộc gọi khẩn cấp của hệ điều hành hay đường dây 111.</li>
              </ul>
            </div>
            <div className="text-right pt-1">
              <button
                type="button"
                onClick={() => setActiveModal(null)}
                className="px-4 py-2 rounded-xl bg-[#0F766E] text-white font-semibold text-[13.5px] cursor-pointer"
              >
                Con đã hiểu
              </button>
            </div>
          </div>
        </ModalWrapper>
      )}

      {/* Modal 2: Xin thêm giờ (wired to 127.0.0.1 + X-OGK-Local-Token) */}
      {activeModal === 'request_time' && (
        <ModalWrapper
          title="Xin thêm giờ dùng máy"
          onClose={() => {
            if (submitState !== 'submitting') setActiveModal(null);
          }}
        >
          <form onSubmit={handleSendExtraTime} className="space-y-4">
            <div>
              <label className="block text-[13px] font-semibold text-[#102A43] mb-2">
                Con muốn xin thêm bao nhiêu phút?
              </label>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                {[15, 20, 30].map((mins) => (
                  <button
                    key={mins}
                    type="button"
                    disabled={submitState === 'submitting'}
                    onClick={() => {
                      setIsCustomMinutes(false);
                      setSelectedMinutes(mins);
                      if (submitState === 'error') {
                        setSubmitState('idle');
                        setSubmitMessage(null);
                      }
                    }}
                    className={`py-2 px-2.5 rounded-xl border text-[13px] font-semibold cursor-pointer transition-colors disabled:opacity-60 ${
                      !isCustomMinutes && selectedMinutes === mins
                        ? 'bg-[#F0FDFA] border-[#0F766E] text-[#0F766E]'
                        : 'bg-white border-[#CBD5E1] text-[#475569] hover:bg-[#F8FAFC]'
                    }`}
                  >
                    +{mins} phút
                  </button>
                ))}
                <button
                  type="button"
                  disabled={submitState === 'submitting'}
                  onClick={() => {
                    setIsCustomMinutes(true);
                    if (submitState === 'error') {
                      setSubmitState('idle');
                      setSubmitMessage(null);
                    }
                  }}
                  className={`py-2 px-2.5 rounded-xl border text-[13px] font-semibold cursor-pointer transition-colors disabled:opacity-60 ${
                    isCustomMinutes
                      ? 'bg-[#F0FDFA] border-[#0F766E] text-[#0F766E]'
                      : 'bg-white border-[#CBD5E1] text-[#475569] hover:bg-[#F8FAFC]'
                  }`}
                >
                  Tùy chỉnh
                </button>
              </div>

              {isCustomMinutes && (
                <div className="mt-2.5 rounded-xl bg-[#F8FAFC] border border-[#DCE8EB] p-3 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <label
                      htmlFor="custom-extra-minutes-input"
                      className="text-[12.5px] font-semibold text-[#102A43]"
                    >
                      Số phút muốn xin:
                    </label>
                    <div className="flex items-center gap-2">
                      <input
                        id="custom-extra-minutes-input"
                        type="number"
                        min={1}
                        max={240}
                        step={1}
                        disabled={submitState === 'submitting'}
                        value={customMinutesInput}
                        onChange={(e) => {
                          setCustomMinutesInput(e.target.value);
                          if (submitState === 'error') {
                            setSubmitState('idle');
                            setSubmitMessage(null);
                          }
                        }}
                        className="w-24 rounded-lg border border-[#CBD5E1] bg-white px-3 py-1.5 text-[14px] font-bold text-[#102A43] tabular-nums focus:outline-none focus:border-[#0F766E] disabled:bg-[#F1F5F9]"
                      />
                      <span className="text-[13px] font-medium text-[#475569]">
                        phút
                      </span>
                      {isCustomMinutesValid && parsedCustomMinutes >= 60 && (
                        <span className="text-[12px] font-semibold text-[#0F766E]">
                          ({formatDuration(parsedCustomMinutes)})
                        </span>
                      )}
                    </div>
                  </div>
                  <p className="text-[11.5px] text-[#64748B]">
                    Nhập từ 1 đến 240 phút (tối đa 4 giờ). Yêu cầu sẽ gửi kèm số phút này để bố mẹ duyệt.
                  </p>
                </div>
              )}
            </div>

            <div>
              <label
                htmlFor="reason-input"
                className="block text-[13px] font-semibold text-[#102A43] mb-1.5"
              >
                Lý do gửi bố mẹ:
              </label>
              <textarea
                id="reason-input"
                rows={3}
                disabled={submitState === 'submitting'}
                value={requestReason}
                onChange={(e) => setRequestReason(e.target.value)}
                className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2.5 text-[14px] text-[#102A43] focus:outline-none focus:border-[#0F766E] disabled:bg-[#F8FAFC]"
                placeholder="Ví dụ: Con cần làm nốt bài thuyết trình..."
              />
            </div>

            {submitState === 'success' && submitMessage && (
              <div className="rounded-xl bg-[#ECFDF5] border border-[#A7F3D0] px-3.5 py-2.5 flex items-center gap-2 text-[13px] font-medium text-[#065F46]">
                <CheckCircle2 className="w-4 h-4 shrink-0" />
                <span>{submitMessage}</span>
              </div>
            )}

            {submitState === 'error' && submitMessage && (
              <div className="rounded-xl bg-[#FFF1F2] border border-[#FECDD3] px-3.5 py-2.5 flex items-start gap-2 text-[13px] font-medium text-[#BE123C]">
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{submitMessage}</span>
              </div>
            )}

            <div className="flex justify-end gap-2.5 pt-1">
              <button
                type="button"
                disabled={submitState === 'submitting'}
                onClick={() => setActiveModal(null)}
                className="px-4 py-2 rounded-xl border border-[#CBD5E1] text-[13.5px] font-semibold text-[#475569] cursor-pointer disabled:opacity-60"
              >
                Hủy
              </button>
              <button
                type="submit"
                disabled={
                  submitState === 'submitting' ||
                  !requestReason.trim() ||
                  (isCustomMinutes && !isCustomMinutesValid)
                }
                className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[13.5px] font-semibold cursor-pointer disabled:opacity-60"
              >
                {submitState === 'submitting' && (
                  <Loader2 className="w-4 h-4 animate-spin" />
                )}
                <span>
                  {submitState === 'submitting'
                    ? 'Đang gửi...'
                    : `Gửi yêu cầu${
                        isCustomMinutes && !isCustomMinutesValid
                          ? ''
                          : ` (+${effectiveExtraMinutes} phút)`
                      }`}
                </span>
              </button>
            </div>
          </form>
        </ModalWrapper>
      )}

      {/* Modal 3: Báo cáo của con (đồng bộ chính xác với báo cáo Phụ huynh) */}
      {activeModal === 'child_report' && (
        <ModalWrapper
          title={`Báo cáo của ${status?.childName || 'con'}`}
          onClose={() => setActiveModal(null)}
        >
          {!status ? (
            <div className="rounded-xl border border-dashed border-[#CBD5E1] bg-[#F8FAFC] p-5 text-center text-[13.5px] text-[#64748B]">
              Chưa có dữ liệu báo cáo. Hãy kết nối OGK-Agent trên máy của trẻ (hoặc bật chế độ Mock) để xem báo cáo sử dụng.
            </div>
          ) : (() => {
            const syncedReports = status.reports ?? {
              weeklyTotalDuration: '0p',
              topWeeklyApps: [],
              categoryDistribution: [],
            };
            const syncedWeekly = status.weeklyUsage ?? [];
            const maxWeeklyMinutes = Math.max(
              160,
              ...syncedWeekly.map((d) => d.minutes)
            );
            const colors = ['#0D9488', '#0284C7', '#F59E0B', '#6366F1'];

            return (
              <div className="space-y-4 max-h-[75vh] overflow-y-auto pr-1">
                <p className="text-[13px] text-[#475569]">
                  Đây là số liệu đồng bộ giống hệt báo cáo bố mẹ xem — không có ảnh chụp màn hình hay thông tin bí mật nào khác.
                </p>

                <div className="grid grid-cols-3 gap-2.5 text-center">
                  <div className="rounded-xl bg-[#F8FAFC] border border-[#E2E8F0] p-2.5">
                    <div className="text-[11px] text-[#64748B]">Hôm nay</div>
                    <div className="font-display font-bold text-[15px] text-[#102A43] tabular-nums">
                      {formatDuration(usedMinutesToday)}
                    </div>
                  </div>
                  <div className="rounded-xl bg-[#F0FDFA] border border-[#CCFBF1] p-2.5">
                    <div className="text-[11px] text-[#0F766E]">Còn lại</div>
                    <div className="font-display font-bold text-[15px] text-[#0F766E] tabular-nums">
                      {limitPausedToday ? 'Mở' : `${remainingMinutes}p`}
                    </div>
                  </div>
                  <div className="rounded-xl bg-[#F8FAFC] border border-[#E2E8F0] p-2.5">
                    <div className="text-[11px] text-[#64748B]">Tổng tuần</div>
                    <div className="font-display font-bold text-[15px] text-[#102A43] tabular-nums">
                      {syncedReports.weeklyTotalDuration}
                    </div>
                  </div>
                </div>

                {/* Synchronized Weekly Chart T2-CN */}
                <div className="rounded-xl border border-[#E2E8F0] bg-[#FAFDFE] p-3.5">
                  <div className="flex items-center justify-between mb-2">
                    <span className="text-[12px] font-bold uppercase tracking-wide text-[#102A43]">
                      Thời gian dùng máy trong tuần (T2–CN)
                    </span>
                    <span className="text-[11px] text-[#64748B]">
                      Giới hạn: {formatDuration(dailyLimitMinutes)}/ngày
                    </span>
                  </div>
                  {syncedWeekly.length === 0 ? (
                    <div className="text-[12.5px] text-[#64748B] py-3 text-center">
                      Chưa có dữ liệu theo ngày trong tuần.
                    </div>
                  ) : (
                    <div className="h-32 flex items-end justify-between gap-2 pt-4">
                      {syncedWeekly.map((item) => {
                        const heightPct = Math.max(
                          6,
                          Math.round((item.minutes / maxWeeklyMinutes) * 100)
                        );
                        return (
                          <div
                            key={item.day}
                            className="flex-1 flex flex-col items-center h-full justify-end gap-1"
                          >
                            <span className="text-[10.5px] font-semibold text-[#475569] tabular-nums">
                              {item.minutes}p
                            </span>
                            <div className="w-full max-w-[26px] flex-1 flex items-end">
                              <div
                                className={`w-full rounded-t-lg ${
                                  item.overLimit
                                    ? 'bg-gradient-to-b from-[#FBBF24] to-[#D97706]'
                                    : 'bg-gradient-to-b from-[#14B8A6] to-[#0F766E]'
                                }`}
                                style={{ height: `${heightPct}%` }}
                              />
                            </div>
                            <span className="text-[11px] font-semibold text-[#64748B]">
                              {item.day}
                            </span>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>

                {/* Synchronized Top Weekly Apps */}
                <div className="space-y-2">
                  <div className="text-[12px] font-bold uppercase tracking-wide text-[#102A43]">
                    Top ứng dụng tuần này
                  </div>
                  {syncedReports.topWeeklyApps.length === 0 ? (
                    <div className="rounded-xl border border-dashed border-[#CBD5E1] bg-[#F8FAFC] p-3.5 text-center text-[12.5px] text-[#64748B]">
                      Chưa ghi nhận thời lượng sử dụng ứng dụng trong tuần này.
                    </div>
                  ) : (
                    syncedReports.topWeeklyApps.map((app) => (
                      <div
                        key={app.id}
                        className="flex items-center justify-between p-3 rounded-xl border border-[#E2E8F0]"
                      >
                        <div className="flex items-center gap-3 min-w-0">
                          <AppIconTile type={app.iconType} size="sm" />
                          <div className="min-w-0">
                            <div className="font-semibold text-[13.5px] text-[#102A43] truncate">
                              {app.name}
                            </div>
                            <div className="text-[12px] text-[#64748B]">
                              {app.category}
                            </div>
                          </div>
                        </div>
                        <span className="font-display font-bold text-[13.5px] text-[#102A43] tabular-nums shrink-0">
                          {app.duration}
                        </span>
                      </div>
                    ))
                  )}
                </div>

                {/* Synchronized Top 10 SLDs & Blocked Summary */}
                <div className="space-y-2 pt-1">
                  <div className="flex items-center justify-between">
                    <span className="text-[12px] font-bold uppercase tracking-wide text-[#102A43]">
                      Top tên miền gốc (không lưu URL đầy đủ)
                    </span>
                    <span className="text-[11.5px] font-semibold text-[#BE123C] tabular-nums">
                      Đã chặn: {syncedReports.totalBlockedCount ?? 0} lần
                    </span>
                  </div>
                  {(syncedReports.topDomains ?? []).length === 0 ? (
                    <div className="rounded-xl border border-dashed border-[#CBD5E1] bg-[#F8FAFC] p-3.5 text-center text-[12.5px] text-[#64748B]">
                      Chưa ghi nhận truy vấn tên miền nào.
                    </div>
                  ) : (
                    <div className="divide-y divide-[#EEF3F6] border border-[#E2E8F0] rounded-xl overflow-hidden">
                      {(syncedReports.topDomains ?? []).slice(0, 10).map((dom) => (
                        <div
                          key={`modal-dom-${dom.domain}`}
                          className="px-3 py-2 flex items-center justify-between gap-2 text-[12.5px] bg-white"
                        >
                          <div className="min-w-0">
                            <span className="font-mono-num font-semibold text-[#102A43]">
                              {dom.domain}
                            </span>
                            <span className="text-[#64748B] ml-2 text-[11.5px]">
                              {dom.category}
                            </span>
                          </div>
                          <span className="tabular-nums font-semibold text-[#0F766E] shrink-0">
                            {dom.queryCount} lượt
                            {dom.blockedCount > 0 ? ` (chặn ${dom.blockedCount})` : ''}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* Synchronized Category Distribution */}
                <div className="space-y-2 pt-1">
                  <div className="text-[12px] font-bold uppercase tracking-wide text-[#102A43]">
                    Phân bổ theo nhóm
                  </div>
                  {syncedReports.categoryDistribution.length === 0 ? (
                    <div className="rounded-xl border border-dashed border-[#CBD5E1] bg-[#F8FAFC] p-3.5 text-center text-[12.5px] text-[#64748B]">
                      Chưa có dữ liệu phân bổ theo nhóm.
                    </div>
                  ) : (
                    syncedReports.categoryDistribution.map((g, idx) => (
                      <div
                        key={g.name}
                        className="flex items-center gap-3 text-[13px]"
                      >
                        <span className="w-24 text-[#475569] truncate">
                          {g.name}
                        </span>
                        <div className="flex-1 h-2 rounded-full bg-[#E2E8F0] overflow-hidden">
                          <div
                            className="h-full rounded-full"
                            style={{
                              width: `${g.percent}%`,
                              backgroundColor:
                                g.color || colors[idx % colors.length],
                            }}
                          />
                        </div>
                        <span className="w-10 text-right font-semibold tabular-nums">
                          {g.percent}%
                        </span>
                      </div>
                    ))
                  )}
                </div>
              </div>
            );
          })()}
        </ModalWrapper>
      )}

      {/* Modal 3b: Nhật ký thay đổi hồ sơ & chế độ */}
      {activeModal === 'change_log' && (
        <ModalWrapper
          title="Nhật ký thay đổi hồ sơ & chế độ"
          onClose={() => setActiveModal(null)}
        >
          <div className="space-y-4 max-h-[75vh] overflow-y-auto pr-1">
            {status?.consentPending ? (
              <div className="rounded-xl bg-[#FFFBEB] border border-[#FCD34D] p-3.5 space-y-2.5">
                <div className="text-[13px] font-bold text-[#78350F]">
                  Có cập nhật mới từ bố mẹ đang chờ con đồng thuận một lần
                </div>
                {status.consentChangeSummary && (
                  <p className="text-[12.5px] text-[#92400E]">
                    {status.consentChangeSummary}
                  </p>
                )}
                <button
                  type="button"
                  disabled={consentSubmitting}
                  onClick={handleAcknowledgeConsent}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[13px] font-semibold transition-colors cursor-pointer disabled:opacity-60"
                >
                  {consentSubmitting ? (
                    <Loader2 className="w-4 h-4 animate-spin" />
                  ) : (
                    <CheckCircle2 className="w-4 h-4" />
                  )}
                  <span>Con đồng thuận &amp; đã hiểu</span>
                </button>
              </div>
            ) : (
              <div className="rounded-xl bg-[#ECFDF5] border border-[#A7F3D0] px-3.5 py-2.5 flex items-center gap-2 text-[12.5px] font-medium text-[#065F46]">
                <CheckCircle2 className="w-4 h-4 shrink-0" />
                <span>
                  Con đã đồng thuận vào{' '}
                  <strong>
                    {status?.consentAcknowledgedAt ||
                      status?.consentDate ||
                      'ngày ghép đôi'}
                  </strong>
                  . Mọi thay đổi đều hiển thị công khai tại đây.
                </span>
              </div>
            )}

            {(status?.auditLogs ?? []).length === 0 ? (
              <div className="rounded-xl border border-dashed border-[#CBD5E1] bg-[#F8FAFC] p-5 text-center text-[13px] text-[#64748B]">
                Chưa có bản ghi thay đổi nào.
              </div>
            ) : (
              <div className="divide-y divide-[#EEF3F6] border border-[#E2E8F0] rounded-xl overflow-hidden">
                {(status?.auditLogs ?? []).slice(0, 30).map((entry) => {
                  const isChildActor = entry.actor === 'child';
                  const isConsentAction =
                    entry.action === 'child_consent_acknowledged';
                  const entryNote =
                    typeof entry.details?.note === 'string' &&
                    entry.details.note.trim()
                      ? entry.details.note.trim()
                      : null;
                  return (
                    <div
                      key={entry.id}
                      className="px-3.5 py-3 bg-white space-y-1"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span
                            className={`px-2 py-0.5 rounded-md text-[11px] font-bold ${
                              isChildActor || isConsentAction
                                ? 'bg-[#D1FAE5] text-[#065F46]'
                                : 'bg-[#E0F2FE] text-[#0369A1]'
                            }`}
                          >
                            {isChildActor
                              ? `Bé ${status?.childName || 'con'}`
                              : 'Bố mẹ'}
                          </span>
                          {entry.actorIp && (
                            <span className="px-1.5 py-0.5 rounded bg-[#F1F5F9] text-[#475569] text-[10.5px] font-mono-num">
                              IP: {entry.actorIp}
                            </span>
                          )}
                        </div>
                        <span className="text-[11px] text-[#64748B] tabular-nums">
                          {entry.timestampLabel ||
                            new Date(entry.createdAt).toLocaleString('vi-VN')}
                        </span>
                      </div>
                      <div className="text-[13px] font-semibold text-[#102A43]">
                        {entry.summary || entry.action}
                      </div>
                      {(entry.oldValue != null || entry.newValue != null) && (
                        <div className="text-[11px] text-[#475569] font-mono-num bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg px-2 py-1 overflow-x-auto">
                          {entry.oldValue != null && (
                            <span className="text-[#BE123C]">
                              Cũ: {JSON.stringify(entry.oldValue)}
                            </span>
                          )}
                          {entry.oldValue != null && entry.newValue != null && (
                            <span className="mx-1.5 text-[#64748B]">→</span>
                          )}
                          {entry.newValue != null && (
                            <span className="text-[#065F46]">
                              Mới: {JSON.stringify(entry.newValue)}
                            </span>
                          )}
                        </div>
                      )}
                      {entryNote && (
                        <div className="text-[12px] text-[#475569] italic">
                          Ghi chú: “{entryNote}”
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </ModalWrapper>
      )}

      {/* Modal 4: Xin bố mẹ mở ứng dụng / trang web bị chặn */}
      {activeModal === 'request_unblock' && (
        <ModalWrapper
          title="Xin bố mẹ mở ứng dụng / trang web"
          onClose={() => {
            if (submitState !== 'submitting') setActiveModal(null);
          }}
        >
          <form onSubmit={handleSendUnblockRequest} className="space-y-4">
            <div>
              <label
                htmlFor="unblock-target-input"
                className="block text-[13px] font-semibold text-[#102A43] mb-1.5"
              >
                {unblockTargetKind === 'app'
                  ? 'Tên ứng dụng hoặc trang web con muốn mở:'
                  : 'Trang web / danh mục hoặc ứng dụng con muốn mở:'}
              </label>
              <input
                id="unblock-target-input"
                type="text"
                disabled={submitState === 'submitting'}
                value={unblockTargetName}
                onChange={(e) => setUnblockTargetName(e.target.value)}
                placeholder="Ví dụ: hocmai.vn hoặc Game xếp hình"
                className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2.5 text-[14px] text-[#102A43] focus:outline-none focus:border-[#0F766E] disabled:bg-[#F8FAFC]"
              />
            </div>

            <div className="space-y-1.5">
              <div className="text-[12px] font-semibold text-[#64748B]">
                Gợi ý lý do nhanh (chọn hoặc tự viết):
              </div>
              <div className="flex flex-wrap gap-1.5">
                {[
                  'Con nghĩ trang này bị chặn nhầm.',
                  'Con cần mở để làm bài tập trên lớp ạ.',
                  'Con đã hoàn thành bài tập rồi, xin bố mẹ mở giúp con ạ.',
                ].map((preset) => (
                  <button
                    key={preset}
                    type="button"
                    disabled={submitState === 'submitting'}
                    onClick={() => setUnblockReason(preset)}
                    className="px-2.5 py-1 rounded-lg bg-[#F8FAFC] hover:bg-[#F0FDFA] border border-[#CBD5E1] hover:border-[#0F766E] text-[12px] text-[#334155] hover:text-[#0F766E] transition-colors cursor-pointer"
                  >
                    {preset}
                  </button>
                ))}
              </div>
            </div>

            <div>
              <label
                htmlFor="unblock-reason-input"
                className="block text-[13px] font-semibold text-[#102A43] mb-1.5"
              >
                Lý do gửi bố mẹ:
              </label>
              <textarea
                id="unblock-reason-input"
                rows={3}
                disabled={submitState === 'submitting'}
                value={unblockReason}
                onChange={(e) => setUnblockReason(e.target.value)}
                placeholder="Ví dụ: Con nghĩ trang này bị chặn nhầm."
                className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2.5 text-[14px] text-[#102A43] focus:outline-none focus:border-[#0F766E] disabled:bg-[#F8FAFC]"
              />
            </div>

            {submitState === 'success' && submitMessage && (
              <div className="rounded-xl bg-[#ECFDF5] border border-[#A7F3D0] px-3.5 py-2.5 flex items-center gap-2 text-[13px] font-medium text-[#065F46]">
                <CheckCircle2 className="w-4 h-4 shrink-0" />
                <span>{submitMessage}</span>
              </div>
            )}

            {submitState === 'error' && submitMessage && (
              <div className="rounded-xl bg-[#FFF1F2] border border-[#FECDD3] px-3.5 py-2.5 flex items-start gap-2 text-[13px] font-medium text-[#BE123C]">
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{submitMessage}</span>
              </div>
            )}

            <div className="flex justify-end gap-2.5 pt-1">
              <button
                type="button"
                disabled={submitState === 'submitting'}
                onClick={() => setActiveModal(null)}
                className="px-4 py-2 rounded-xl border border-[#CBD5E1] text-[13.5px] font-semibold text-[#475569] cursor-pointer disabled:opacity-60"
              >
                Hủy
              </button>
              <button
                type="submit"
                disabled={
                  submitState === 'submitting' ||
                  !unblockTargetName.trim() ||
                  !unblockReason.trim()
                }
                className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[13.5px] font-semibold cursor-pointer disabled:opacity-60"
              >
                {submitState === 'submitting' && (
                  <Loader2 className="w-4 h-4 animate-spin" />
                )}
                <span>
                  {submitState === 'submitting'
                    ? 'Đang gửi...'
                    : '✋ Gửi yêu cầu cho bố mẹ'}
                </span>
              </button>
            </div>
          </form>
        </ModalWrapper>
      )}
      {/* Modal 6: Ghép đôi máy trẻ với OGK-Server bằng mã 8 ký tự */}
      {activeModal === 'pair_device' && (
        <ModalWrapper
          title="Ghép đôi máy trẻ với Phụ huynh"
          onClose={() => {
            if (pairSubmitState !== 'submitting') setActiveModal(null);
          }}
        >
          <form onSubmit={handleEnrollSubmit} className="space-y-4">
            <p className="text-[13px] text-[#475569] leading-relaxed">
              Mở app <strong>Phụ huynh</strong> → bấm{' '}
              <strong>“Ghép đôi máy trẻ (Mã 8 ký tự)”</strong> để lấy mã, sau đó nhập vào đây để đồng bộ thời gian thực với{' '}
              <code className="font-mono-num bg-[#F1F5F9] px-1.5 py-0.5 rounded text-[#102A43]">
                OGK-Server
              </code>
              .
            </p>

            <div>
              <label
                htmlFor="pair-code-input"
                className="block text-[13px] font-semibold text-[#102A43] mb-1.5"
              >
                Mã ghép đôi 8 ký tự
              </label>
              <input
                id="pair-code-input"
                type="text"
                maxLength={12}
                autoFocus
                disabled={pairSubmitState === 'submitting'}
                value={pairCodeInput}
                onChange={(e) => setPairCodeInput(e.target.value.toUpperCase())}
                placeholder="VD: A7K9M2XP"
                className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2.5 text-[18px] font-bold tracking-[0.22em] text-center text-[#102A43] font-mono-num uppercase focus:outline-none focus:border-[#0F766E]"
              />
            </div>

            <div>
              <label
                htmlFor="pair-server-url-input"
                className="block text-[13px] font-semibold text-[#102A43] mb-1.5"
              >
                Địa chỉ OGK-Server (HTTPS)
              </label>
              <input
                id="pair-server-url-input"
                type="url"
                disabled={pairSubmitState === 'submitting'}
                value={pairServerUrlInput}
                onChange={(e) => setPairServerUrlInput(e.target.value)}
                placeholder="https://127.0.0.1:8443"
                className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2 text-[13.5px] text-[#102A43] font-mono-num focus:outline-none focus:border-[#0F766E]"
              />
              <p className="text-[11.5px] text-[#64748B] mt-1">
                Cùng máy: <span className="font-mono-num">https://127.0.0.1:8443</span> · Khác máy qua LAN: <span className="font-mono-num">https://&lt;IP-máy-server&gt;:8443</span>
              </p>
            </div>

            <div>
              <label
                htmlFor="pair-device-name-input"
                className="block text-[13px] font-semibold text-[#102A43] mb-1.5"
              >
                Tên thiết bị của trẻ
              </label>
              <input
                id="pair-device-name-input"
                type="text"
                disabled={pairSubmitState === 'submitting'}
                value={pairDeviceNameInput}
                onChange={(e) => setPairDeviceNameInput(e.target.value)}
                placeholder="PC-Hoc-Tap"
                className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2 text-[13.5px] text-[#102A43] focus:outline-none focus:border-[#0F766E]"
              />
            </div>

            <label className="flex items-center gap-2.5 text-[12.5px] text-[#475569] cursor-pointer select-none">
              <input
                type="checkbox"
                checked={pairAllowInsecureTls}
                disabled={pairSubmitState === 'submitting'}
                onChange={(e) => setPairAllowInsecureTls(e.target.checked)}
                className="rounded border-[#CBD5E1] text-[#0F766E] focus:ring-[#0F766E]"
              />
              <span>Chấp nhận chứng chỉ tự ký (self-signed HTTPS trong LAN / dev)</span>
            </label>

            {pairSubmitState === 'success' && pairSubmitMessage && (
              <div className="rounded-xl bg-[#ECFDF5] border border-[#A7F3D0] px-3.5 py-2.5 flex items-start gap-2 text-[13px] font-medium text-[#065F46]">
                <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{pairSubmitMessage}</span>
              </div>
            )}

            {pairSubmitState === 'error' && pairSubmitMessage && (
              <div className="rounded-xl bg-[#FFF1F2] border border-[#FECDD3] px-3.5 py-2.5 flex items-start gap-2 text-[13px] font-medium text-[#BE123C]">
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{pairSubmitMessage}</span>
              </div>
            )}

            <div className="flex justify-end gap-2.5 pt-1">
              <button
                type="button"
                disabled={pairSubmitState === 'submitting'}
                onClick={() => setActiveModal(null)}
                className="px-4 py-2 rounded-xl border border-[#CBD5E1] text-[13.5px] font-semibold text-[#475569] cursor-pointer disabled:opacity-60"
              >
                Đóng
              </button>
              <button
                type="submit"
                disabled={pairSubmitState === 'submitting'}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[13.5px] font-semibold cursor-pointer disabled:opacity-60"
              >
                {pairSubmitState === 'submitting' && (
                  <Loader2 className="w-4 h-4 animate-spin" />
                )}
                <span>
                  {pairSubmitState === 'submitting'
                    ? 'Đang ghép đôi...'
                    : 'Ghép đôi ngay'}
                </span>
              </button>
            </div>
          </form>
        </ModalWrapper>
      )}
      {/* Modal 7: Cấu hình kết nối OGK-Agent cục bộ */}
      {activeModal === 'agent_config' && (
        <ModalWrapper
          title="Cấu hình OGK-Agent (Localhost)"
          onClose={() => setActiveModal(null)}
        >
          <form onSubmit={handleSaveAgentConfig} className="space-y-4">
            <p className="text-[13px] text-[#475569] leading-relaxed">
              Chế độ Máy của Trẻ chỉ giao tiếp với dịch vụ nền cục bộ qua{' '}
              <code className="font-mono-num bg-[#F1F5F9] px-1.5 py-0.5 rounded text-[#102A43]">
                http://127.0.0.1:&lt;port&gt;
              </code>{' '}
              và xác thực bằng header{' '}
              <code className="font-mono-num bg-[#F1F5F9] px-1.5 py-0.5 rounded text-[#102A43]">
                X-OGK-Local-Token
              </code>
              .
            </p>

            <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] px-3.5 py-2.5 flex items-center justify-between gap-3">
              <div>
                <div className="font-semibold text-[13.5px] text-[#102A43]">
                  Chế độ Mock (VITE_USE_MOCK)
                </div>
                <div className="text-[12px] text-[#64748B]">
                  Tắt để gọi trực tiếp OGK-Agent Windows Service thật
                </div>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={agentMockInput}
                onClick={() => setAgentMockInput((v) => !v)}
                className={`relative w-11 h-6 rounded-full transition-colors cursor-pointer shrink-0 ${
                  agentMockInput ? 'bg-[#0F766E]' : 'bg-[#CBD5E1]'
                }`}
              >
                <span
                  className={`absolute top-0.5 left-0.5 w-5 h-5 rounded-full bg-white shadow-xs transition-transform ${
                    agentMockInput ? 'translate-x-5' : 'translate-x-0'
                  }`}
                />
              </button>
            </div>

            <div>
              <label
                htmlFor="agent-port-input"
                className="block text-[13px] font-semibold text-[#102A43] mb-1.5"
              >
                Cổng Agent cục bộ (127.0.0.1)
              </label>
              <input
                id="agent-port-input"
                type="number"
                min={1}
                max={65535}
                value={agentPortInput}
                onChange={(e) => setAgentPortInput(e.target.value)}
                className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2 text-[14px] text-[#102A43] font-mono-num focus:outline-none focus:border-[#0F766E]"
              />
            </div>

            <div>
              <label
                htmlFor="agent-token-input"
                className="block text-[13px] font-semibold text-[#102A43] mb-1.5"
              >
                Header X-OGK-Local-Token
              </label>
              <div className="relative">
                <KeyRound className="w-4 h-4 text-[#64748B] absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  id="agent-token-input"
                  type="password"
                  value={localTokenInput}
                  onChange={(e) => setLocalTokenInput(e.target.value)}
                  placeholder="Nhập token từ ProgramData / OGK_LOCAL_TOKEN"
                  className="w-full rounded-xl border border-[#CBD5E1] pl-9 pr-3.5 py-2 text-[13.5px] text-[#102A43] font-mono-num focus:outline-none focus:border-[#0F766E]"
                />
              </div>
            </div>

            {!agentMockInput && (
              <div className="rounded-xl bg-[#F0FDFA] border border-[#CCFBF1] px-3.5 py-2.5 flex items-center justify-between gap-3">
                <div className="text-[12.5px] text-[#115E59]">
                  Muốn nối máy trẻ với app Phụ huynh qua OGK-Server?
                </div>
                <button
                  type="button"
                  onClick={openPairDeviceModal}
                  className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-[#0F766E] hover:bg-[#0D9488] text-white text-[12px] font-semibold cursor-pointer shrink-0"
                >
                  <Link2 className="w-3.5 h-3.5" />
                  <span>Ghép đôi mã 8 ký tự</span>
                </button>
              </div>
            )}

            <div className="flex justify-end gap-2.5 pt-1">
              <button
                type="button"
                onClick={() => setActiveModal(null)}
                className="px-4 py-2 rounded-xl border border-[#CBD5E1] text-[13.5px] font-semibold text-[#475569] cursor-pointer"
              >
                Hủy
              </button>
              <button
                type="submit"
                className="px-4 py-2 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[13.5px] font-semibold cursor-pointer"
              >
                Lưu &amp; Kết nối lại
              </button>
            </div>
          </form>
        </ModalWrapper>
      )}
    </div>
  );
}

function ModalWrapper({
  title,
  onClose,
  children,
}: {
  title: string;
  onClose: () => void;
  children: React.ReactNode;
}) {
  return (
    <div
      className="fixed inset-0 z-50 bg-[#102A43]/45 backdrop-blur-[2px] flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-label={title}
    >
      <div className="bg-white rounded-2xl border border-[#DFEAEE] shadow-2xl w-full max-w-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-[#EEF3F6] flex items-center justify-between gap-3">
          <h3 className="font-display font-bold text-[17px] text-[#102A43]">
            {title}
          </h3>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg hover:bg-[#F1F5F9] text-[#64748B] cursor-pointer"
            aria-label="Đóng hộp thoại"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="p-5">{children}</div>
      </div>
    </div>
  );
}
