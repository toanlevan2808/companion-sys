import type { OgkResolvedConfig, OgkRuntimeConfig } from './types';

function parseBoolean(value: unknown, fallback = false): boolean {
  if (typeof value === 'boolean') return value;
  if (typeof value === 'string') {
    const normalized = value.trim().toLowerCase();
    if (normalized === 'true' || normalized === '1') return true;
    if (normalized === 'false' || normalized === '0') return false;
  }
  return fallback;
}

function parsePort(value: unknown, fallback = 17890): number {
  if (typeof value === 'number' && Number.isInteger(value) && value > 0 && value <= 65535) {
    return value;
  }
  if (typeof value === 'string' && value.trim() !== '') {
    const parsed = Number.parseInt(value.trim(), 10);
    if (Number.isInteger(parsed) && parsed > 0 && parsed <= 65535) {
      return parsed;
    }
  }
  return fallback;
}

function normalizeHttpsUrl(rawUrl?: string): string {
  if (!rawUrl || !rawUrl.trim()) return '';
  const trimmed = rawUrl.trim().replace(/\/+$/, '');
  if (/^https:\/\//i.test(trimmed)) {
    return trimmed;
  }
  if (/^http:\/\//i.test(trimmed)) {
    // Enforce HTTPS for OGK-Server parent endpoint
    return trimmed.replace(/^http:\/\//i, 'https://');
  }
  return `https://${trimmed}`;
}

function deriveWsUrl(serverHttpsUrl: string, explicitWsUrl?: string): string {
  if (explicitWsUrl && explicitWsUrl.trim()) {
    const trimmed = explicitWsUrl.trim().replace(/\/+$/, '');
    if (/^wss?:\/\//i.test(trimmed)) {
      return trimmed.replace(/^http:/i, 'ws:').replace(/^https:/i, 'wss:');
    }
    return `wss://${trimmed}`;
  }
  if (!serverHttpsUrl) return '';
  return `${serverHttpsUrl.replace(/^https:\/\//i, 'wss://')}/ws`;
}

function readWindowRuntimeConfig(): OgkRuntimeConfig {
  if (typeof window === 'undefined') return {};
  return window.__OGK_CONFIG__ ?? {};
}

// Lỗi 6: bấm F5 làm mất cấu hình (cổng agent, token cục bộ, địa chỉ server) đã nhập.
// Lưu vào sessionStorage: còn khi tải lại trang, tự xóa khi đóng tab.
// KHÔNG lưu token phụ huynh (JWT) — phụ huynh đăng nhập lại sau F5 là chủ đích an toàn.
const STORAGE_KEY = 'ogk.clientConfig.v1';
const PERSISTED_KEYS = ['agentPort', 'localToken', 'serverUrl', 'wsUrl', 'deviceId', 'useMock'] as const;

// Lỗi Q: biểu tượng khay mở trang của con với "#ogkMode=child&ogkLocalToken=...&ogkAgentPort=...".
// Phần "#" không gửi lên server. Đọc một lần, lưu vào sessionStorage rồi xóa khỏi thanh địa chỉ.
const LAUNCH_MODE_KEY = 'ogk.launchMode';

function consumeLaunchHash(): void {
  try {
    if (typeof window === 'undefined' || !window.sessionStorage) return;
    const hash = window.location.hash.replace(/^#/, '');
    if (!hash.includes('ogkLocalToken=') && !hash.includes('ogkMode=')) return;
    const params = new URLSearchParams(hash);
    const raw = window.sessionStorage.getItem(STORAGE_KEY);
    const stored = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
    const token = (params.get('ogkLocalToken') ?? '').trim();
    const port = Number.parseInt(params.get('ogkAgentPort') ?? '', 10);
    if (token) stored.localToken = token;
    if (Number.isInteger(port) && port > 0 && port <= 65535) stored.agentPort = port;
    if (token) stored.useMock = false;
    window.sessionStorage.setItem(STORAGE_KEY, JSON.stringify(stored));
    if (params.get('ogkMode') === 'child') window.sessionStorage.setItem(LAUNCH_MODE_KEY, 'child');
    window.history.replaceState(null, '', window.location.pathname + window.location.search);
  } catch {
    /* bỏ qua: vẫn có thể nhập token bằng tay */
  }
}

/** Chế độ mở trang do biểu tượng khay yêu cầu ("child"), nếu có. */
export function readLaunchMode(): 'child' | null {
  consumeLaunchHash();
  try {
    return typeof window !== 'undefined' &&
      window.sessionStorage?.getItem(LAUNCH_MODE_KEY) === 'child'
      ? 'child'
      : null;
  } catch {
    return null;
  }
}

function readStoredConfig(): OgkRuntimeConfig {
  consumeLaunchHash();
  try {
    if (typeof window === 'undefined' || !window.sessionStorage) return {};
    const raw = window.sessionStorage.getItem(STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const key of PERSISTED_KEYS) {
      if (parsed[key] !== undefined && parsed[key] !== null && parsed[key] !== '') out[key] = parsed[key];
    }
    return out as OgkRuntimeConfig;
  } catch {
    return {};
  }
}

export function persistOgkConfig(config: OgkResolvedConfig): void {
  try {
    if (typeof window === 'undefined' || !window.sessionStorage) return;
    const out: Record<string, unknown> = {};
    for (const key of PERSISTED_KEYS) out[key] = config[key];
    window.sessionStorage.setItem(STORAGE_KEY, JSON.stringify(out));
  } catch {
    /* trình duyệt chặn lưu trữ: bỏ qua, vẫn chạy bình thường */
  }
}

function readEnvConfig(): OgkRuntimeConfig {
  const env = (import.meta.env ?? {}) as Record<string, string | undefined>;
  return {
    agentPort: env.VITE_OGK_AGENT_PORT,
    localToken: env.VITE_OGK_LOCAL_TOKEN,
    serverUrl: env.VITE_OGK_SERVER_URL,
    wsUrl: env.VITE_OGK_WS_URL,
    deviceId: env.VITE_OGK_DEVICE_ID,
    useMock: env.VITE_USE_MOCK !== undefined ? parseBoolean(env.VITE_USE_MOCK, false) : undefined,
    timeoutMs: env.VITE_OGK_TIMEOUT_MS ? Number.parseInt(env.VITE_OGK_TIMEOUT_MS, 10) : undefined,
  };
}

/**
 * Resolves OGK client configuration with priority:
 * 1. Explicit initConfig parameters
 * 2. Runtime config (window.__OGK_CONFIG__)
 * 3. Vite environment variables (import.meta.env.VITE_*)
 *
 * No real tokens are hardcoded anywhere in source code.
 */
export function resolveOgkConfig(initConfig?: OgkRuntimeConfig): OgkResolvedConfig {
  const envCfg = readEnvConfig();
  // Cấu hình đã lưu từ lần trước (sau F5) đứng ngay sau tham số truyền trực tiếp
  const runtimeCfg = { ...readWindowRuntimeConfig(), ...readStoredConfig() };

  const agentPort = parsePort(
    initConfig?.agentPort ?? runtimeCfg.agentPort ?? envCfg.agentPort,
    17890
  );
  const localToken =
    (initConfig?.localToken ?? runtimeCfg.localToken ?? envCfg.localToken ?? '').trim();

  const rawServerUrl =
    initConfig?.serverUrl ?? runtimeCfg.serverUrl ?? envCfg.serverUrl ?? '';
  const serverUrl = normalizeHttpsUrl(rawServerUrl);

  const wsUrl = deriveWsUrl(
    serverUrl,
    initConfig?.wsUrl ?? runtimeCfg.wsUrl ?? envCfg.wsUrl
  );

  const parentToken =
    (initConfig?.parentToken ?? runtimeCfg.parentToken ?? '').trim();

  const deviceId =
    (initConfig?.deviceId ?? runtimeCfg.deviceId ?? envCfg.deviceId ?? '').trim();

  const useMock =
    initConfig?.useMock ??
    runtimeCfg.useMock ??
    envCfg.useMock ??
    false;

  const rawTimeout =
    initConfig?.timeoutMs ?? runtimeCfg.timeoutMs ?? envCfg.timeoutMs;
  const timeoutMs =
    typeof rawTimeout === 'number' && Number.isFinite(rawTimeout) && rawTimeout > 0
      ? rawTimeout
      : 10000;

  return {
    agentPort,
    agentBaseUrl: `http://127.0.0.1:${agentPort}`,
    localToken,
    serverUrl,
    wsUrl,
    parentToken,
    deviceId,
    useMock,
    timeoutMs,
  };
}
