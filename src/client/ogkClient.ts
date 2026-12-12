import { persistOgkConfig, resolveOgkConfig } from './config';
import { AgentHttpClient, ParentHttpClient } from './httpClient';
import { OgkMockAdapter } from './mockAdapter';
import type { OgkResolvedConfig, OgkRuntimeConfig } from './types';
import { ParentWebSocketManager } from './wsClient';

/**
 * Centralized OGK client managing both connection modes:
 * - agent: HTTP 127.0.0.1:<port> with X-OGK-Local-Token
 * - parent: HTTPS OGK-Server with Authorization: Bearer <token> + WebSocket with backoff reconnect
 * - fallback mock mode when VITE_USE_MOCK=true (or runtime/init useMock=true)
 */
export class OgkClient {
  private config: OgkResolvedConfig;
  public readonly mockAdapter: OgkMockAdapter;
  public readonly agent: AgentHttpClient;
  public readonly parent: ParentHttpClient;
  public readonly ws: ParentWebSocketManager;

  constructor(initConfig?: OgkRuntimeConfig) {
    this.config = resolveOgkConfig(initConfig);

    this.mockAdapter = new OgkMockAdapter();

    this.ws = new ParentWebSocketManager({
      wsUrl: this.config.wsUrl,
      getToken: () => this.config.parentToken,
      deviceId: this.config.deviceId,
      useMock: this.config.useMock,
    });

    this.mockAdapter.setEventSink((event) => {
      this.ws.emitLocalEvent(event);
    });

    this.agent = new AgentHttpClient({
      getBaseUrl: () => this.config.agentBaseUrl,
      getLocalToken: () => this.config.localToken,
      getTimeoutMs: () => this.config.timeoutMs,
      isMockMode: () => this.config.useMock,
      mockAdapter: this.mockAdapter,
    });

    this.parent = new ParentHttpClient({
      getBaseUrl: () => this.config.serverUrl,
      getBearerToken: () => this.config.parentToken,
      getDeviceId: () => this.config.deviceId,
      getTimeoutMs: () => this.config.timeoutMs,
      isMockMode: () => this.config.useMock,
      mockAdapter: this.mockAdapter,
    });
  }

  public getConfig(): Readonly<OgkResolvedConfig> {
    return this.config;
  }

  public isMockMode(): boolean {
    return this.config.useMock;
  }

  public updateConfig(nextConfig: OgkRuntimeConfig): OgkResolvedConfig {
    this.config = resolveOgkConfig({
      agentPort: nextConfig.agentPort ?? this.config.agentPort,
      localToken: nextConfig.localToken ?? this.config.localToken,
      serverUrl: nextConfig.serverUrl ?? this.config.serverUrl,
      wsUrl: nextConfig.wsUrl ?? this.config.wsUrl,
      parentToken: nextConfig.parentToken ?? this.config.parentToken,
      deviceId: nextConfig.deviceId ?? this.config.deviceId,
      useMock: nextConfig.useMock ?? this.config.useMock,
      timeoutMs: nextConfig.timeoutMs ?? this.config.timeoutMs,
    });
    persistOgkConfig(this.config);

    this.ws.updateConfig({
      wsUrl: this.config.wsUrl,
      getToken: () => this.config.parentToken,
      deviceId: this.config.deviceId,
      useMock: this.config.useMock,
    });

    return this.config;
  }

  public setLocalToken(token: string): void {
    this.updateConfig({ localToken: token });
  }

  public setParentToken(token: string): void {
    this.updateConfig({ parentToken: token });
  }
}

export function createOgkClient(initConfig?: OgkRuntimeConfig): OgkClient {
  return new OgkClient(initConfig);
}
