/**
 * Cloud Relay Layer 1 Wire Transport (WebSocket `/ws` + HTTP `/api/config`)
 *
 * Payload-agnostic transport: handles WS framing, join (host & guest), optional `app` / `apiKey` /
 * `maxPeers`, 25s ping keepalive, exponential backoff reconnect, 64 KB pre-send frame guard,
 * and terminal close handling (`4100` expired, `1008` policy violation, `1009` frame too large).
 */

import type { EncryptedFrame } from './crypto';
import { httpBaseToWsUrl, resolveRelayUrl } from './pairing';

export const PROTOCOL_VERSION = 1;
export const DEFAULT_MAX_WS_FRAME_BYTES = 65_536;
export const DEFAULT_KEEPALIVE_MS = 25_000;
export const WS_CLOSE_ROOM_EXPIRED = 4100;
export const WS_CLOSE_POLICY_VIOLATION = 1008;
export const WS_CLOSE_MESSAGE_TOO_BIG = 1009;

const textEncoder = new TextEncoder();

export type ConnectionState = 'connecting' | 'connected' | 'reconnecting' | 'expired' | 'closed';

export type RelayRole =
  | { role: 'host'; hostSecret: string; maxPeers?: number }
  | { role: 'guest' };

export type RelayErrorCode =
  | 'room_full'
  | 'rate_limited'
  | 'frame_too_large'
  | 'invalid_message'
  | 'unauthorized'
  | 'quota_exceeded'
  | (string & {});

export type ClientRelayFrame =
  | {
      t: 'join';
      room: string;
      role: 'host' | 'guest';
      app?: string;
      apiKey?: string;
      hostSecret?: string;
      maxPeers?: number;
    }
  | { t: 'relay'; iv: string; ct: string }
  | { t: 'expire_room'; hostSecret: string; reason?: string }
  | { t: 'ping' };

export type ServerRelayFrame =
  | { t: 'joined'; peerId: string; peers: number; maxPeers: number }
  | { t: 'peer_count'; peers: number }
  | { t: 'relay'; from: string; iv: string; ct: string }
  | { t: 'room_expired'; reason: string }
  | { t: 'error'; code: RelayErrorCode; message: string }
  | { t: 'pong' };

export interface JoinedInfo {
  peerId: string;
  peers: number;
  maxPeers: number;
}

export interface RelayServerConfig {
  protocolVersion: number;
  maxPeersPerRoom: number;
  maxPeersPerRoomCeiling: number;
  maxFrameBytes: number;
  maxBlobBytes: number;
  blobMaxAgeSeconds: number;
  uploadGrantTtlSeconds: number;
  idleRoomTtlSeconds: number;
  requireApiKey: boolean;
}

/**
 * Minimal WebSocket interface compatible with browser WebSocket, Node 22 WebSocket, and mocks.
 */
export interface WebSocketLike {
  readonly readyState: number;
  onopen: ((event: unknown) => void) | null;
  onmessage: ((event: { data: unknown }) => void) | null;
  onerror: ((event: unknown) => void) | null;
  onclose: ((event: { code: number; reason?: string }) => void) | null;
  send(data: string): void;
  close(code?: number, reason?: string): void;
}

export type WebSocketFactory = (url: string) => WebSocketLike;

const WS_CONNECTING = 0;
const WS_OPEN = 1;

export interface RelayTransportOptions {
  /** Relay HTTP(S) base URL or direct `ws(s)://.../ws` URL. */
  relayBaseUrl: string;
  room: string;
  role: RelayRole;
  /** Optional non-PII app slug (`^[a-z0-9][a-z0-9-]{1,31}$`) for room scoping & telemetry. */
  app?: string;
  /** Optional API key passed in the `join` frame when relay requires authentication. */
  apiKey?: string;
  keepAliveMs?: number;
  maxFrameBytes?: number;
  maxReconnectDelayMs?: number;
  webSocketFactory?: WebSocketFactory;
  onStateChange?: (state: ConnectionState) => void;
  onJoined?: (info: JoinedInfo) => void;
  onPeerCount?: (peers: number) => void;
  onRelayFrame?: (frame: EncryptedFrame, fromPeerId: string) => void;
  onExpired?: (reason: string) => void;
  onError?: (code: RelayErrorCode, message: string) => void;
}

export class RelayTransport {
  private readonly options: RelayTransportOptions;
  private readonly wsUrl: string;
  private readonly keepAliveMs: number;
  private readonly maxFrameBytes: number;
  private readonly maxReconnectDelayMs: number;
  private readonly wsFactory: WebSocketFactory;

  private ws: WebSocketLike | null = null;
  private state: ConnectionState = 'closed';
  private generation = 0;
  private closedIntentionally = false;
  private expired = false;
  private terminalClosed = false;
  private reconnectAttempts = 0;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private pingTimer: ReturnType<typeof setInterval> | null = null;
  private peerId: string | null = null;

  constructor(options: RelayTransportOptions) {
    this.options = options;
    this.wsUrl = httpBaseToWsUrl(options.relayBaseUrl);
    this.keepAliveMs = options.keepAliveMs ?? DEFAULT_KEEPALIVE_MS;
    this.maxFrameBytes = options.maxFrameBytes ?? DEFAULT_MAX_WS_FRAME_BYTES;
    this.maxReconnectDelayMs = options.maxReconnectDelayMs ?? 8_000;
    this.wsFactory =
      options.webSocketFactory ?? ((url) => new WebSocket(url) as unknown as WebSocketLike);
  }

  public get currentState(): ConnectionState {
    return this.state;
  }

  public get currentPeerId(): string | null {
    return this.peerId;
  }

  public connect(): void {
    if (this.closedIntentionally || this.expired || this.terminalClosed) return;

    const myGen = ++this.generation;
    this.clearTimers();
    this.closeSocketOnly();
    this.setState(this.reconnectAttempts === 0 ? 'connecting' : 'reconnecting');

    let socket: WebSocketLike;
    try {
      socket = this.wsFactory(this.wsUrl);
    } catch {
      this.scheduleReconnect(myGen);
      return;
    }

    this.ws = socket;

    socket.onopen = () => {
      if (this.generation !== myGen || this.ws !== socket || this.closedIntentionally || this.expired) {
        this.safeClose(socket, 1000, 'closing');
        return;
      }

      this.reconnectAttempts = 0;
      const joinFrame = this.buildJoinFrame();
      this.sendRaw(joinFrame);
      this.startPing(myGen);
    };

    socket.onmessage = (event) => {
      if (this.generation !== myGen || this.ws !== socket || this.expired) return;
      if (typeof event.data !== 'string') return;
      this.handleServerMessage(myGen, event.data);
    };

    socket.onerror = () => {
      // onclose handles reconnection or terminal termination cleanly
    };

    socket.onclose = (event) => {
      if (this.generation !== myGen || this.ws !== socket) return;
      this.ws = null;
      this.stopPing();

      if (this.closedIntentionally || this.expired || this.terminalClosed) {
        return;
      }

      if (event.code === WS_CLOSE_ROOM_EXPIRED) {
        this.markExpired(event.reason || 'room_expired');
        return;
      }

      if (event.code === WS_CLOSE_POLICY_VIOLATION || event.code === WS_CLOSE_MESSAGE_TOO_BIG) {
        this.terminalClosed = true;
        this.clearTimers();
        this.setState('closed');
        return;
      }

      this.scheduleReconnect(myGen);
    };
  }

  /**
   * Sends an encrypted `{ iv, ct }` relay frame, enforcing `maxFrameBytes` before sending.
   */
  public sendEncryptedFrame(frame: EncryptedFrame): boolean {
    if (this.expired || this.closedIntentionally || this.terminalClosed) return false;
    if (!this.ws || this.ws.readyState !== WS_OPEN) return false;

    const wire: ClientRelayFrame = {
      t: 'relay',
      iv: frame.iv,
      ct: frame.ct,
    };

    const encoded = JSON.stringify(wire);
    const byteLength = textEncoder.encode(encoded).byteLength;
    if (byteLength > this.maxFrameBytes) {
      this.options.onError?.(
        'frame_too_large',
        `Message exceeds ${this.maxFrameBytes} byte relay frame limit.`,
      );
      return false;
    }

    this.ws.send(encoded);
    return true;
  }

  /**
   * Host-only: optionally flushes a final encrypted frame, sends `expire_room` with `hostSecret`,
   * waits briefly for flush, and closes cleanly without reconnecting.
   */
  public async expireRoom(options?: {
    reason?: string;
    beforeExpireFrame?: EncryptedFrame;
    gracePeriodMs?: number;
  }): Promise<void> {
    this.closedIntentionally = true;
    this.generation += 1;
    this.clearTimers();

    const socket = this.ws;
    if (socket && socket.readyState === WS_OPEN && this.options.role.role === 'host') {
      try {
        if (options?.beforeExpireFrame) {
          const encoded = JSON.stringify({
            t: 'relay',
            iv: options.beforeExpireFrame.iv,
            ct: options.beforeExpireFrame.ct,
          } satisfies ClientRelayFrame);
          if (textEncoder.encode(encoded).byteLength <= this.maxFrameBytes) {
            socket.send(encoded);
          }
        }

        const expireFrame: ClientRelayFrame = {
          t: 'expire_room',
          hostSecret: this.options.role.hostSecret,
          ...(options?.reason ? { reason: options.reason } : {}),
        };
        socket.send(JSON.stringify(expireFrame));
      } catch {
        // Best-effort teardown flush
      }

      const graceMs = options?.gracePeriodMs ?? 120;
      if (graceMs > 0) {
        await new Promise((resolve) => setTimeout(resolve, graceMs));
      }
    }

    this.closeSocketOnly();
    this.setState('closed');
  }

  /**
   * Transitions the transport into terminal `expired` state with zero reconnects.
   * Useful both internally (on `4100` / `room_expired`) and from Layer 3 app-level rotation notices.
   */
  public markExpired(reason: string): void {
    if (this.expired) return;
    this.expired = true;
    this.closedIntentionally = true;
    this.generation += 1;
    this.clearTimers();
    this.closeSocketOnly();
    this.setState('expired');
    this.options.onExpired?.(reason);
  }

  public close(): void {
    this.closedIntentionally = true;
    this.generation += 1;
    this.clearTimers();
    this.closeSocketOnly();
    if (!this.expired) {
      this.setState('closed');
    }
  }

  private buildJoinFrame(): ClientRelayFrame {
    const base: {
      t: 'join';
      room: string;
      role: 'host' | 'guest';
      app?: string;
      apiKey?: string;
      hostSecret?: string;
      maxPeers?: number;
    } = {
      t: 'join',
      room: this.options.room,
      role: this.options.role.role,
    };

    if (this.options.app) {
      base.app = this.options.app;
    }
    if (this.options.apiKey) {
      base.apiKey = this.options.apiKey;
    }
    if (this.options.role.role === 'host') {
      base.hostSecret = this.options.role.hostSecret;
      if (typeof this.options.role.maxPeers === 'number') {
        base.maxPeers = this.options.role.maxPeers;
      }
    }
    return base;
  }

  private handleServerMessage(gen: number, rawText: string): void {
    if (this.generation !== gen) return;

    let frame: ServerRelayFrame;
    try {
      frame = JSON.parse(rawText) as ServerRelayFrame;
    } catch {
      return;
    }

    switch (frame.t) {
      case 'joined': {
        this.peerId = frame.peerId;
        this.setState('connected');
        this.options.onJoined?.({
          peerId: frame.peerId,
          peers: frame.peers,
          maxPeers: frame.maxPeers,
        });
        break;
      }
      case 'peer_count': {
        this.options.onPeerCount?.(frame.peers);
        break;
      }
      case 'relay': {
        if (typeof frame.iv === 'string' && typeof frame.ct === 'string') {
          this.options.onRelayFrame?.({ iv: frame.iv, ct: frame.ct }, frame.from);
        }
        break;
      }
      case 'room_expired': {
        this.markExpired(frame.reason || 'room_expired');
        break;
      }
      case 'error': {
        this.options.onError?.(frame.code, frame.message);
        break;
      }
      case 'pong': {
        break;
      }
    }
  }

  private sendRaw(frame: ClientRelayFrame): void {
    if (this.ws && this.ws.readyState === WS_OPEN) {
      this.ws.send(JSON.stringify(frame));
    }
  }

  private startPing(gen: number): void {
    this.stopPing();
    if (this.keepAliveMs <= 0) return;
    this.pingTimer = setInterval(() => {
      if (this.generation !== gen) return;
      this.sendRaw({ t: 'ping' });
    }, this.keepAliveMs);
  }

  private stopPing(): void {
    if (this.pingTimer) {
      clearInterval(this.pingTimer);
      this.pingTimer = null;
    }
  }

  private scheduleReconnect(gen: number): void {
    if (this.generation !== gen || this.closedIntentionally || this.expired || this.terminalClosed) {
      return;
    }

    this.reconnectAttempts += 1;
    const delayMs = Math.min(this.maxReconnectDelayMs, 1000 * 2 ** (this.reconnectAttempts - 1));
    this.setState('reconnecting');

    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (this.generation !== gen) return;
      this.connect();
    }, delayMs);
  }

  private closeSocketOnly(): void {
    const socket = this.ws;
    this.ws = null;
    if (socket && (socket.readyState === WS_OPEN || socket.readyState === WS_CONNECTING)) {
      this.safeClose(socket, 1000, 'client_closed');
    }
  }

  private safeClose(socket: WebSocketLike, code: number, reason: string): void {
    try {
      socket.close(code, reason);
    } catch {
      // Ignore close errors
    }
  }

  private clearTimers(): void {
    this.stopPing();
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private setState(next: ConnectionState): void {
    if (this.state === next) return;
    this.state = next;
    this.options.onStateChange?.(next);
  }
}

export async function fetchRelayConfig(
  relayBaseUrl: string,
  options?: { fetchImpl?: typeof fetch; signal?: AbortSignal },
): Promise<RelayServerConfig | null> {
  const customFetch = options?.fetchImpl;
  const fetchFn: typeof fetch =
    customFetch && customFetch !== globalThis.fetch
      ? (input, init) => customFetch(input, init)
      : (input, init) => globalThis.fetch(input, init);
  try {
    const res = await fetchFn(resolveRelayUrl('/api/config', relayBaseUrl), {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: options?.signal,
    });
    if (!res.ok) return null;
    const data = (await res.json()) as Partial<RelayServerConfig>;
    return {
      protocolVersion:
        typeof data.protocolVersion === 'number' && data.protocolVersion > 0
          ? data.protocolVersion
          : PROTOCOL_VERSION,
      maxPeersPerRoom:
        typeof data.maxPeersPerRoom === 'number' && data.maxPeersPerRoom > 0
          ? data.maxPeersPerRoom
          : 10,
      maxPeersPerRoomCeiling:
        typeof data.maxPeersPerRoomCeiling === 'number' && data.maxPeersPerRoomCeiling > 0
          ? data.maxPeersPerRoomCeiling
          : 32,
      maxFrameBytes:
        typeof data.maxFrameBytes === 'number' && data.maxFrameBytes > 0
          ? data.maxFrameBytes
          : DEFAULT_MAX_WS_FRAME_BYTES,
      maxBlobBytes:
        typeof data.maxBlobBytes === 'number' && data.maxBlobBytes > 0
          ? data.maxBlobBytes
          : 10_485_760,
      blobMaxAgeSeconds:
        typeof data.blobMaxAgeSeconds === 'number' && data.blobMaxAgeSeconds > 0
          ? data.blobMaxAgeSeconds
          : 7200,
      uploadGrantTtlSeconds:
        typeof data.uploadGrantTtlSeconds === 'number' && data.uploadGrantTtlSeconds > 0
          ? data.uploadGrantTtlSeconds
          : 300,
      idleRoomTtlSeconds:
        typeof data.idleRoomTtlSeconds === 'number' && data.idleRoomTtlSeconds > 0
          ? data.idleRoomTtlSeconds
          : 900,
      requireApiKey: Boolean(data.requireApiKey),
    };
  } catch {
    return null;
  }
}
