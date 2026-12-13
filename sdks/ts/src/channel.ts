/**
 * Cloud Relay Layer 2 -> Layer 3 Encrypted Channel & Pluggable Payload Codecs
 *
 * Bridges Layer 1 (RelayTransport) and Layer 2 (AES-256-GCM AEAD) with any
 * app-defined Layer 3 message schema via `PayloadCodec<TOut, TIn>`.
 */

import { type DerivedSession, decryptBytes, encryptBytes } from './crypto';
import {
  type ConnectionState,
  type JoinedInfo,
  type RelayErrorCode,
  type RelayRole,
  RelayTransport,
  type WebSocketFactory,
} from './transport';

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export interface PayloadCodec<TOut, TIn = TOut> {
  encode(message: TOut): Uint8Array | string;
  decode(raw: Uint8Array): TIn;
}

/**
 * Standard UTF-8 JSON codec with an optional runtime schema validator / parser.
 */
export function jsonCodec<TOut, TIn = TOut>(
  validate?: (parsed: unknown) => TIn,
): PayloadCodec<TOut, TIn> {
  return {
    encode(message: TOut): Uint8Array {
      return textEncoder.encode(JSON.stringify(message));
    },
    decode(raw: Uint8Array): TIn {
      const parsed: unknown = JSON.parse(textDecoder.decode(raw));
      return validate ? validate(parsed) : (parsed as TIn);
    },
  };
}

/**
 * Raw UTF-8 text codec for custom string-based Layer 3 formats.
 */
export function utf8TextCodec(): PayloadCodec<string, string> {
  return {
    encode: (message) => textEncoder.encode(message),
    decode: (raw) => textDecoder.decode(raw),
  };
}

/**
 * Raw binary codec for MessagePack, CBOR, Protobuf, or custom binary Layer 3 formats.
 */
export function bytesCodec(): PayloadCodec<Uint8Array, Uint8Array> {
  return {
    encode: (message) => message,
    decode: (raw) => raw,
  };
}

export interface EncryptedChannelOptions<TOut, TIn = TOut> {
  relayBaseUrl: string;
  session: DerivedSession;
  role: RelayRole;
  codec: PayloadCodec<TOut, TIn>;
  /** Optional non-PII app slug sent in Layer 1 `join` frame (`^[a-z0-9][a-z0-9-]{1,31}$`). */
  app?: string;
  /** Optional API key sent in Layer 1 `join` frame when required by the relay. */
  apiKey?: string;
  keepAliveMs?: number;
  maxFrameBytes?: number;
  maxReconnectDelayMs?: number;
  webSocketFactory?: WebSocketFactory;
  onStateChange?: (state: ConnectionState) => void;
  onJoined?: (info: JoinedInfo) => void;
  onPeerCount?: (peers: number) => void;
  onMessage?: (message: TIn, fromPeerId: string) => void;
  onDecryptError?: (error: unknown, fromPeerId: string) => void;
  onDecodeError?: (error: unknown, fromPeerId: string) => void;
  onExpired?: (reason: string) => void;
  onError?: (code: RelayErrorCode, message: string) => void;
}

export class EncryptedChannel<TOut, TIn = TOut> {
  private readonly session: DerivedSession;
  private readonly codec: PayloadCodec<TOut, TIn>;
  private readonly transport: RelayTransport;
  private readonly onMessage?: (message: TIn, fromPeerId: string) => void;
  private readonly onDecryptError?: (error: unknown, fromPeerId: string) => void;
  private readonly onDecodeError?: (error: unknown, fromPeerId: string) => void;

  constructor(options: EncryptedChannelOptions<TOut, TIn>) {
    this.session = options.session;
    this.codec = options.codec;
    this.onMessage = options.onMessage;
    this.onDecryptError = options.onDecryptError;
    this.onDecodeError = options.onDecodeError;

    this.transport = new RelayTransport({
      relayBaseUrl: options.relayBaseUrl,
      room: options.session.rendezvousId,
      role: options.role,
      app: options.app,
      apiKey: options.apiKey,
      keepAliveMs: options.keepAliveMs,
      maxFrameBytes: options.maxFrameBytes,
      maxReconnectDelayMs: options.maxReconnectDelayMs,
      webSocketFactory: options.webSocketFactory,
      onStateChange: options.onStateChange,
      onJoined: options.onJoined,
      onPeerCount: options.onPeerCount,
      onExpired: options.onExpired,
      onError: options.onError,
      onRelayFrame: (frame, fromPeerId) => {
        void this.handleEncryptedFrame(frame, fromPeerId);
      },
    });
  }

  public get currentState(): ConnectionState {
    return this.transport.currentState;
  }

  public get currentPeerId(): string | null {
    return this.transport.currentPeerId;
  }

  public get derivedSession(): DerivedSession {
    return this.session;
  }

  public connect(): void {
    this.transport.connect();
  }

  public async send(message: TOut): Promise<boolean> {
    if (
      this.transport.currentState === 'expired' ||
      this.transport.currentState === 'closed'
    ) {
      return false;
    }

    const encoded = this.codec.encode(message);
    const plaintextBytes = typeof encoded === 'string' ? textEncoder.encode(encoded) : encoded;
    const encrypted = await encryptBytes(
      this.session.sessionKey,
      this.session.rendezvousId,
      plaintextBytes,
    );
    return this.transport.sendEncryptedFrame(encrypted);
  }

  /**
   * Host-only rotation/teardown:
   * 1. Optionally encrypts and broadcasts an app-defined goodbye message (e.g. `session_rotated`).
   * 2. Sends Layer 1 `expire_room` with optional `reason`.
   * 3. Closes socket cleanly without reconnecting.
   */
  public async expireAndClose(
    beforeExpireMessage?: TOut,
    reason?: string,
    gracePeriodMs?: number,
  ): Promise<void> {
    let beforeExpireFrame;
    if (beforeExpireMessage !== undefined) {
      try {
        const encoded = this.codec.encode(beforeExpireMessage);
        const plaintextBytes = typeof encoded === 'string' ? textEncoder.encode(encoded) : encoded;
        beforeExpireFrame = await encryptBytes(
          this.session.sessionKey,
          this.session.rendezvousId,
          plaintextBytes,
        );
      } catch {
        // Best-effort goodbye; still proceed to expire the room on the relay
      }
    }
    await this.transport.expireRoom({
      reason,
      beforeExpireFrame,
      gracePeriodMs,
    });
  }

  /**
   * Allows Layer 3 handlers to immediately transition this channel into terminal expired state
   * (for example, upon receiving an app-defined E2EE `session_rotated` notice).
   */
  public markExpired(reason: string): void {
    this.transport.markExpired(reason);
  }

  public close(): void {
    this.transport.close();
  }

  private async handleEncryptedFrame(
    frame: { iv: string; ct: string },
    fromPeerId: string,
  ): Promise<void> {
    let plaintext: Uint8Array;
    try {
      plaintext = await decryptBytes(this.session.sessionKey, this.session.rendezvousId, frame);
    } catch (err) {
      this.onDecryptError?.(err, fromPeerId);
      return;
    }

    let decoded: TIn;
    try {
      decoded = this.codec.decode(plaintext);
    } catch (err) {
      this.onDecodeError?.(err, fromPeerId);
      return;
    }

    this.onMessage?.(decoded, fromPeerId);
  }
}
