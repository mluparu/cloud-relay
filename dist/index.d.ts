/**
 * Cloud Relay Layer 2 Cryptographic Primitives
 *
 * Uses native WebCrypto (crypto.subtle) in secure contexts (HTTPS / localhost / Node)
 * and transparently falls back to pure-JS @noble/hashes + @noble/ciphers when
 * crypto.subtle is unavailable (e.g., plain HTTP over LAN IPs on mobile browsers):
 * - HKDF-SHA256 key derivation (salt=UTF-8(appDomain), info="room-id" / "e2ee-key")
 * - AES-256-GCM message encryption with RendezvousID UTF-8 bytes as AAD
 * - AES-256-GCM ephemeral blob encryption with per-file 32-byte key + 12-byte IV, empty AAD
 */
declare const HKDF_INFO_ROOM_ID = "room-id";
declare const HKDF_INFO_E2EE_KEY = "e2ee-key";
declare const SECRET_BYTE_LENGTH = 32;
declare const IV_BYTE_LENGTH = 12;
type SessionCryptoKey = CryptoKey | Uint8Array;
interface DerivedSession {
    readonly appDomain: string;
    readonly secretBytes: Uint8Array;
    readonly secretB64u: string;
    readonly rendezvousId: string;
    readonly sessionKeyRaw: Uint8Array;
    readonly sessionKey: SessionCryptoKey;
}
interface EncryptedFrame {
    iv: string;
    ct: string;
}
interface EncryptedBlobResult {
    ciphertext: Uint8Array;
    fileKeyB64: string;
    ivB64: string;
}
/**
 * Test-only hook to exercise the pure-JS @noble fallback in environments where crypto.subtle exists.
 */
declare function _setForceJsCryptoFallbackForTests(force: boolean): void;
declare function randomBytes(length: number): Uint8Array;
declare function bytesToHex(bytes: Uint8Array): string;
declare function hexToBytes(hex: string): Uint8Array;
/**
 * Standard base64 encoding (chunked to avoid call stack limits on large buffers).
 */
declare function bytesToBase64(bytes: Uint8Array): string;
/**
 * Standard base64 decoding.
 */
declare function base64ToBytes(b64: string): Uint8Array;
/**
 * URL-safe base64 without '=' padding (RFC 4648 Section 5).
 */
declare function bytesToBase64Url(bytes: Uint8Array): string;
/**
 * Decodes URL-safe base64 (with or without '=' padding).
 */
declare function base64UrlToBytes(b64u: string): Uint8Array;
declare function generateSessionSecret(): {
    bytes: Uint8Array;
    b64u: string;
};
declare function generateHostControlSecret(): string;
/**
 * Derives RendezvousID (base64url) and AES-256-GCM SessionKey from raw 32-byte SessionSecret
 * using HKDF-SHA256 with app-scoped domain separation (`salt = UTF-8(appDomain)`).
 */
declare function deriveSession(secretInput: Uint8Array | string, appDomain: string): Promise<DerivedSession>;
/**
 * Encrypts raw plaintext bytes using AES-256-GCM with SessionKey and RendezvousID as UTF-8 AAD.
 * Optional explicitIv is supported for deterministic test-vector verification.
 */
declare function encryptBytes(sessionKey: SessionCryptoKey, rendezvousId: string, plaintextBytes: Uint8Array, explicitIv?: Uint8Array): Promise<EncryptedFrame>;
/**
 * Decrypts a base64 { iv, ct } frame back to raw plaintext bytes using SessionKey and RendezvousID as AAD.
 */
declare function decryptBytes(sessionKey: SessionCryptoKey, rendezvousId: string, frame: EncryptedFrame): Promise<Uint8Array>;
/**
 * Encrypts a UTF-8 plaintext string using AES-256-GCM with SessionKey and RendezvousID as AAD.
 */
declare function encryptMessageText(sessionKey: SessionCryptoKey, rendezvousId: string, plaintextUtf8: string, explicitIv?: Uint8Array): Promise<EncryptedFrame>;
/**
 * Decrypts a base64 { iv, ct } frame back to a UTF-8 string using SessionKey and RendezvousID as AAD.
 */
declare function decryptMessageText(sessionKey: SessionCryptoKey, rendezvousId: string, frame: EncryptedFrame): Promise<string>;
declare function encryptJsonMessage<T>(sessionKey: SessionCryptoKey, rendezvousId: string, payload: T): Promise<EncryptedFrame>;
declare function decryptJsonMessage<T>(sessionKey: SessionCryptoKey, rendezvousId: string, frame: EncryptedFrame): Promise<T>;
/**
 * Encrypts binary blob bytes using fresh random 32-byte fileKey + 12-byte IV, AES-256-GCM, NO AAD.
 */
declare function encryptBlob(plaintextBytes: Uint8Array, explicitKey?: Uint8Array, explicitIv?: Uint8Array): Promise<EncryptedBlobResult>;
/**
 * Decrypts binary ciphertext bytes using base64 fileKey + base64 iv, AES-256-GCM, NO AAD.
 */
declare function decryptBlob(ciphertextBytes: Uint8Array, fileKeyB64: string, ivB64: string): Promise<Uint8Array>;

/**
 * Cloud Relay URL Resolution & Fragment Pairing Helpers
 *
 * Strictly separates `pairingBaseUrl` (app companion origin) from `relayBaseUrl`
 * (cloud-relay HTTP/WS origin). Never transmits `#s=` to any server.
 */
interface ParsedPairingFragment {
    secretB64u: string;
    expiresAtMs: number | null;
    isExpired: boolean;
    relayHttpBase: string;
    relayWsUrl: string;
    usedRelayOverride: boolean;
}
interface BuildPairingUrlParams {
    pairingBaseUrl: string;
    secretB64u: string;
    expiresAtMs?: number | null;
    relayOverride?: string | null;
}
interface ParsePairingFragmentOptions {
    defaultRelayBaseUrl: string;
    /**
     * Optional page origin (e.g. `window.location.origin`) used to reject insecure
     * `http:`/`ws:` `#r=` overrides on `https:` pages (except localhost/loopback).
     */
    pageOrigin?: string;
    nowMs?: number;
}
declare function stripTrailingSlash(url: string): string;
declare function httpBaseToWsUrl(httpBase: string): string;
declare function wsUrlToHttpBase(wsUrl: string): string;
/**
 * Resolves a relative `/api/...` URL against the relay HTTP origin,
 * or returns absolute `http://` / `https://` URLs directly.
 */
declare function resolveRelayUrl(urlOrPath: string, relayHttpBase: string): string;
/**
 * Validates that a relay URL override uses `http(s)`/`ws(s)`, contains no embedded
 * credentials, and does not downgrade security on an `https:` page (except loopback).
 */
declare function isSafeRelayUrl(raw: string, pageOrigin?: string): boolean;
/**
 * Builds a fragment pairing URL `<pairingBaseUrl>/#s=<secretB64u>[&e=<expiresAtMs>][&r=<relayOverride>]`.
 */
declare function buildPairingUrl(params: BuildPairingUrlParams): string;
/**
 * Parses URL hash fragment `#s=<SessionSecretB64Url>[&e=<ExpiresAtUnixMs>][&r=<relayUrl>][&ws=<wsUrl>]`.
 * Rejects malformed secrets, non-HTTP/WS schemes, credentialed URLs, and insecure mixed-content overrides.
 */
declare function parsePairingFragment(hash: string, options: ParsePairingFragmentOptions): ParsedPairingFragment | null;

/**
 * Cloud Relay Layer 1 Wire Transport (WebSocket `/ws` + HTTP `/api/config`)
 *
 * Payload-agnostic transport: handles WS framing, join (host & guest), optional `app` / `apiKey` /
 * `maxPeers`, 25s ping keepalive, exponential backoff reconnect, 64 KB pre-send frame guard,
 * and terminal close handling (`4100` expired, `1008` policy violation, `1009` frame too large).
 */

declare const PROTOCOL_VERSION = 1;
declare const DEFAULT_MAX_WS_FRAME_BYTES = 65536;
declare const DEFAULT_KEEPALIVE_MS = 25000;
declare const WS_CLOSE_ROOM_EXPIRED = 4100;
declare const WS_CLOSE_POLICY_VIOLATION = 1008;
declare const WS_CLOSE_MESSAGE_TOO_BIG = 1009;
type ConnectionState = 'connecting' | 'connected' | 'reconnecting' | 'expired' | 'closed';
type RelayRole = {
    role: 'host';
    hostSecret: string;
    maxPeers?: number;
} | {
    role: 'guest';
};
type RelayErrorCode = 'room_full' | 'rate_limited' | 'frame_too_large' | 'invalid_message' | 'unauthorized' | 'quota_exceeded' | (string & {});
type ClientRelayFrame = {
    t: 'join';
    room: string;
    role: 'host' | 'guest';
    app?: string;
    apiKey?: string;
    hostSecret?: string;
    maxPeers?: number;
} | {
    t: 'relay';
    iv: string;
    ct: string;
} | {
    t: 'expire_room';
    hostSecret: string;
    reason?: string;
} | {
    t: 'ping';
};
type ServerRelayFrame = {
    t: 'joined';
    peerId: string;
    peers: number;
    maxPeers: number;
} | {
    t: 'peer_count';
    peers: number;
} | {
    t: 'relay';
    from: string;
    iv: string;
    ct: string;
} | {
    t: 'room_expired';
    reason: string;
} | {
    t: 'error';
    code: RelayErrorCode;
    message: string;
} | {
    t: 'pong';
};
interface JoinedInfo {
    peerId: string;
    peers: number;
    maxPeers: number;
}
interface RelayServerConfig {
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
interface WebSocketLike {
    readonly readyState: number;
    onopen: ((event: unknown) => void) | null;
    onmessage: ((event: {
        data: unknown;
    }) => void) | null;
    onerror: ((event: unknown) => void) | null;
    onclose: ((event: {
        code: number;
        reason?: string;
    }) => void) | null;
    send(data: string): void;
    close(code?: number, reason?: string): void;
}
type WebSocketFactory = (url: string) => WebSocketLike;
interface RelayTransportOptions {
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
declare class RelayTransport {
    private readonly options;
    private readonly wsUrl;
    private readonly keepAliveMs;
    private readonly maxFrameBytes;
    private readonly maxReconnectDelayMs;
    private readonly wsFactory;
    private ws;
    private state;
    private generation;
    private closedIntentionally;
    private expired;
    private terminalClosed;
    private reconnectAttempts;
    private reconnectTimer;
    private pingTimer;
    private peerId;
    constructor(options: RelayTransportOptions);
    get currentState(): ConnectionState;
    get currentPeerId(): string | null;
    connect(): void;
    /**
     * Sends an encrypted `{ iv, ct }` relay frame, enforcing `maxFrameBytes` before sending.
     */
    sendEncryptedFrame(frame: EncryptedFrame): boolean;
    /**
     * Host-only: optionally flushes a final encrypted frame, sends `expire_room` with `hostSecret`,
     * waits briefly for flush, and closes cleanly without reconnecting.
     */
    expireRoom(options?: {
        reason?: string;
        beforeExpireFrame?: EncryptedFrame;
        gracePeriodMs?: number;
    }): Promise<void>;
    /**
     * Transitions the transport into terminal `expired` state with zero reconnects.
     * Useful both internally (on `4100` / `room_expired`) and from Layer 3 app-level rotation notices.
     */
    markExpired(reason: string): void;
    close(): void;
    private buildJoinFrame;
    private handleServerMessage;
    private sendRaw;
    private startPing;
    private stopPing;
    private scheduleReconnect;
    private closeSocketOnly;
    private safeClose;
    private clearTimers;
    private setState;
}
declare function fetchRelayConfig(relayBaseUrl: string, options?: {
    fetchImpl?: typeof fetch;
    signal?: AbortSignal;
}): Promise<RelayServerConfig | null>;

/**
 * Cloud Relay Layer 2 -> Layer 3 Encrypted Channel & Pluggable Payload Codecs
 *
 * Bridges Layer 1 (RelayTransport) and Layer 2 (AES-256-GCM AEAD) with any
 * app-defined Layer 3 message schema via `PayloadCodec<TOut, TIn>`.
 */

interface PayloadCodec<TOut, TIn = TOut> {
    encode(message: TOut): Uint8Array | string;
    decode(raw: Uint8Array): TIn;
}
/**
 * Standard UTF-8 JSON codec with an optional runtime schema validator / parser.
 */
declare function jsonCodec<TOut, TIn = TOut>(validate?: (parsed: unknown) => TIn): PayloadCodec<TOut, TIn>;
/**
 * Raw UTF-8 text codec for custom string-based Layer 3 formats.
 */
declare function utf8TextCodec(): PayloadCodec<string, string>;
/**
 * Raw binary codec for MessagePack, CBOR, Protobuf, or custom binary Layer 3 formats.
 */
declare function bytesCodec(): PayloadCodec<Uint8Array, Uint8Array>;
interface EncryptedChannelOptions<TOut, TIn = TOut> {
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
declare class EncryptedChannel<TOut, TIn = TOut> {
    private readonly session;
    private readonly codec;
    private readonly transport;
    private readonly onMessage?;
    private readonly onDecryptError?;
    private readonly onDecodeError?;
    constructor(options: EncryptedChannelOptions<TOut, TIn>);
    get currentState(): ConnectionState;
    get currentPeerId(): string | null;
    get derivedSession(): DerivedSession;
    connect(): void;
    send(message: TOut): Promise<boolean>;
    /**
     * Host-only rotation/teardown:
     * 1. Optionally encrypts and broadcasts an app-defined goodbye message (e.g. `session_rotated`).
     * 2. Sends Layer 1 `expire_room` with optional `reason`.
     * 3. Closes socket cleanly without reconnecting.
     */
    expireAndClose(beforeExpireMessage?: TOut, reason?: string, gracePeriodMs?: number): Promise<void>;
    /**
     * Allows Layer 3 handlers to immediately transition this channel into terminal expired state
     * (for example, upon receiving an app-defined E2EE `session_rotated` notice).
     */
    markExpired(reason: string): void;
    close(): void;
    private handleEncryptedFrame;
}

/**
 * Cloud Relay Layer 2 Ephemeral E2EE Blob Client
 *
 * Operates strictly on raw `Uint8Array` bytes (zero DOM/Canvas/Image coupling):
 * - Upload: AES-256-GCM encrypt (fresh 32B key + 12B IV, no AAD) -> POST /api/blobs/upload-grant -> PUT ciphertext
 * - Download: expiry check -> GET ciphertext -> 403/404/410 => BlobExpiredError -> AES-256-GCM decrypt
 */
declare const DEFAULT_MAX_CIPHERTEXT_BYTES: number;
declare class BlobExpiredError extends Error {
    constructor(message?: string);
}
declare class BlobUnauthorizedError extends Error {
    constructor(message?: string);
}
declare class BlobRateLimitedError extends Error {
    constructor(message?: string);
}
declare class BlobTooLargeError extends Error {
    constructor(message?: string);
}
interface UploadGrantResponse {
    blobId: string;
    uploadUrl: string;
    downloadUrl: string;
    uploadMethod?: string;
    uploadHeaders?: Record<string, string>;
    expiresAt?: string;
    expiresAtMs?: number;
}
interface EncryptedBlobRef {
    blobId: string;
    downloadUrl: string;
    fileKeyB64: string;
    ivB64: string;
    ciphertextBytes: number;
    expiresAtMs: number;
}
interface BlobDownloadDescriptor {
    downloadUrl: string;
    fileKeyB64: string;
    ivB64: string;
    expiresAtMs?: number | null;
}
type BlobUploadStage = 'encrypting' | 'requesting_grant' | 'uploading';
interface BlobClientOptions {
    /** Default non-PII app slug sent on `/api/blobs/upload-grant`. */
    app?: string;
    /** Default API key sent in `X-Api-Key` header on `/api/blobs/upload-grant`. */
    apiKey?: string;
    fetchImpl?: typeof fetch;
    defaultMaxCiphertextBytes?: number;
}
interface UploadEncryptedOptions {
    app?: string;
    apiKey?: string;
    ttlSeconds?: number;
    signal?: AbortSignal;
    onStage?: (stage: BlobUploadStage) => void;
}
interface DownloadDecryptedOptions {
    signal?: AbortSignal;
    maxCiphertextBytes?: number;
    nowMs?: number;
}
declare class BlobClient {
    private readonly relayBaseUrl;
    private readonly defaultApp?;
    private readonly defaultApiKey?;
    private readonly fetchFn;
    private readonly defaultMaxCiphertextBytes;
    constructor(relayBaseUrl: string, options?: BlobClientOptions);
    uploadEncrypted(room: string, plaintext: Uint8Array, options?: UploadEncryptedOptions): Promise<EncryptedBlobRef>;
    downloadDecrypted(ref: BlobDownloadDescriptor, options?: DownloadDecryptedOptions): Promise<Uint8Array>;
}

export { BlobClient, type BlobClientOptions, type BlobDownloadDescriptor, BlobExpiredError, BlobRateLimitedError, BlobTooLargeError, BlobUnauthorizedError, type BlobUploadStage, type BuildPairingUrlParams, type ClientRelayFrame, type ConnectionState, DEFAULT_KEEPALIVE_MS, DEFAULT_MAX_CIPHERTEXT_BYTES, DEFAULT_MAX_WS_FRAME_BYTES, type DerivedSession, type DownloadDecryptedOptions, type EncryptedBlobRef, type EncryptedBlobResult, EncryptedChannel, type EncryptedChannelOptions, type EncryptedFrame, HKDF_INFO_E2EE_KEY, HKDF_INFO_ROOM_ID, IV_BYTE_LENGTH, type JoinedInfo, PROTOCOL_VERSION, type ParsePairingFragmentOptions, type ParsedPairingFragment, type PayloadCodec, type RelayErrorCode, type RelayRole, type RelayServerConfig, RelayTransport, type RelayTransportOptions, SECRET_BYTE_LENGTH, type ServerRelayFrame, type SessionCryptoKey, type UploadEncryptedOptions, type UploadGrantResponse, WS_CLOSE_MESSAGE_TOO_BIG, WS_CLOSE_POLICY_VIOLATION, WS_CLOSE_ROOM_EXPIRED, type WebSocketFactory, type WebSocketLike, _setForceJsCryptoFallbackForTests, base64ToBytes, base64UrlToBytes, buildPairingUrl, bytesCodec, bytesToBase64, bytesToBase64Url, bytesToHex, decryptBlob, decryptBytes, decryptJsonMessage, decryptMessageText, deriveSession, encryptBlob, encryptBytes, encryptJsonMessage, encryptMessageText, fetchRelayConfig, generateHostControlSecret, generateSessionSecret, hexToBytes, httpBaseToWsUrl, isSafeRelayUrl, jsonCodec, parsePairingFragment, randomBytes, resolveRelayUrl, stripTrailingSlash, utf8TextCodec, wsUrlToHttpBase };
