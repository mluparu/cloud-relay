import { gcm } from '@noble/ciphers/aes.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';

// src/crypto.ts
var HKDF_INFO_ROOM_ID = "room-id";
var HKDF_INFO_E2EE_KEY = "e2ee-key";
var SECRET_BYTE_LENGTH = 32;
var IV_BYTE_LENGTH = 12;
var textEncoder = new TextEncoder();
var textDecoder = new TextDecoder();
var forceJsFallbackForTests = false;
function _setForceJsCryptoFallbackForTests(force) {
  forceJsFallbackForTests = force;
}
function getSubtleOrNull() {
  if (forceJsFallbackForTests) {
    return null;
  }
  return globalThis.crypto?.subtle ?? null;
}
function isRawKey(key) {
  return key instanceof Uint8Array;
}
function toBufferSource(bytes) {
  if (bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength && bytes.buffer instanceof ArrayBuffer) {
    return bytes.buffer;
  }
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}
function randomBytes(length) {
  const bytes = new Uint8Array(length);
  const MAX_CHUNK = 65536;
  for (let offset = 0; offset < length; offset += MAX_CHUNK) {
    globalThis.crypto.getRandomValues(
      bytes.subarray(offset, Math.min(offset + MAX_CHUNK, length))
    );
  }
  return bytes;
}
function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}
function hexToBytes(hex) {
  const clean = hex.trim().toLowerCase();
  if (clean.length % 2 !== 0 || !/^[0-9a-f]*$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}
function bytesToBase64(bytes) {
  const CHUNK_SIZE = 32768;
  let binary = "";
  for (let i = 0; i < bytes.length; i += CHUNK_SIZE) {
    const slice = bytes.subarray(i, Math.min(i + CHUNK_SIZE, bytes.length));
    let chunk = "";
    for (let j = 0; j < slice.length; j++) {
      chunk += String.fromCharCode(slice[j]);
    }
    binary += chunk;
  }
  return btoa(binary);
}
function base64ToBytes(b64) {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}
function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function base64UrlToBytes(b64u) {
  const normalized = b64u.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - normalized.length % 4) % 4;
  return base64ToBytes(normalized + "=".repeat(padLen));
}
function generateSessionSecret() {
  const bytes = randomBytes(SECRET_BYTE_LENGTH);
  return { bytes, b64u: bytesToBase64Url(bytes) };
}
function generateHostControlSecret() {
  return bytesToBase64Url(randomBytes(SECRET_BYTE_LENGTH));
}
async function deriveSession(secretInput, appDomain) {
  const trimmedDomain = appDomain.trim();
  if (!trimmedDomain) {
    throw new Error("appDomain must be a non-empty string for HKDF domain separation");
  }
  const secretBytes = typeof secretInput === "string" ? base64UrlToBytes(secretInput) : new Uint8Array(secretInput);
  if (secretBytes.byteLength !== SECRET_BYTE_LENGTH) {
    throw new Error(
      `SessionSecret must be exactly ${SECRET_BYTE_LENGTH} bytes (got ${secretBytes.byteLength})`
    );
  }
  const saltBytes = textEncoder.encode(trimmedDomain);
  const roomInfoBytes = textEncoder.encode(HKDF_INFO_ROOM_ID);
  const keyInfoBytes = textEncoder.encode(HKDF_INFO_E2EE_KEY);
  const subtle = getSubtleOrNull();
  if (!subtle) {
    const roomIdBytes2 = hkdf(sha256, secretBytes, saltBytes, roomInfoBytes, 32);
    const sessionKeyRaw2 = hkdf(sha256, secretBytes, saltBytes, keyInfoBytes, 32);
    return {
      appDomain: trimmedDomain,
      secretBytes,
      secretB64u: bytesToBase64Url(secretBytes),
      rendezvousId: bytesToBase64Url(roomIdBytes2),
      sessionKeyRaw: sessionKeyRaw2,
      sessionKey: new Uint8Array(sessionKeyRaw2)
    };
  }
  const ikmKey = await subtle.importKey("raw", toBufferSource(secretBytes), "HKDF", false, [
    "deriveBits"
  ]);
  const [roomIdBits, sessionKeyBits] = await Promise.all([
    subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: toBufferSource(saltBytes),
        info: toBufferSource(roomInfoBytes)
      },
      ikmKey,
      256
    ),
    subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: toBufferSource(saltBytes),
        info: toBufferSource(keyInfoBytes)
      },
      ikmKey,
      256
    )
  ]);
  const roomIdBytes = new Uint8Array(roomIdBits);
  const sessionKeyRaw = new Uint8Array(sessionKeyBits);
  const rendezvousId = bytesToBase64Url(roomIdBytes);
  const sessionKey = await subtle.importKey(
    "raw",
    toBufferSource(sessionKeyRaw),
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
  return {
    appDomain: trimmedDomain,
    secretBytes,
    secretB64u: bytesToBase64Url(secretBytes),
    rendezvousId,
    sessionKeyRaw,
    sessionKey
  };
}
async function encryptBytes(sessionKey, rendezvousId, plaintextBytes, explicitIv) {
  const ivBytes = explicitIv ?? randomBytes(IV_BYTE_LENGTH);
  if (ivBytes.byteLength !== IV_BYTE_LENGTH) {
    throw new Error(`AES-GCM IV must be ${IV_BYTE_LENGTH} bytes (got ${ivBytes.byteLength})`);
  }
  const aadBytes = textEncoder.encode(rendezvousId);
  const subtle = getSubtleOrNull();
  if (isRawKey(sessionKey) || !subtle) {
    if (!isRawKey(sessionKey)) {
      throw new Error("Cannot use a WebCrypto CryptoKey when crypto.subtle is unavailable.");
    }
    const encryptedBytes = gcm(sessionKey, ivBytes, aadBytes).encrypt(plaintextBytes);
    return {
      iv: bytesToBase64(ivBytes),
      ct: bytesToBase64(encryptedBytes)
    };
  }
  const encryptedBuf = await subtle.encrypt(
    {
      name: "AES-GCM",
      iv: toBufferSource(ivBytes),
      additionalData: toBufferSource(aadBytes),
      tagLength: 128
    },
    sessionKey,
    toBufferSource(plaintextBytes)
  );
  return {
    iv: bytesToBase64(ivBytes),
    ct: bytesToBase64(new Uint8Array(encryptedBuf))
  };
}
async function decryptBytes(sessionKey, rendezvousId, frame) {
  const ivBytes = base64ToBytes(frame.iv);
  if (ivBytes.byteLength !== IV_BYTE_LENGTH) {
    throw new Error(`Invalid AES-GCM IV length: ${ivBytes.byteLength}`);
  }
  const ctBytes = base64ToBytes(frame.ct);
  const aadBytes = textEncoder.encode(rendezvousId);
  const subtle = getSubtleOrNull();
  if (isRawKey(sessionKey) || !subtle) {
    if (!isRawKey(sessionKey)) {
      throw new Error("Cannot use a WebCrypto CryptoKey when crypto.subtle is unavailable.");
    }
    return gcm(sessionKey, ivBytes, aadBytes).decrypt(ctBytes);
  }
  const decryptedBuf = await subtle.decrypt(
    {
      name: "AES-GCM",
      iv: toBufferSource(ivBytes),
      additionalData: toBufferSource(aadBytes),
      tagLength: 128
    },
    sessionKey,
    toBufferSource(ctBytes)
  );
  return new Uint8Array(decryptedBuf);
}
async function encryptMessageText(sessionKey, rendezvousId, plaintextUtf8, explicitIv) {
  return encryptBytes(sessionKey, rendezvousId, textEncoder.encode(plaintextUtf8), explicitIv);
}
async function decryptMessageText(sessionKey, rendezvousId, frame) {
  const bytes = await decryptBytes(sessionKey, rendezvousId, frame);
  return textDecoder.decode(bytes);
}
async function encryptJsonMessage(sessionKey, rendezvousId, payload) {
  return encryptMessageText(sessionKey, rendezvousId, JSON.stringify(payload));
}
async function decryptJsonMessage(sessionKey, rendezvousId, frame) {
  const text = await decryptMessageText(sessionKey, rendezvousId, frame);
  return JSON.parse(text);
}
async function encryptBlob(plaintextBytes, explicitKey, explicitIv) {
  const keyBytes = explicitKey ?? randomBytes(SECRET_BYTE_LENGTH);
  const ivBytes = explicitIv ?? randomBytes(IV_BYTE_LENGTH);
  if (keyBytes.byteLength !== SECRET_BYTE_LENGTH) {
    throw new Error(`Blob fileKey must be ${SECRET_BYTE_LENGTH} bytes (got ${keyBytes.byteLength})`);
  }
  if (ivBytes.byteLength !== IV_BYTE_LENGTH) {
    throw new Error(`Blob IV must be ${IV_BYTE_LENGTH} bytes (got ${ivBytes.byteLength})`);
  }
  const subtle = getSubtleOrNull();
  if (!subtle) {
    const encryptedBytes = gcm(keyBytes, ivBytes).encrypt(plaintextBytes);
    return {
      ciphertext: encryptedBytes,
      fileKeyB64: bytesToBase64(keyBytes),
      ivB64: bytesToBase64(ivBytes)
    };
  }
  const cryptoKey = await subtle.importKey(
    "raw",
    toBufferSource(keyBytes),
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"]
  );
  const encryptedBuf = await subtle.encrypt(
    {
      name: "AES-GCM",
      iv: toBufferSource(ivBytes),
      tagLength: 128
    },
    cryptoKey,
    toBufferSource(plaintextBytes)
  );
  return {
    ciphertext: new Uint8Array(encryptedBuf),
    fileKeyB64: bytesToBase64(keyBytes),
    ivB64: bytesToBase64(ivBytes)
  };
}
async function decryptBlob(ciphertextBytes, fileKeyB64, ivB64) {
  const keyBytes = base64ToBytes(fileKeyB64);
  const ivBytes = base64ToBytes(ivB64);
  if (keyBytes.byteLength !== SECRET_BYTE_LENGTH) {
    throw new Error(`Invalid blob fileKey length: ${keyBytes.byteLength}`);
  }
  if (ivBytes.byteLength !== IV_BYTE_LENGTH) {
    throw new Error(`Invalid blob IV length: ${ivBytes.byteLength}`);
  }
  const subtle = getSubtleOrNull();
  if (!subtle) {
    return gcm(keyBytes, ivBytes).decrypt(ciphertextBytes);
  }
  const cryptoKey = await subtle.importKey(
    "raw",
    toBufferSource(keyBytes),
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );
  const decryptedBuf = await subtle.decrypt(
    {
      name: "AES-GCM",
      iv: toBufferSource(ivBytes),
      tagLength: 128
    },
    cryptoKey,
    toBufferSource(ciphertextBytes)
  );
  return new Uint8Array(decryptedBuf);
}

// src/pairing.ts
function stripTrailingSlash(url) {
  return url.trim().replace(/\/+$/, "");
}
function httpBaseToWsUrl(httpBase) {
  const clean = stripTrailingSlash(httpBase);
  if (/^wss?:\/\//i.test(clean)) {
    return /\/ws$/i.test(clean) ? clean : `${clean}/ws`;
  }
  const wsBase = clean.replace(/^http:\/\//i, "ws://").replace(/^https:\/\//i, "wss://");
  return /\/ws$/i.test(wsBase) ? wsBase : `${wsBase}/ws`;
}
function wsUrlToHttpBase(wsUrl) {
  const clean = stripTrailingSlash(wsUrl).replace(/\/ws$/i, "");
  return clean.replace(/^ws:\/\//i, "http://").replace(/^wss:\/\//i, "https://");
}
function resolveRelayUrl(urlOrPath, relayHttpBase) {
  const trimmed = urlOrPath.trim();
  if (/^https?:\/\//i.test(trimmed)) {
    return trimmed;
  }
  const base = stripTrailingSlash(relayHttpBase);
  const path = trimmed.startsWith("/") ? trimmed : `/${trimmed}`;
  return `${base}${path}`;
}
function isLoopbackHost(hostname) {
  const lower = hostname.toLowerCase();
  return lower === "localhost" || lower === "127.0.0.1" || lower === "::1" || lower === "[::1]";
}
function isSafeRelayUrl(raw, pageOrigin) {
  try {
    const parsed = new URL(raw);
    const allowedScheme = parsed.protocol === "http:" || parsed.protocol === "https:" || parsed.protocol === "ws:" || parsed.protocol === "wss:";
    if (!allowedScheme) {
      return false;
    }
    if (parsed.username || parsed.password) {
      return false;
    }
    if (pageOrigin) {
      try {
        const page = new URL(pageOrigin);
        const isPageHttps = page.protocol === "https:";
        const isInsecureTarget = parsed.protocol === "http:" || parsed.protocol === "ws:";
        if (isPageHttps && isInsecureTarget && !isLoopbackHost(parsed.hostname)) {
          return false;
        }
      } catch {
      }
    }
    return true;
  } catch {
    return false;
  }
}
function buildPairingUrl(params) {
  const base = stripTrailingSlash(params.pairingBaseUrl);
  const parts = [`s=${encodeURIComponent(params.secretB64u)}`];
  if (typeof params.expiresAtMs === "number" && Number.isFinite(params.expiresAtMs) && params.expiresAtMs > 0) {
    parts.push(`e=${Math.floor(params.expiresAtMs)}`);
  }
  if (params.relayOverride && params.relayOverride.trim()) {
    parts.push(`r=${encodeURIComponent(stripTrailingSlash(params.relayOverride))}`);
  }
  return `${base}/#${parts.join("&")}`;
}
function parsePairingFragment(hash, options) {
  const trimmed = hash.startsWith("#") ? hash.slice(1) : hash;
  if (!trimmed) return null;
  const params = new URLSearchParams(trimmed);
  const secretB64u = params.get("s")?.trim();
  if (!secretB64u) return null;
  if (!/^[A-Za-z0-9_-]{43}$/.test(secretB64u)) {
    return null;
  }
  try {
    const decoded = base64UrlToBytes(secretB64u);
    if (decoded.byteLength !== SECRET_BYTE_LENGTH) return null;
  } catch {
    return null;
  }
  const nowMs = options.nowMs ?? Date.now();
  const rawExp = params.get("e");
  let expiresAtMs = null;
  if (rawExp !== null && /^\d+$/.test(rawExp.trim())) {
    const parsed = Number.parseInt(rawExp.trim(), 10);
    if (Number.isSafeInteger(parsed) && parsed > 0) {
      expiresAtMs = parsed;
    }
  }
  const isExpired = expiresAtMs !== null && nowMs > expiresAtMs;
  const customRelay = params.get("r")?.trim();
  const customWs = params.get("ws")?.trim();
  let relayHttpBase = stripTrailingSlash(options.defaultRelayBaseUrl);
  let relayWsUrl = httpBaseToWsUrl(relayHttpBase);
  let usedRelayOverride = false;
  if (customRelay && isSafeRelayUrl(customRelay, options.pageOrigin)) {
    relayHttpBase = stripTrailingSlash(
      /^wss?:\/\//i.test(customRelay) ? wsUrlToHttpBase(customRelay) : customRelay
    );
    relayWsUrl = httpBaseToWsUrl(relayHttpBase);
    usedRelayOverride = true;
  }
  if (customWs && isSafeRelayUrl(customWs, options.pageOrigin)) {
    relayWsUrl = httpBaseToWsUrl(customWs);
    if (!usedRelayOverride) {
      relayHttpBase = wsUrlToHttpBase(customWs);
    }
    usedRelayOverride = true;
  }
  return {
    secretB64u,
    expiresAtMs,
    isExpired,
    relayHttpBase,
    relayWsUrl,
    usedRelayOverride
  };
}

// src/transport.ts
var PROTOCOL_VERSION = 1;
var DEFAULT_MAX_WS_FRAME_BYTES = 65536;
var DEFAULT_KEEPALIVE_MS = 25e3;
var WS_CLOSE_ROOM_EXPIRED = 4100;
var WS_CLOSE_POLICY_VIOLATION = 1008;
var WS_CLOSE_MESSAGE_TOO_BIG = 1009;
var textEncoder2 = new TextEncoder();
var WS_CONNECTING = 0;
var WS_OPEN = 1;
var RelayTransport = class {
  options;
  wsUrl;
  keepAliveMs;
  maxFrameBytes;
  maxReconnectDelayMs;
  wsFactory;
  ws = null;
  state = "closed";
  generation = 0;
  closedIntentionally = false;
  expired = false;
  terminalClosed = false;
  reconnectAttempts = 0;
  reconnectTimer = null;
  pingTimer = null;
  peerId = null;
  constructor(options) {
    this.options = options;
    this.wsUrl = httpBaseToWsUrl(options.relayBaseUrl);
    this.keepAliveMs = options.keepAliveMs ?? DEFAULT_KEEPALIVE_MS;
    this.maxFrameBytes = options.maxFrameBytes ?? DEFAULT_MAX_WS_FRAME_BYTES;
    this.maxReconnectDelayMs = options.maxReconnectDelayMs ?? 8e3;
    this.wsFactory = options.webSocketFactory ?? ((url) => new WebSocket(url));
  }
  get currentState() {
    return this.state;
  }
  get currentPeerId() {
    return this.peerId;
  }
  connect() {
    if (this.closedIntentionally || this.expired || this.terminalClosed) return;
    const myGen = ++this.generation;
    this.clearTimers();
    this.closeSocketOnly();
    this.setState(this.reconnectAttempts === 0 ? "connecting" : "reconnecting");
    let socket;
    try {
      socket = this.wsFactory(this.wsUrl);
    } catch {
      this.scheduleReconnect(myGen);
      return;
    }
    this.ws = socket;
    socket.onopen = () => {
      if (this.generation !== myGen || this.ws !== socket || this.closedIntentionally || this.expired) {
        this.safeClose(socket, 1e3, "closing");
        return;
      }
      this.reconnectAttempts = 0;
      const joinFrame = this.buildJoinFrame();
      this.sendRaw(joinFrame);
      this.startPing(myGen);
    };
    socket.onmessage = (event) => {
      if (this.generation !== myGen || this.ws !== socket || this.expired) return;
      if (typeof event.data !== "string") return;
      this.handleServerMessage(myGen, event.data);
    };
    socket.onerror = () => {
    };
    socket.onclose = (event) => {
      if (this.generation !== myGen || this.ws !== socket) return;
      this.ws = null;
      this.stopPing();
      if (this.closedIntentionally || this.expired || this.terminalClosed) {
        return;
      }
      if (event.code === WS_CLOSE_ROOM_EXPIRED) {
        this.markExpired(event.reason || "room_expired");
        return;
      }
      if (event.code === WS_CLOSE_POLICY_VIOLATION || event.code === WS_CLOSE_MESSAGE_TOO_BIG) {
        this.terminalClosed = true;
        this.clearTimers();
        this.setState("closed");
        return;
      }
      this.scheduleReconnect(myGen);
    };
  }
  /**
   * Sends an encrypted `{ iv, ct }` relay frame, enforcing `maxFrameBytes` before sending.
   */
  sendEncryptedFrame(frame) {
    if (this.expired || this.closedIntentionally || this.terminalClosed) return false;
    if (!this.ws || this.ws.readyState !== WS_OPEN) return false;
    const wire = {
      t: "relay",
      iv: frame.iv,
      ct: frame.ct
    };
    const encoded = JSON.stringify(wire);
    const byteLength = textEncoder2.encode(encoded).byteLength;
    if (byteLength > this.maxFrameBytes) {
      this.options.onError?.(
        "frame_too_large",
        `Message exceeds ${this.maxFrameBytes} byte relay frame limit.`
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
  async expireRoom(options) {
    this.closedIntentionally = true;
    this.generation += 1;
    this.clearTimers();
    const socket = this.ws;
    if (socket && socket.readyState === WS_OPEN && this.options.role.role === "host") {
      try {
        if (options?.beforeExpireFrame) {
          const encoded = JSON.stringify({
            t: "relay",
            iv: options.beforeExpireFrame.iv,
            ct: options.beforeExpireFrame.ct
          });
          if (textEncoder2.encode(encoded).byteLength <= this.maxFrameBytes) {
            socket.send(encoded);
          }
        }
        const expireFrame = {
          t: "expire_room",
          hostSecret: this.options.role.hostSecret,
          ...options?.reason ? { reason: options.reason } : {}
        };
        socket.send(JSON.stringify(expireFrame));
      } catch {
      }
      const graceMs = options?.gracePeriodMs ?? 120;
      if (graceMs > 0) {
        await new Promise((resolve) => setTimeout(resolve, graceMs));
      }
    }
    this.closeSocketOnly();
    this.setState("closed");
  }
  /**
   * Transitions the transport into terminal `expired` state with zero reconnects.
   * Useful both internally (on `4100` / `room_expired`) and from Layer 3 app-level rotation notices.
   */
  markExpired(reason) {
    if (this.expired) return;
    this.expired = true;
    this.closedIntentionally = true;
    this.generation += 1;
    this.clearTimers();
    this.closeSocketOnly();
    this.setState("expired");
    this.options.onExpired?.(reason);
  }
  close() {
    this.closedIntentionally = true;
    this.generation += 1;
    this.clearTimers();
    this.closeSocketOnly();
    if (!this.expired) {
      this.setState("closed");
    }
  }
  buildJoinFrame() {
    const base = {
      t: "join",
      room: this.options.room,
      role: this.options.role.role
    };
    if (this.options.app) {
      base.app = this.options.app;
    }
    if (this.options.apiKey) {
      base.apiKey = this.options.apiKey;
    }
    if (this.options.role.role === "host") {
      base.hostSecret = this.options.role.hostSecret;
      if (typeof this.options.role.maxPeers === "number") {
        base.maxPeers = this.options.role.maxPeers;
      }
    }
    return base;
  }
  handleServerMessage(gen, rawText) {
    if (this.generation !== gen) return;
    let frame;
    try {
      frame = JSON.parse(rawText);
    } catch {
      return;
    }
    switch (frame.t) {
      case "joined": {
        this.peerId = frame.peerId;
        this.setState("connected");
        this.options.onJoined?.({
          peerId: frame.peerId,
          peers: frame.peers,
          maxPeers: frame.maxPeers
        });
        break;
      }
      case "peer_count": {
        this.options.onPeerCount?.(frame.peers);
        break;
      }
      case "relay": {
        if (typeof frame.iv === "string" && typeof frame.ct === "string") {
          this.options.onRelayFrame?.({ iv: frame.iv, ct: frame.ct }, frame.from);
        }
        break;
      }
      case "room_expired": {
        this.markExpired(frame.reason || "room_expired");
        break;
      }
      case "error": {
        this.options.onError?.(frame.code, frame.message);
        break;
      }
    }
  }
  sendRaw(frame) {
    if (this.ws && this.ws.readyState === WS_OPEN) {
      this.ws.send(JSON.stringify(frame));
    }
  }
  startPing(gen) {
    this.stopPing();
    if (this.keepAliveMs <= 0) return;
    this.pingTimer = setInterval(() => {
      if (this.generation !== gen) return;
      this.sendRaw({ t: "ping" });
    }, this.keepAliveMs);
  }
  stopPing() {
    if (this.pingTimer) {
      clearInterval(this.pingTimer);
      this.pingTimer = null;
    }
  }
  scheduleReconnect(gen) {
    if (this.generation !== gen || this.closedIntentionally || this.expired || this.terminalClosed) {
      return;
    }
    this.reconnectAttempts += 1;
    const delayMs = Math.min(this.maxReconnectDelayMs, 1e3 * 2 ** (this.reconnectAttempts - 1));
    this.setState("reconnecting");
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (this.generation !== gen) return;
      this.connect();
    }, delayMs);
  }
  closeSocketOnly() {
    const socket = this.ws;
    this.ws = null;
    if (socket && (socket.readyState === WS_OPEN || socket.readyState === WS_CONNECTING)) {
      this.safeClose(socket, 1e3, "client_closed");
    }
  }
  safeClose(socket, code, reason) {
    try {
      socket.close(code, reason);
    } catch {
    }
  }
  clearTimers() {
    this.stopPing();
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }
  setState(next) {
    if (this.state === next) return;
    this.state = next;
    this.options.onStateChange?.(next);
  }
};
async function fetchRelayConfig(relayBaseUrl, options) {
  const customFetch = options?.fetchImpl;
  const fetchFn = customFetch && customFetch !== globalThis.fetch ? (input, init) => customFetch(input, init) : (input, init) => globalThis.fetch(input, init);
  try {
    const res = await fetchFn(resolveRelayUrl("/api/config", relayBaseUrl), {
      method: "GET",
      headers: { Accept: "application/json" },
      signal: options?.signal
    });
    if (!res.ok) return null;
    const data = await res.json();
    return {
      protocolVersion: typeof data.protocolVersion === "number" && data.protocolVersion > 0 ? data.protocolVersion : PROTOCOL_VERSION,
      maxPeersPerRoom: typeof data.maxPeersPerRoom === "number" && data.maxPeersPerRoom > 0 ? data.maxPeersPerRoom : 10,
      maxPeersPerRoomCeiling: typeof data.maxPeersPerRoomCeiling === "number" && data.maxPeersPerRoomCeiling > 0 ? data.maxPeersPerRoomCeiling : 32,
      maxFrameBytes: typeof data.maxFrameBytes === "number" && data.maxFrameBytes > 0 ? data.maxFrameBytes : DEFAULT_MAX_WS_FRAME_BYTES,
      maxBlobBytes: typeof data.maxBlobBytes === "number" && data.maxBlobBytes > 0 ? data.maxBlobBytes : 10485760,
      blobMaxAgeSeconds: typeof data.blobMaxAgeSeconds === "number" && data.blobMaxAgeSeconds > 0 ? data.blobMaxAgeSeconds : 7200,
      uploadGrantTtlSeconds: typeof data.uploadGrantTtlSeconds === "number" && data.uploadGrantTtlSeconds > 0 ? data.uploadGrantTtlSeconds : 300,
      idleRoomTtlSeconds: typeof data.idleRoomTtlSeconds === "number" && data.idleRoomTtlSeconds > 0 ? data.idleRoomTtlSeconds : 900,
      requireApiKey: Boolean(data.requireApiKey)
    };
  } catch {
    return null;
  }
}

// src/channel.ts
var textEncoder3 = new TextEncoder();
var textDecoder2 = new TextDecoder();
function jsonCodec(validate) {
  return {
    encode(message) {
      return textEncoder3.encode(JSON.stringify(message));
    },
    decode(raw) {
      const parsed = JSON.parse(textDecoder2.decode(raw));
      return validate ? validate(parsed) : parsed;
    }
  };
}
function utf8TextCodec() {
  return {
    encode: (message) => textEncoder3.encode(message),
    decode: (raw) => textDecoder2.decode(raw)
  };
}
function bytesCodec() {
  return {
    encode: (message) => message,
    decode: (raw) => raw
  };
}
var EncryptedChannel = class {
  session;
  codec;
  transport;
  onMessage;
  onDecryptError;
  onDecodeError;
  constructor(options) {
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
      }
    });
  }
  get currentState() {
    return this.transport.currentState;
  }
  get currentPeerId() {
    return this.transport.currentPeerId;
  }
  get derivedSession() {
    return this.session;
  }
  connect() {
    this.transport.connect();
  }
  async send(message) {
    if (this.transport.currentState === "expired" || this.transport.currentState === "closed") {
      return false;
    }
    const encoded = this.codec.encode(message);
    const plaintextBytes = typeof encoded === "string" ? textEncoder3.encode(encoded) : encoded;
    const encrypted = await encryptBytes(
      this.session.sessionKey,
      this.session.rendezvousId,
      plaintextBytes
    );
    return this.transport.sendEncryptedFrame(encrypted);
  }
  /**
   * Host-only rotation/teardown:
   * 1. Optionally encrypts and broadcasts an app-defined goodbye message (e.g. `session_rotated`).
   * 2. Sends Layer 1 `expire_room` with optional `reason`.
   * 3. Closes socket cleanly without reconnecting.
   */
  async expireAndClose(beforeExpireMessage, reason, gracePeriodMs) {
    let beforeExpireFrame;
    if (beforeExpireMessage !== void 0) {
      try {
        const encoded = this.codec.encode(beforeExpireMessage);
        const plaintextBytes = typeof encoded === "string" ? textEncoder3.encode(encoded) : encoded;
        beforeExpireFrame = await encryptBytes(
          this.session.sessionKey,
          this.session.rendezvousId,
          plaintextBytes
        );
      } catch {
      }
    }
    await this.transport.expireRoom({
      reason,
      beforeExpireFrame,
      gracePeriodMs
    });
  }
  /**
   * Allows Layer 3 handlers to immediately transition this channel into terminal expired state
   * (for example, upon receiving an app-defined E2EE `session_rotated` notice).
   */
  markExpired(reason) {
    this.transport.markExpired(reason);
  }
  close() {
    this.transport.close();
  }
  async handleEncryptedFrame(frame, fromPeerId) {
    let plaintext;
    try {
      plaintext = await decryptBytes(this.session.sessionKey, this.session.rendezvousId, frame);
    } catch (err) {
      this.onDecryptError?.(err, fromPeerId);
      return;
    }
    let decoded;
    try {
      decoded = this.codec.decode(plaintext);
    } catch (err) {
      this.onDecodeError?.(err, fromPeerId);
      return;
    }
    this.onMessage?.(decoded, fromPeerId);
  }
};

// src/blobs.ts
var DEFAULT_MAX_CIPHERTEXT_BYTES = 10 * 1024 * 1024 + 1024;
var BlobExpiredError = class extends Error {
  constructor(message = "Ephemeral blob has expired or is no longer available.") {
    super(message);
    this.name = "BlobExpiredError";
  }
};
var BlobUnauthorizedError = class extends Error {
  constructor(message = "Relay rejected blob upload grant (missing or invalid API key).") {
    super(message);
    this.name = "BlobUnauthorizedError";
  }
};
var BlobRateLimitedError = class extends Error {
  constructor(message = "Blob upload rate limit or quota exceeded.") {
    super(message);
    this.name = "BlobRateLimitedError";
  }
};
var BlobTooLargeError = class extends Error {
  constructor(message = "Blob exceeds maximum allowed size.") {
    super(message);
    this.name = "BlobTooLargeError";
  }
};
var BlobClient = class {
  relayBaseUrl;
  defaultApp;
  defaultApiKey;
  fetchFn;
  defaultMaxCiphertextBytes;
  constructor(relayBaseUrl, options) {
    this.relayBaseUrl = relayBaseUrl;
    this.defaultApp = options?.app;
    this.defaultApiKey = options?.apiKey;
    const customFetch = options?.fetchImpl;
    this.fetchFn = customFetch && customFetch !== globalThis.fetch ? (input, init) => customFetch(input, init) : (input, init) => globalThis.fetch(input, init);
    this.defaultMaxCiphertextBytes = options?.defaultMaxCiphertextBytes ?? DEFAULT_MAX_CIPHERTEXT_BYTES;
  }
  async uploadEncrypted(room, plaintext, options) {
    options?.onStage?.("encrypting");
    const encrypted = await encryptBlob(plaintext);
    options?.onStage?.("requesting_grant");
    const grantUrl = resolveRelayUrl("/api/blobs/upload-grant", this.relayBaseUrl);
    const app = options?.app ?? this.defaultApp;
    const apiKey = options?.apiKey ?? this.defaultApiKey;
    const headers = {
      "Content-Type": "application/json"
    };
    if (apiKey) {
      headers["X-Api-Key"] = apiKey;
    }
    const requestBody = {
      room,
      contentLength: encrypted.ciphertext.byteLength
    };
    if (app) {
      requestBody.app = app;
    }
    if (typeof options?.ttlSeconds === "number") {
      requestBody.ttlSeconds = options.ttlSeconds;
    }
    const grantRes = await this.fetchFn(grantUrl, {
      method: "POST",
      headers,
      body: JSON.stringify(requestBody),
      signal: options?.signal
    });
    if (!grantRes.ok) {
      if (grantRes.status === 401) {
        throw new BlobUnauthorizedError();
      }
      if (grantRes.status === 404 || grantRes.status === 410) {
        throw new BlobExpiredError("Room is not active or has expired.");
      }
      if (grantRes.status === 429) {
        throw new BlobRateLimitedError();
      }
      throw new Error(`Upload grant failed (HTTP ${grantRes.status}).`);
    }
    const grant = await grantRes.json();
    options?.onStage?.("uploading");
    const uploadTarget = resolveRelayUrl(grant.uploadUrl, this.relayBaseUrl);
    const uploadHeaders = {
      ...grant.uploadHeaders ?? {},
      "Content-Type": "application/octet-stream"
    };
    const bodyCopy = new Uint8Array(encrypted.ciphertext.byteLength);
    bodyCopy.set(encrypted.ciphertext);
    const putRes = await this.fetchFn(uploadTarget, {
      method: grant.uploadMethod || "PUT",
      headers: uploadHeaders,
      body: bodyCopy.buffer,
      signal: options?.signal
    });
    if (!putRes.ok) {
      if (putRes.status === 413) {
        throw new BlobTooLargeError();
      }
      if (putRes.status === 403 || putRes.status === 410) {
        throw new BlobExpiredError("Upload grant expired before upload completed.");
      }
      throw new Error(`Encrypted blob upload failed (HTTP ${putRes.status}).`);
    }
    const expiresAtMs = typeof grant.expiresAtMs === "number" && grant.expiresAtMs > 0 ? grant.expiresAtMs : grant.expiresAt ? Date.parse(grant.expiresAt) : Date.now() + 7200 * 1e3;
    return {
      blobId: grant.blobId,
      downloadUrl: grant.downloadUrl,
      fileKeyB64: encrypted.fileKeyB64,
      ivB64: encrypted.ivB64,
      ciphertextBytes: encrypted.ciphertext.byteLength,
      expiresAtMs
    };
  }
  async downloadDecrypted(ref, options) {
    const nowMs = options?.nowMs ?? Date.now();
    if (typeof ref.expiresAtMs === "number" && ref.expiresAtMs > 0 && nowMs >= ref.expiresAtMs) {
      throw new BlobExpiredError();
    }
    const maxBytes = options?.maxCiphertextBytes ?? this.defaultMaxCiphertextBytes;
    const downloadTarget = resolveRelayUrl(ref.downloadUrl, this.relayBaseUrl);
    const res = await this.fetchFn(downloadTarget, {
      method: "GET",
      signal: options?.signal
    });
    if (res.status === 403 || res.status === 404 || res.status === 410) {
      throw new BlobExpiredError();
    }
    if (!res.ok) {
      throw new Error(`Encrypted blob download failed (HTTP ${res.status}).`);
    }
    const contentLengthHeader = res.headers?.get("content-length");
    if (contentLengthHeader) {
      const declared = Number.parseInt(contentLengthHeader, 10);
      if (Number.isFinite(declared) && declared > maxBytes) {
        throw new BlobTooLargeError();
      }
    }
    const ciphertext = new Uint8Array(await res.arrayBuffer());
    if (ciphertext.byteLength > maxBytes) {
      throw new BlobTooLargeError();
    }
    return decryptBlob(ciphertext, ref.fileKeyB64, ref.ivB64);
  }
};

export { BlobClient, BlobExpiredError, BlobRateLimitedError, BlobTooLargeError, BlobUnauthorizedError, DEFAULT_KEEPALIVE_MS, DEFAULT_MAX_CIPHERTEXT_BYTES, DEFAULT_MAX_WS_FRAME_BYTES, EncryptedChannel, HKDF_INFO_E2EE_KEY, HKDF_INFO_ROOM_ID, IV_BYTE_LENGTH, PROTOCOL_VERSION, RelayTransport, SECRET_BYTE_LENGTH, WS_CLOSE_MESSAGE_TOO_BIG, WS_CLOSE_POLICY_VIOLATION, WS_CLOSE_ROOM_EXPIRED, _setForceJsCryptoFallbackForTests, base64ToBytes, base64UrlToBytes, buildPairingUrl, bytesCodec, bytesToBase64, bytesToBase64Url, bytesToHex, decryptBlob, decryptBytes, decryptJsonMessage, decryptMessageText, deriveSession, encryptBlob, encryptBytes, encryptJsonMessage, encryptMessageText, fetchRelayConfig, generateHostControlSecret, generateSessionSecret, hexToBytes, httpBaseToWsUrl, isSafeRelayUrl, jsonCodec, parsePairingFragment, randomBytes, resolveRelayUrl, stripTrailingSlash, utf8TextCodec, wsUrlToHttpBase };
//# sourceMappingURL=index.js.map
//# sourceMappingURL=index.js.map