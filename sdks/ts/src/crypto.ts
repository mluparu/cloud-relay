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

import { gcm } from '@noble/ciphers/aes.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';

export const HKDF_INFO_ROOM_ID = 'room-id';
export const HKDF_INFO_E2EE_KEY = 'e2ee-key';
export const SECRET_BYTE_LENGTH = 32;
export const IV_BYTE_LENGTH = 12;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export type SessionCryptoKey = CryptoKey | Uint8Array;

export interface DerivedSession {
  readonly appDomain: string;
  readonly secretBytes: Uint8Array;
  readonly secretB64u: string;
  readonly rendezvousId: string;
  readonly sessionKeyRaw: Uint8Array;
  readonly sessionKey: SessionCryptoKey;
}

export interface EncryptedFrame {
  iv: string; // standard base64, 12 bytes
  ct: string; // standard base64, ciphertext || 16-byte GCM tag
}

export interface EncryptedBlobResult {
  ciphertext: Uint8Array;
  fileKeyB64: string;
  ivB64: string;
}

let forceJsFallbackForTests = false;

/**
 * Test-only hook to exercise the pure-JS @noble fallback in environments where crypto.subtle exists.
 */
export function _setForceJsCryptoFallbackForTests(force: boolean): void {
  forceJsFallbackForTests = force;
}

function getSubtleOrNull(): SubtleCrypto | null {
  if (forceJsFallbackForTests) {
    return null;
  }
  return globalThis.crypto?.subtle ?? null;
}

function isRawKey(key: SessionCryptoKey): key is Uint8Array {
  return key instanceof Uint8Array;
}

/**
 * Ensures a clean standalone ArrayBuffer view for strict WebCrypto compatibility.
 */
function toBufferSource(bytes: Uint8Array): ArrayBuffer {
  if (
    bytes.byteOffset === 0 &&
    bytes.byteLength === bytes.buffer.byteLength &&
    bytes.buffer instanceof ArrayBuffer
  ) {
    return bytes.buffer;
  }
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export function randomBytes(length: number): Uint8Array {
  const bytes = new Uint8Array(length);
  const MAX_CHUNK = 65_536;
  for (let offset = 0; offset < length; offset += MAX_CHUNK) {
    globalThis.crypto.getRandomValues(
      bytes.subarray(offset, Math.min(offset + MAX_CHUNK, length)),
    );
  }
  return bytes;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().toLowerCase();
  if (clean.length % 2 !== 0 || !/^[0-9a-f]*$/.test(clean)) {
    throw new Error('Invalid hex string');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Standard base64 encoding (chunked to avoid call stack limits on large buffers).
 */
export function bytesToBase64(bytes: Uint8Array): string {
  const CHUNK_SIZE = 0x8000;
  let binary = '';
  for (let i = 0; i < bytes.length; i += CHUNK_SIZE) {
    const slice = bytes.subarray(i, Math.min(i + CHUNK_SIZE, bytes.length));
    let chunk = '';
    for (let j = 0; j < slice.length; j++) {
      chunk += String.fromCharCode(slice[j]);
    }
    binary += chunk;
  }
  return btoa(binary);
}

/**
 * Standard base64 decoding.
 */
export function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/**
 * URL-safe base64 without '=' padding (RFC 4648 Section 5).
 */
export function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

/**
 * Decodes URL-safe base64 (with or without '=' padding).
 */
export function base64UrlToBytes(b64u: string): Uint8Array {
  const normalized = b64u.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (normalized.length % 4)) % 4;
  return base64ToBytes(normalized + '='.repeat(padLen));
}

export function generateSessionSecret(): { bytes: Uint8Array; b64u: string } {
  const bytes = randomBytes(SECRET_BYTE_LENGTH);
  return { bytes, b64u: bytesToBase64Url(bytes) };
}

export function generateHostControlSecret(): string {
  return bytesToBase64Url(randomBytes(SECRET_BYTE_LENGTH));
}

/**
 * Derives RendezvousID (base64url) and AES-256-GCM SessionKey from raw 32-byte SessionSecret
 * using HKDF-SHA256 with app-scoped domain separation (`salt = UTF-8(appDomain)`).
 */
export async function deriveSession(
  secretInput: Uint8Array | string,
  appDomain: string,
): Promise<DerivedSession> {
  const trimmedDomain = appDomain.trim();
  if (!trimmedDomain) {
    throw new Error('appDomain must be a non-empty string for HKDF domain separation');
  }

  const secretBytes =
    typeof secretInput === 'string' ? base64UrlToBytes(secretInput) : new Uint8Array(secretInput);
  if (secretBytes.byteLength !== SECRET_BYTE_LENGTH) {
    throw new Error(
      `SessionSecret must be exactly ${SECRET_BYTE_LENGTH} bytes (got ${secretBytes.byteLength})`,
    );
  }

  const saltBytes = textEncoder.encode(trimmedDomain);
  const roomInfoBytes = textEncoder.encode(HKDF_INFO_ROOM_ID);
  const keyInfoBytes = textEncoder.encode(HKDF_INFO_E2EE_KEY);
  const subtle = getSubtleOrNull();

  if (!subtle) {
    const roomIdBytes = hkdf(sha256, secretBytes, saltBytes, roomInfoBytes, 32);
    const sessionKeyRaw = hkdf(sha256, secretBytes, saltBytes, keyInfoBytes, 32);
    return {
      appDomain: trimmedDomain,
      secretBytes,
      secretB64u: bytesToBase64Url(secretBytes),
      rendezvousId: bytesToBase64Url(roomIdBytes),
      sessionKeyRaw,
      sessionKey: new Uint8Array(sessionKeyRaw),
    };
  }

  const ikmKey = await subtle.importKey('raw', toBufferSource(secretBytes), 'HKDF', false, [
    'deriveBits',
  ]);

  const [roomIdBits, sessionKeyBits] = await Promise.all([
    subtle.deriveBits(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: toBufferSource(saltBytes),
        info: toBufferSource(roomInfoBytes),
      },
      ikmKey,
      256,
    ),
    subtle.deriveBits(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: toBufferSource(saltBytes),
        info: toBufferSource(keyInfoBytes),
      },
      ikmKey,
      256,
    ),
  ]);

  const roomIdBytes = new Uint8Array(roomIdBits);
  const sessionKeyRaw = new Uint8Array(sessionKeyBits);
  const rendezvousId = bytesToBase64Url(roomIdBytes);

  const sessionKey = await subtle.importKey(
    'raw',
    toBufferSource(sessionKeyRaw),
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );

  return {
    appDomain: trimmedDomain,
    secretBytes,
    secretB64u: bytesToBase64Url(secretBytes),
    rendezvousId,
    sessionKeyRaw,
    sessionKey,
  };
}

/**
 * Encrypts raw plaintext bytes using AES-256-GCM with SessionKey and RendezvousID as UTF-8 AAD.
 * Optional explicitIv is supported for deterministic test-vector verification.
 */
export async function encryptBytes(
  sessionKey: SessionCryptoKey,
  rendezvousId: string,
  plaintextBytes: Uint8Array,
  explicitIv?: Uint8Array,
): Promise<EncryptedFrame> {
  const ivBytes = explicitIv ?? randomBytes(IV_BYTE_LENGTH);
  if (ivBytes.byteLength !== IV_BYTE_LENGTH) {
    throw new Error(`AES-GCM IV must be ${IV_BYTE_LENGTH} bytes (got ${ivBytes.byteLength})`);
  }

  const aadBytes = textEncoder.encode(rendezvousId);
  const subtle = getSubtleOrNull();

  if (isRawKey(sessionKey) || !subtle) {
    if (!isRawKey(sessionKey)) {
      throw new Error('Cannot use a WebCrypto CryptoKey when crypto.subtle is unavailable.');
    }
    const encryptedBytes = gcm(sessionKey, ivBytes, aadBytes).encrypt(plaintextBytes);
    return {
      iv: bytesToBase64(ivBytes),
      ct: bytesToBase64(encryptedBytes),
    };
  }

  const encryptedBuf = await subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: toBufferSource(ivBytes),
      additionalData: toBufferSource(aadBytes),
      tagLength: 128,
    },
    sessionKey,
    toBufferSource(plaintextBytes),
  );

  return {
    iv: bytesToBase64(ivBytes),
    ct: bytesToBase64(new Uint8Array(encryptedBuf)),
  };
}

/**
 * Decrypts a base64 { iv, ct } frame back to raw plaintext bytes using SessionKey and RendezvousID as AAD.
 */
export async function decryptBytes(
  sessionKey: SessionCryptoKey,
  rendezvousId: string,
  frame: EncryptedFrame,
): Promise<Uint8Array> {
  const ivBytes = base64ToBytes(frame.iv);
  if (ivBytes.byteLength !== IV_BYTE_LENGTH) {
    throw new Error(`Invalid AES-GCM IV length: ${ivBytes.byteLength}`);
  }
  const ctBytes = base64ToBytes(frame.ct);
  const aadBytes = textEncoder.encode(rendezvousId);
  const subtle = getSubtleOrNull();

  if (isRawKey(sessionKey) || !subtle) {
    if (!isRawKey(sessionKey)) {
      throw new Error('Cannot use a WebCrypto CryptoKey when crypto.subtle is unavailable.');
    }
    return gcm(sessionKey, ivBytes, aadBytes).decrypt(ctBytes);
  }

  const decryptedBuf = await subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: toBufferSource(ivBytes),
      additionalData: toBufferSource(aadBytes),
      tagLength: 128,
    },
    sessionKey,
    toBufferSource(ctBytes),
  );

  return new Uint8Array(decryptedBuf);
}

/**
 * Encrypts a UTF-8 plaintext string using AES-256-GCM with SessionKey and RendezvousID as AAD.
 */
export async function encryptMessageText(
  sessionKey: SessionCryptoKey,
  rendezvousId: string,
  plaintextUtf8: string,
  explicitIv?: Uint8Array,
): Promise<EncryptedFrame> {
  return encryptBytes(sessionKey, rendezvousId, textEncoder.encode(plaintextUtf8), explicitIv);
}

/**
 * Decrypts a base64 { iv, ct } frame back to a UTF-8 string using SessionKey and RendezvousID as AAD.
 */
export async function decryptMessageText(
  sessionKey: SessionCryptoKey,
  rendezvousId: string,
  frame: EncryptedFrame,
): Promise<string> {
  const bytes = await decryptBytes(sessionKey, rendezvousId, frame);
  return textDecoder.decode(bytes);
}

export async function encryptJsonMessage<T>(
  sessionKey: SessionCryptoKey,
  rendezvousId: string,
  payload: T,
): Promise<EncryptedFrame> {
  return encryptMessageText(sessionKey, rendezvousId, JSON.stringify(payload));
}

export async function decryptJsonMessage<T>(
  sessionKey: SessionCryptoKey,
  rendezvousId: string,
  frame: EncryptedFrame,
): Promise<T> {
  const text = await decryptMessageText(sessionKey, rendezvousId, frame);
  return JSON.parse(text) as T;
}

/**
 * Encrypts binary blob bytes using fresh random 32-byte fileKey + 12-byte IV, AES-256-GCM, NO AAD.
 */
export async function encryptBlob(
  plaintextBytes: Uint8Array,
  explicitKey?: Uint8Array,
  explicitIv?: Uint8Array,
): Promise<EncryptedBlobResult> {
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
      ivB64: bytesToBase64(ivBytes),
    };
  }

  const cryptoKey = await subtle.importKey(
    'raw',
    toBufferSource(keyBytes),
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );

  const encryptedBuf = await subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: toBufferSource(ivBytes),
      tagLength: 128,
    },
    cryptoKey,
    toBufferSource(plaintextBytes),
  );

  return {
    ciphertext: new Uint8Array(encryptedBuf),
    fileKeyB64: bytesToBase64(keyBytes),
    ivB64: bytesToBase64(ivBytes),
  };
}

/**
 * Decrypts binary ciphertext bytes using base64 fileKey + base64 iv, AES-256-GCM, NO AAD.
 */
export async function decryptBlob(
  ciphertextBytes: Uint8Array,
  fileKeyB64: string,
  ivB64: string,
): Promise<Uint8Array> {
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
    'raw',
    toBufferSource(keyBytes),
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  );

  const decryptedBuf = await subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: toBufferSource(ivBytes),
      tagLength: 128,
    },
    cryptoKey,
    toBufferSource(ciphertextBytes),
  );

  return new Uint8Array(decryptedBuf);
}
