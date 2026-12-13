/**
 * Cloud Relay URL Resolution & Fragment Pairing Helpers
 *
 * Strictly separates `pairingBaseUrl` (app companion origin) from `relayBaseUrl`
 * (cloud-relay HTTP/WS origin). Never transmits `#s=` to any server.
 */

import { SECRET_BYTE_LENGTH, base64UrlToBytes } from './crypto';

export interface ParsedPairingFragment {
  secretB64u: string;
  expiresAtMs: number | null;
  isExpired: boolean;
  relayHttpBase: string;
  relayWsUrl: string;
  usedRelayOverride: boolean;
}

export interface BuildPairingUrlParams {
  pairingBaseUrl: string;
  secretB64u: string;
  expiresAtMs?: number | null;
  relayOverride?: string | null;
}

export interface ParsePairingFragmentOptions {
  defaultRelayBaseUrl: string;
  /**
   * Optional page origin (e.g. `window.location.origin`) used to reject insecure
   * `http:`/`ws:` `#r=` overrides on `https:` pages (except localhost/loopback).
   */
  pageOrigin?: string;
  nowMs?: number;
}

export function stripTrailingSlash(url: string): string {
  return url.trim().replace(/\/+$/, '');
}

export function httpBaseToWsUrl(httpBase: string): string {
  const clean = stripTrailingSlash(httpBase);
  if (/^wss?:\/\//i.test(clean)) {
    return /\/ws$/i.test(clean) ? clean : `${clean}/ws`;
  }
  const wsBase = clean.replace(/^http:\/\//i, 'ws://').replace(/^https:\/\//i, 'wss://');
  return /\/ws$/i.test(wsBase) ? wsBase : `${wsBase}/ws`;
}

export function wsUrlToHttpBase(wsUrl: string): string {
  const clean = stripTrailingSlash(wsUrl).replace(/\/ws$/i, '');
  return clean.replace(/^ws:\/\//i, 'http://').replace(/^wss:\/\//i, 'https://');
}

/**
 * Resolves a relative `/api/...` URL against the relay HTTP origin,
 * or returns absolute `http://` / `https://` URLs directly.
 */
export function resolveRelayUrl(urlOrPath: string, relayHttpBase: string): string {
  const trimmed = urlOrPath.trim();
  if (/^https?:\/\//i.test(trimmed)) {
    return trimmed;
  }
  const base = stripTrailingSlash(relayHttpBase);
  const path = trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
  return `${base}${path}`;
}

function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === 'localhost' || lower === '127.0.0.1' || lower === '::1' || lower === '[::1]';
}

/**
 * Validates that a relay URL override uses `http(s)`/`ws(s)`, contains no embedded
 * credentials, and does not downgrade security on an `https:` page (except loopback).
 */
export function isSafeRelayUrl(raw: string, pageOrigin?: string): boolean {
  try {
    const parsed = new URL(raw);
    const allowedScheme =
      parsed.protocol === 'http:' ||
      parsed.protocol === 'https:' ||
      parsed.protocol === 'ws:' ||
      parsed.protocol === 'wss:';
    if (!allowedScheme) {
      return false;
    }
    if (parsed.username || parsed.password) {
      return false;
    }

    if (pageOrigin) {
      try {
        const page = new URL(pageOrigin);
        const isPageHttps = page.protocol === 'https:';
        const isInsecureTarget = parsed.protocol === 'http:' || parsed.protocol === 'ws:';
        if (isPageHttps && isInsecureTarget && !isLoopbackHost(parsed.hostname)) {
          return false;
        }
      } catch {
        // Ignore unparseable pageOrigin
      }
    }

    return true;
  } catch {
    return false;
  }
}

/**
 * Builds a fragment pairing URL `<pairingBaseUrl>/#s=<secretB64u>[&e=<expiresAtMs>][&r=<relayOverride>]`.
 */
export function buildPairingUrl(params: BuildPairingUrlParams): string {
  const base = stripTrailingSlash(params.pairingBaseUrl);
  const parts: string[] = [`s=${encodeURIComponent(params.secretB64u)}`];
  if (typeof params.expiresAtMs === 'number' && Number.isFinite(params.expiresAtMs) && params.expiresAtMs > 0) {
    parts.push(`e=${Math.floor(params.expiresAtMs)}`);
  }
  if (params.relayOverride && params.relayOverride.trim()) {
    parts.push(`r=${encodeURIComponent(stripTrailingSlash(params.relayOverride))}`);
  }
  return `${base}/#${parts.join('&')}`;
}

/**
 * Parses URL hash fragment `#s=<SessionSecretB64Url>[&e=<ExpiresAtUnixMs>][&r=<relayUrl>][&ws=<wsUrl>]`.
 * Rejects malformed secrets, non-HTTP/WS schemes, credentialed URLs, and insecure mixed-content overrides.
 */
export function parsePairingFragment(
  hash: string,
  options: ParsePairingFragmentOptions,
): ParsedPairingFragment | null {
  const trimmed = hash.startsWith('#') ? hash.slice(1) : hash;
  if (!trimmed) return null;

  const params = new URLSearchParams(trimmed);
  const secretB64u = params.get('s')?.trim();
  if (!secretB64u) return null;

  // Must be valid 32-byte base64url (43 chars without '=' padding)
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
  const rawExp = params.get('e');
  let expiresAtMs: number | null = null;
  if (rawExp !== null && /^\d+$/.test(rawExp.trim())) {
    const parsed = Number.parseInt(rawExp.trim(), 10);
    if (Number.isSafeInteger(parsed) && parsed > 0) {
      expiresAtMs = parsed;
    }
  }

  const isExpired = expiresAtMs !== null && nowMs > expiresAtMs;

  const customRelay = params.get('r')?.trim();
  const customWs = params.get('ws')?.trim();

  let relayHttpBase = stripTrailingSlash(options.defaultRelayBaseUrl);
  let relayWsUrl = httpBaseToWsUrl(relayHttpBase);
  let usedRelayOverride = false;

  if (customRelay && isSafeRelayUrl(customRelay, options.pageOrigin)) {
    relayHttpBase = stripTrailingSlash(
      /^wss?:\/\//i.test(customRelay) ? wsUrlToHttpBase(customRelay) : customRelay,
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
    usedRelayOverride,
  };
}
