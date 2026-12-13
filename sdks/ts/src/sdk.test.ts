import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  BlobClient,
  BlobExpiredError,
  BlobRateLimitedError,
  BlobTooLargeError,
  BlobUnauthorizedError,
  EncryptedChannel,
  RelayTransport,
  WS_CLOSE_POLICY_VIOLATION,
  WS_CLOSE_ROOM_EXPIRED,
  _setForceJsCryptoFallbackForTests,
  base64UrlToBytes,
  buildPairingUrl,
  bytesCodec,
  bytesToBase64,
  bytesToBase64Url,
  bytesToHex,
  decryptBlob,
  decryptJsonMessage,
  decryptMessageText,
  deriveSession,
  encryptBlob,
  encryptJsonMessage,
  encryptMessageText,
  fetchRelayConfig,
  generateHostControlSecret,
  generateSessionSecret,
  hexToBytes,
  isSafeRelayUrl,
  jsonCodec,
  parsePairingFragment,
  randomBytes,
  resolveRelayUrl,
  type WebSocketLike,
} from './index';

interface TestVectorEntry {
  name: string;
  appDomain: string;
  secretHex: string;
  secretB64u: string;
  roomIdB64u: string;
  sessionKeyHex: string;
  ivHex: string;
  ivB64: string;
  plaintextUtf8: string;
  ctB64: string;
}

interface TestVectorFile {
  schemaVersion: number;
  vectors: TestVectorEntry[];
}

const __dirname = dirname(fileURLToPath(import.meta.url));
const VECTOR_FILE_PATH = resolve(__dirname, '../../../test-vectors/crypto-v1.json');
const VECTOR_DATA = JSON.parse(readFileSync(VECTOR_FILE_PATH, 'utf8')) as TestVectorFile;

class MockWebSocket implements WebSocketLike {
  public readyState = 0; // CONNECTING
  public onopen: ((event: unknown) => void) | null = null;
  public onmessage: ((event: { data: unknown }) => void) | null = null;
  public onerror: ((event: unknown) => void) | null = null;
  public onclose: ((event: { code: number; reason?: string }) => void) | null = null;
  public readonly sent: string[] = [];
  public readonly closedWith: Array<{ code?: number; reason?: string }> = [];

  constructor(public readonly url: string) {}

  public open(): void {
    this.readyState = 1; // OPEN
    this.onopen?.({});
  }

  public emitServerJson(obj: unknown): void {
    this.onmessage?.({ data: JSON.stringify(obj) });
  }

  public emitClose(code: number, reason = ''): void {
    this.readyState = 3; // CLOSED
    this.onclose?.({ code, reason });
  }

  public send(data: string): void {
    this.sent.push(data);
  }

  public close(code?: number, reason?: string): void {
    this.readyState = 3;
    this.closedWith.push({ code, reason });
  }
}

describe('Cloud Relay Crypto & Interop Test Vectors (test-vectors/crypto-v1.json)', () => {
  afterEach(() => {
    _setForceJsCryptoFallbackForTests(false);
  });

  for (const useFallback of [false, true]) {
    const modeLabel = useFallback ? '@noble pure-JS fallback' : 'native WebCrypto';

    it(`matches every shared test vector byte-for-byte (${modeLabel})`, async () => {
      _setForceJsCryptoFallbackForTests(useFallback);
      expect(VECTOR_DATA.vectors.length).toBeGreaterThanOrEqual(2);

      for (const vec of VECTOR_DATA.vectors) {
        const secretBytes = hexToBytes(vec.secretHex);
        expect(bytesToBase64Url(secretBytes)).toBe(vec.secretB64u);
        expect(base64UrlToBytes(vec.secretB64u)).toEqual(secretBytes);

        const session = await deriveSession(secretBytes, vec.appDomain);
        expect(session.appDomain).toBe(vec.appDomain);
        expect(session.secretB64u).toBe(vec.secretB64u);
        expect(session.rendezvousId).toBe(vec.roomIdB64u);
        expect(bytesToHex(session.sessionKeyRaw)).toBe(vec.sessionKeyHex);

        const fromB64u = await deriveSession(vec.secretB64u, vec.appDomain);
        expect(fromB64u.rendezvousId).toBe(vec.roomIdB64u);
        expect(bytesToHex(fromB64u.sessionKeyRaw)).toBe(vec.sessionKeyHex);

        const ivBytes = hexToBytes(vec.ivHex);
        expect(bytesToBase64(ivBytes)).toBe(vec.ivB64);

        const encrypted = await encryptMessageText(
          session.sessionKey,
          session.rendezvousId,
          vec.plaintextUtf8,
          ivBytes,
        );
        expect(encrypted.iv).toBe(vec.ivB64);
        expect(encrypted.ct).toBe(vec.ctB64);

        const decrypted = await decryptMessageText(session.sessionKey, session.rendezvousId, {
          iv: vec.ivB64,
          ct: vec.ctB64,
        });
        expect(decrypted).toBe(vec.plaintextUtf8);
      }
    });
  }

  it('enforces appDomain HKDF domain separation and rejects empty domain', async () => {
    const { bytes } = generateSessionSecret();
    await expect(deriveSession(bytes, '')).rejects.toThrow();
    await expect(deriveSession(bytes, '   ')).rejects.toThrow();

    const sA = await deriveSession(bytes, 'hearthboard-v1');
    const sB = await deriveSession(bytes, 'cloud-relay-v1:trivia');

    expect(sA.rendezvousId).not.toBe(sB.rendezvousId);
    expect(bytesToHex(sA.sessionKeyRaw)).not.toBe(bytesToHex(sB.sessionKeyRaw));

    const frame = await encryptJsonMessage(sA.sessionKey, sA.rendezvousId, { hello: 'world' });
    await expect(decryptJsonMessage(sB.sessionKey, sB.rendezvousId, frame)).rejects.toThrow();
    await expect(decryptJsonMessage(sA.sessionKey, sB.rendezvousId, frame)).rejects.toThrow();
  });

  it('interoperates between WebCrypto and @noble fallback for messages and binary blobs', async () => {
    const { b64u } = generateSessionSecret();
    const payload = randomBytes(32 * 1024);

    _setForceJsCryptoFallbackForTests(false);
    const webSession = await deriveSession(b64u, 'cloud-relay-v1:interop');
    const webFrame = await encryptJsonMessage(webSession.sessionKey, webSession.rendezvousId, {
      ok: true,
    });
    const webBlob = await encryptBlob(payload);

    _setForceJsCryptoFallbackForTests(true);
    const jsSession = await deriveSession(b64u, 'cloud-relay-v1:interop');
    expect(jsSession.rendezvousId).toBe(webSession.rendezvousId);
    expect(await decryptJsonMessage(jsSession.sessionKey, jsSession.rendezvousId, webFrame)).toEqual({
      ok: true,
    });
    expect(await decryptBlob(webBlob.ciphertext, webBlob.fileKeyB64, webBlob.ivB64)).toEqual(payload);

    const jsBlob = await encryptBlob(payload);
    _setForceJsCryptoFallbackForTests(false);
    expect(await decryptBlob(jsBlob.ciphertext, jsBlob.fileKeyB64, jsBlob.ivB64)).toEqual(payload);
  });
});

describe('Pairing URL & Hardened Relay Override Validation', () => {
  const sampleSecret = VECTOR_DATA.vectors[0].secretB64u;

  it('builds and parses split-origin pairing URLs cleanly', () => {
    const now = 1_796_529_000_000;
    const futureExp = now + 600_000;

    const url = buildPairingUrl({
      pairingBaseUrl: 'https://hearthboard.azurestaticapps.net/',
      secretB64u: sampleSecret,
      expiresAtMs: futureExp,
    });
    expect(url).toBe(`https://hearthboard.azurestaticapps.net/#s=${sampleSecret}&e=${futureExp}`);

    const parsed = parsePairingFragment(`#s=${sampleSecret}&e=${futureExp}`, {
      defaultRelayBaseUrl: 'https://cloud-relay.azurecontainerapps.io',
      pageOrigin: 'https://hearthboard.azurestaticapps.net',
      nowMs: now,
    });
    expect(parsed).toEqual({
      secretB64u: sampleSecret,
      expiresAtMs: futureExp,
      isExpired: false,
      relayHttpBase: 'https://cloud-relay.azurecontainerapps.io',
      relayWsUrl: 'wss://cloud-relay.azurecontainerapps.io/ws',
      usedRelayOverride: false,
    });
  });

  it('rejects insecure http/ws #r= overrides on https pages (except loopback) and credentialed URLs', () => {
    expect(isSafeRelayUrl('javascript:alert(1)')).toBe(false);
    expect(isSafeRelayUrl('https://user:pass@relay.example.com')).toBe(false);
    expect(isSafeRelayUrl('http://192.168.1.42:5280', 'https://app.example.com')).toBe(false);
    expect(isSafeRelayUrl('ws://192.168.1.42:5280/ws', 'https://app.example.com')).toBe(false);
    expect(isSafeRelayUrl('http://127.0.0.1:5280', 'https://app.example.com')).toBe(true);
    expect(isSafeRelayUrl('http://localhost:5280', 'https://app.example.com')).toBe(true);
    expect(isSafeRelayUrl('https://other-relay.example.com', 'https://app.example.com')).toBe(true);

    // Unsafe #r= falls back to defaultRelayBaseUrl
    const parsed = parsePairingFragment(
      `#s=${sampleSecret}&e=1999999999999&r=${encodeURIComponent('http://192.168.1.42:5280')}`,
      {
        defaultRelayBaseUrl: 'https://cloud-relay.azurecontainerapps.io',
        pageOrigin: 'https://hearthboard.azurestaticapps.net',
        nowMs: 1_700_000_000_000,
      },
    );
    expect(parsed?.relayHttpBase).toBe('https://cloud-relay.azurecontainerapps.io');
    expect(parsed?.usedRelayOverride).toBe(false);
  });

  it('resolves relative and absolute blob URLs against relay base', () => {
    expect(resolveRelayUrl('/api/blobs/abc?sig=1', 'https://relay.example.com/')).toBe(
      'https://relay.example.com/api/blobs/abc?sig=1',
    );
    expect(
      resolveRelayUrl('https://acct.blob.core.windows.net/c/b?sig=1', 'https://relay.example.com'),
    ).toBe('https://acct.blob.core.windows.net/c/b?sig=1');
  });
});

describe('Layer 1 RelayTransport & Layer 2/3 EncryptedChannel', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('sends join with app/apiKey/maxPeers, exchanges E2EE Layer 3 messages, and supports custom goodbye on expireAndClose', async () => {
    const sockets: MockWebSocket[] = [];
    const hostSecret = generateHostControlSecret();
    const session = await deriveSession(generateSessionSecret().bytes, 'cloud-relay-v1:demo');

    type DemoMsg = { kind: 'ping_app'; seq: number } | { kind: 'bye'; reason: string };
    const received: Array<{ msg: DemoMsg; from: string }> = [];
    const decodeErrors: unknown[] = [];

    const channel = new EncryptedChannel<DemoMsg>({
      relayBaseUrl: 'https://relay.example.com',
      session,
      role: { role: 'host', hostSecret, maxPeers: 6 },
      app: 'demo-app',
      apiKey: 'cr_test_key_123',
      keepAliveMs: 0,
      codec: jsonCodec<DemoMsg>((raw) => {
        if (typeof raw !== 'object' || raw === null || !('kind' in raw)) {
          throw new Error('Invalid schema');
        }
        return raw as DemoMsg;
      }),
      webSocketFactory: (url) => {
        const ws = new MockWebSocket(url);
        sockets.push(ws);
        return ws;
      },
      onMessage: (msg, from) => received.push({ msg, from }),
      onDecodeError: (err) => decodeErrors.push(err),
    });

    channel.connect();
    expect(sockets).toHaveLength(1);
    expect(sockets[0].url).toBe('wss://relay.example.com/ws');

    sockets[0].open();
    const join = JSON.parse(sockets[0].sent[0]) as Record<string, unknown>;
    expect(join).toEqual({
      t: 'join',
      room: session.rendezvousId,
      role: 'host',
      app: 'demo-app',
      apiKey: 'cr_test_key_123',
      hostSecret,
      maxPeers: 6,
    });

    sockets[0].emitServerJson({ t: 'joined', peerId: 'p1', peers: 1, maxPeers: 6 });
    expect(channel.currentState).toBe('connected');
    expect(channel.currentPeerId).toBe('p1');

    // Outgoing E2EE message
    expect(await channel.send({ kind: 'ping_app', seq: 42 })).toBe(true);
    const outFrame = JSON.parse(sockets[0].sent[1]) as { t: string; iv: string; ct: string };
    expect(outFrame.t).toBe('relay');

    // Incoming E2EE valid message
    sockets[0].emitServerJson({ t: 'relay', from: 'p2', iv: outFrame.iv, ct: outFrame.ct });
    await vi.waitFor(() => expect(received).toHaveLength(1));
    expect(received[0]).toEqual({ msg: { kind: 'ping_app', seq: 42 }, from: 'p2' });

    // Incoming E2EE invalid schema triggers onDecodeError without crashing
    const badSchemaFrame = await encryptJsonMessage(session.sessionKey, session.rendezvousId, {
      unexpected: true,
    });
    sockets[0].emitServerJson({
      t: 'relay',
      from: 'p2',
      iv: badSchemaFrame.iv,
      ct: badSchemaFrame.ct,
    });
    await vi.waitFor(() => expect(decodeErrors).toHaveLength(1));

    // Expire with optional Layer 3 goodbye + Layer 1 reason
    await channel.expireAndClose({ kind: 'bye', reason: 'rotated' }, 'qr_rotated', 0);
    const goodbyeFrame = JSON.parse(sockets[0].sent[2]) as { t: string; iv: string; ct: string };
    expect(goodbyeFrame.t).toBe('relay');
    const decryptedGoodbye = await decryptJsonMessage<DemoMsg>(
      session.sessionKey,
      session.rendezvousId,
      { iv: goodbyeFrame.iv, ct: goodbyeFrame.ct },
    );
    expect(decryptedGoodbye).toEqual({ kind: 'bye', reason: 'rotated' });

    const expireFrame = JSON.parse(sockets[0].sent[3]) as Record<string, unknown>;
    expect(expireFrame).toEqual({
      t: 'expire_room',
      hostSecret,
      reason: 'qr_rotated',
    });
    expect(channel.currentState).toBe('closed');
  });

  it('supports binary payloads via bytesCodec without assuming JSON', async () => {
    const sockets: MockWebSocket[] = [];
    const session = await deriveSession(generateSessionSecret().bytes, 'cloud-relay-v1:bin');
    const received: Uint8Array[] = [];

    const channel = new EncryptedChannel<Uint8Array>({
      relayBaseUrl: 'https://relay.example.com',
      session,
      role: { role: 'guest' },
      keepAliveMs: 0,
      codec: bytesCodec(),
      webSocketFactory: (url) => {
        const ws = new MockWebSocket(url);
        sockets.push(ws);
        return ws;
      },
      onMessage: (bytes) => received.push(bytes),
    });

    channel.connect();
    sockets[0].open();
    sockets[0].emitServerJson({ t: 'joined', peerId: 'g1', peers: 2, maxPeers: 10 });

    const payload = new Uint8Array([0xde, 0xad, 0xbe, 0xef, 0x00, 0x42]);
    await channel.send(payload);
    const wire = JSON.parse(sockets[0].sent[1]) as { iv: string; ct: string };
    sockets[0].emitServerJson({ t: 'relay', from: 'h1', iv: wire.iv, ct: wire.ct });

    await vi.waitFor(() => expect(received).toHaveLength(1));
    expect(received[0]).toEqual(payload);
    channel.close();
  });

  it('stops reconnecting on 4100 (expired) and 1008 (policy violation) and enforces 64 KB frame limit', () => {
    vi.useFakeTimers();
    const sockets: MockWebSocket[] = [];
    const errors: string[] = [];
    const expiredReasons: string[] = [];

    // 1) 4100 terminal expiry
    const t1 = new RelayTransport({
      relayBaseUrl: 'https://relay.example.com',
      room: VECTOR_DATA.vectors[0].roomIdB64u,
      role: { role: 'guest' },
      keepAliveMs: 0,
      webSocketFactory: (url) => {
        const ws = new MockWebSocket(url);
        sockets.push(ws);
        return ws;
      },
      onExpired: (reason) => expiredReasons.push(reason),
      onError: (code) => errors.push(code),
    });
    t1.connect();
    sockets[0].open();
    // Oversized frame rejected before sending
    const huge = 'A'.repeat(70_000);
    expect(t1.sendEncryptedFrame({ iv: 'qrvM3e7/ABEiM0RV', ct: huge })).toBe(false);
    expect(errors).toContain('frame_too_large');

    sockets[0].emitClose(WS_CLOSE_ROOM_EXPIRED, 'qr_rotated');
    expect(t1.currentState).toBe('expired');
    expect(expiredReasons).toEqual(['qr_rotated']);
    vi.advanceTimersByTime(30_000);
    expect(sockets).toHaveLength(1); // zero reconnects!

    // 2) 1008 policy violation (e.g. unauthorized / room_full) stops reconnect loop
    const t2 = new RelayTransport({
      relayBaseUrl: 'https://relay.example.com',
      room: VECTOR_DATA.vectors[0].roomIdB64u,
      role: { role: 'guest' },
      keepAliveMs: 0,
      webSocketFactory: (url) => {
        const ws = new MockWebSocket(url);
        sockets.push(ws);
        return ws;
      },
    });
    t2.connect();
    sockets[1].open();
    sockets[1].emitClose(WS_CLOSE_POLICY_VIOLATION, 'Unauthorized');
    expect(t2.currentState).toBe('closed');
    vi.advanceTimersByTime(30_000);
    expect(sockets).toHaveLength(2); // zero reconnects!
  });
});

describe('Layer 2 BlobClient & /api/config', () => {
  it('uploads encrypted bytes with app + X-Api-Key and downloads/decrypts roundtrip', async () => {
    const stored = new Map<string, Uint8Array>();
    const grantCalls: Array<{ url: string; headers: Headers; body: Record<string, unknown> }> = [];
    const putHeaders: Array<Headers> = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.endsWith('/api/blobs/upload-grant')) {
        const headers = new Headers(init?.headers);
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
        grantCalls.push({ url, headers, body });
        return new Response(
          JSON.stringify({
            blobId: 'blob-123',
            uploadUrl: '/api/blobs/blob-123?sig=u&exp=9999999999&len=1000',
            downloadUrl: '/api/blobs/blob-123?sig=d&exp=9999999999',
            uploadMethod: 'PUT',
            uploadHeaders: { 'x-ms-blob-type': 'BlockBlob' },
            expiresAtMs: Date.now() + 7200_000,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }

      if (init?.method === 'PUT') {
        putHeaders.push(new Headers(init.headers));
        const buf = init.body as ArrayBuffer;
        stored.set('blob-123', new Uint8Array(buf));
        return new Response(null, { status: 201 });
      }

      if (init?.method === 'GET' && url.includes('/api/blobs/blob-123')) {
        const bytes = stored.get('blob-123');
        if (!bytes) return new Response(null, { status: 404 });
        const copy = new Uint8Array(bytes.byteLength);
        copy.set(bytes);
        return new Response(copy.buffer, {
          status: 200,
          headers: { 'Content-Length': String(bytes.byteLength) },
        });
      }

      return new Response(null, { status: 404 });
    };

    const client = new BlobClient('https://relay.example.com', {
      app: 'hearthboard',
      apiKey: 'cr_secret_xyz',
      fetchImpl: mockFetch,
    });

    const original = randomBytes(4096);
    const stages: string[] = [];
    const ref = await client.uploadEncrypted('room-id-1', original, {
      ttlSeconds: 3600,
      onStage: (s) => stages.push(s),
    });

    expect(stages).toEqual(['encrypting', 'requesting_grant', 'uploading']);
    expect(grantCalls).toHaveLength(1);
    expect(grantCalls[0].headers.get('X-Api-Key')).toBe('cr_secret_xyz');
    expect(grantCalls[0].body).toEqual({
      room: 'room-id-1',
      contentLength: original.byteLength + 16,
      app: 'hearthboard',
      ttlSeconds: 3600,
    });
    expect(putHeaders[0].get('x-ms-blob-type')).toBe('BlockBlob');
    expect(putHeaders[0].get('Content-Type')).toBe('application/octet-stream');
    expect(ref.blobId).toBe('blob-123');

    // Stored bytes are encrypted (not equal to plaintext)
    expect(stored.get('blob-123')).not.toEqual(original);

    const decrypted = await client.downloadDecrypted(ref);
    expect(decrypted).toEqual(original);
  });

  it('maps 401/403/404/410/429 and oversized blobs to typed errors', async () => {
    const statusFetch =
      (status: number): typeof fetch =>
      async () =>
        new Response(null, { status });

    await expect(
      new BlobClient('https://relay.example.com', { fetchImpl: statusFetch(401) }).uploadEncrypted(
        'r',
        new Uint8Array([1, 2, 3]),
      ),
    ).rejects.toBeInstanceOf(BlobUnauthorizedError);

    await expect(
      new BlobClient('https://relay.example.com', { fetchImpl: statusFetch(429) }).uploadEncrypted(
        'r',
        new Uint8Array([1, 2, 3]),
      ),
    ).rejects.toBeInstanceOf(BlobRateLimitedError);

    const dummyRef = {
      downloadUrl: '/api/blobs/b1?sig=s&exp=9999999999',
      fileKeyB64: bytesToBase64(randomBytes(32)),
      ivB64: bytesToBase64(randomBytes(12)),
      expiresAtMs: Date.now() + 60_000,
    };

    for (const code of [403, 404, 410]) {
      await expect(
        new BlobClient('https://relay.example.com', { fetchImpl: statusFetch(code) }).downloadDecrypted(
          dummyRef,
        ),
      ).rejects.toBeInstanceOf(BlobExpiredError);
    }

    // Expired locally before network call
    await expect(
      new BlobClient('https://relay.example.com', { fetchImpl: statusFetch(200) }).downloadDecrypted({
        ...dummyRef,
        expiresAtMs: Date.now() - 1000,
      }),
    ).rejects.toBeInstanceOf(BlobExpiredError);

    // Oversized Content-Length
    await expect(
      new BlobClient('https://relay.example.com', {
        fetchImpl: async () => new Response(new Uint8Array(64), { status: 200 }),
      }).downloadDecrypted(dummyRef, { maxCiphertextBytes: 16 }),
    ).rejects.toBeInstanceOf(BlobTooLargeError);
  });

  it('fetches /api/config fields accurately', async () => {
    const cfg = await fetchRelayConfig('https://relay.example.com', {
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            protocolVersion: 1,
            maxPeersPerRoom: 10,
            maxPeersPerRoomCeiling: 32,
            maxFrameBytes: 65536,
            maxBlobBytes: 10485760,
            blobMaxAgeSeconds: 7200,
            uploadGrantTtlSeconds: 300,
            idleRoomTtlSeconds: 900,
            requireApiKey: true,
          }),
          { status: 200 },
        ),
    });

    expect(cfg).toEqual({
      protocolVersion: 1,
      maxPeersPerRoom: 10,
      maxPeersPerRoomCeiling: 32,
      maxFrameBytes: 65536,
      maxBlobBytes: 10485760,
      blobMaxAgeSeconds: 7200,
      uploadGrantTtlSeconds: 300,
      idleRoomTtlSeconds: 900,
      requireApiKey: true,
    });
  });

  it('preserves globalThis receiver when calling fetch in BlobClient and fetchRelayConfig', async () => {
    const originalFetch = globalThis.fetch;
    const stored = new Map<string, Uint8Array>();

    globalThis.fetch = async function (
      this: unknown,
      input: RequestInfo | URL,
      init?: RequestInit,
    ): Promise<Response> {
      if (this !== globalThis) {
        throw new TypeError("Failed to execute 'fetch' on 'Window': Illegal invocation");
      }

      const url = typeof input === 'string' ? input : input.toString();
      if (url.endsWith('/api/config')) {
        return new Response(
          JSON.stringify({
            protocolVersion: 1,
            maxPeersPerRoom: 10,
            maxPeersPerRoomCeiling: 32,
            maxFrameBytes: 65536,
            maxBlobBytes: 10485760,
            blobMaxAgeSeconds: 7200,
            uploadGrantTtlSeconds: 300,
            idleRoomTtlSeconds: 900,
            requireApiKey: false,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }

      if (url.endsWith('/api/blobs/upload-grant')) {
        return new Response(
          JSON.stringify({
            blobId: 'blob-receiver-test',
            uploadUrl: '/api/blobs/blob-receiver-test?sig=u',
            downloadUrl: '/api/blobs/blob-receiver-test?sig=d',
            uploadMethod: 'PUT',
            expiresAtMs: Date.now() + 7200_000,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }

      if (init?.method === 'PUT' && url.includes('/api/blobs/blob-receiver-test')) {
        stored.set('blob-receiver-test', new Uint8Array(init.body as ArrayBuffer));
        return new Response(null, { status: 201 });
      }

      if (init?.method === 'GET' && url.includes('/api/blobs/blob-receiver-test')) {
        const bytes = stored.get('blob-receiver-test');
        if (!bytes) return new Response(null, { status: 404 });
        const copy = new Uint8Array(bytes.byteLength);
        copy.set(bytes);
        return new Response(copy.buffer, {
          status: 200,
          headers: { 'Content-Length': String(bytes.byteLength) },
        });
      }

      return new Response(null, { status: 404 });
    } as typeof fetch;

    try {
      const payload = randomBytes(512);

      // 1) Default fetchImpl (uses globalThis.fetch)
      const defaultClient = new BlobClient('https://relay.example.com');
      const ref1 = await defaultClient.uploadEncrypted('room-receiver-1', payload);
      expect(await defaultClient.downloadDecrypted(ref1)).toEqual(payload);

      // 2) Explicitly passing globalThis.fetch
      const explicitClient = new BlobClient('https://relay.example.com', {
        fetchImpl: globalThis.fetch,
      });
      const ref2 = await explicitClient.uploadEncrypted('room-receiver-2', payload);
      expect(await explicitClient.downloadDecrypted(ref2)).toEqual(payload);

      // 3) fetchRelayConfig without explicit fetchImpl
      const cfg = await fetchRelayConfig('https://relay.example.com');
      expect(cfg).not.toBeNull();
      expect(cfg?.protocolVersion).toBe(1);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
