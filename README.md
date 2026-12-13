# `@cloud-relay/sdk` (TypeScript / Web / Node)

Zero-knowledge, end-to-end encrypted WebSocket relay and ephemeral blob client SDK for TypeScript, browsers, and Node 22+.

> Part of the [Cloud Relay SDKs](../README.md) · Wire & crypto spec: [`PROTOCOL.md`](../../PROTOCOL.md)

---

## Installation (Direct from GitHub)

No npm registry account is required. Pin a released `sdk-vX.Y.Z` version directly in `package.json`:

```json
{
  "dependencies": {
    "@cloud-relay/sdk": "https://github.com/mluparu/cloud-relay/releases/download/sdk-v1.0.0/cloud-relay-sdk-1.0.0.tgz"
  }
}
```

Or install from the CLI:

```bash
npm install https://github.com/mluparu/cloud-relay/releases/download/sdk-v1.0.0/cloud-relay-sdk-1.0.0.tgz
```

*(Alternative for environments using git auth / orphan dist tags: `"@cloud-relay/sdk": "github:mluparu/cloud-relay#ts-v1.0.0"`.)*

### Optional Local Development Override (Vite)

If you are iterating on `sdks/ts` locally before pushing a tag, keep `package.json` pinned to GitHub and add an opt-in alias in your app's `vite.config.ts` driven by a gitignored `.env.local`:

```ts
// vite.config.ts
import { defineConfig } from 'vite';
import path from 'node:path';

export default defineConfig({
  resolve: {
    alias: process.env.LOCAL_CLOUD_RELAY_SDK
      ? { '@cloud-relay/sdk': path.resolve(__dirname, process.env.LOCAL_CLOUD_RELAY_SDK) }
      : undefined,
  },
});
```

```dotenv
# .env.local (gitignored)
LOCAL_CLOUD_RELAY_SDK=../../cloud-relay/sdks/ts/src/index.ts
```

---

## Quick Start

### 1. Define Your Layer 3 Schema & Codec

Layer 3 payloads are completely app-defined. Define your TypeScript message union and wrap it with `jsonCodec` (or use `utf8TextCodec()` / `bytesCodec()` for custom formats):

```ts
import { jsonCodec } from '@cloud-relay/sdk';

export const APP_ID = 'my-poll';
export const APP_DOMAIN = 'cloud-relay-v1:my-poll';

export type PollMessage =
  | { type: 'hello'; name: string }
  | { type: 'vote'; optionId: string; voterId: string }
  | { type: 'poll_state'; question: string; counts: Record<string, number> };

export const pollCodec = jsonCodec<PollMessage>((raw) => {
  if (!raw || typeof raw !== 'object' || typeof (raw as { type?: unknown }).type !== 'string') {
    throw new Error('Invalid Layer 3 payload');
  }
  return raw as PollMessage;
});
```

### 2. Host Flow (Create a Room & Pair URL)

The host generates a 32-byte `SessionSecret`, derives `RendezvousID` + `SessionKey` using `APP_DOMAIN`, generates a `hostSecret`, and creates a pairing URL whose `#fragment` never leaves the browser:

```ts
import {
  EncryptedChannel,
  buildPairingUrl,
  deriveSession,
  generateHostControlSecret,
  generateSessionSecret,
} from '@cloud-relay/sdk';

const relayBaseUrl = import.meta.env.VITE_RELAY_URL ?? window.location.origin;
const apiKey = import.meta.env.VITE_RELAY_API_KEY; // optional locally; required on Azure

const secret = generateSessionSecret();
const hostSecret = generateHostControlSecret();
const session = await deriveSession(secret.bytes, APP_DOMAIN);
const expiresAtMs = Date.now() + 10 * 60_000;

// Share as a QR code or link (secret lives only in #fragment)
const pairingUrl = buildPairingUrl({
  pairingBaseUrl: window.location.origin,
  secretB64u: session.secretB64u,
  expiresAtMs,
  // Optional: include &r= only if guests don't already have relayBaseUrl baked in
  relayOverride: relayBaseUrl !== window.location.origin ? relayBaseUrl : undefined,
});

const channel = new EncryptedChannel({
  relayBaseUrl,
  session,
  role: { role: 'host', hostSecret, maxPeers: 12 },
  app: APP_ID,
  apiKey,
  codec: pollCodec,
  onStateChange: (state) => console.log('Connection:', state),
  onPeerCount: (peers) => console.log('Peers in room:', peers),
  onMessage: async (msg, fromPeerId) => {
    if (msg.type === 'hello') {
      await channel.send({ type: 'poll_state', question: 'Lunch?', counts: { pizza: 2, sushi: 1 } });
    } else if (msg.type === 'vote') {
      console.log(`Vote from ${fromPeerId}:`, msg.optionId);
    }
  },
  onExpired: (reason) => console.log('Room ended:', reason),
  onError: (code, message) => console.warn('Relay error:', code, message),
});

channel.connect();

// Later, when rotating or ending the session cleanly:
// await channel.expireAndClose(optionalGoodbyeMessage, 'room_rotated');
```

### 3. Guest Flow (Join from `#fragment` URL)

Guests parse `#s=<secret>&e=<expiresAtMs>[&r=<relayUrl>]` from `window.location.hash`, derive the exact same `session`, and connect:

```ts
import {
  EncryptedChannel,
  deriveSession,
  parsePairingFragment,
} from '@cloud-relay/sdk';

const parsed = parsePairingFragment(window.location.hash, {
  defaultRelayBaseUrl: import.meta.env.VITE_RELAY_URL ?? window.location.origin,
  pageOrigin: window.location.origin, // blocks insecure http/ws #r= overrides on https pages
});

if (!parsed || parsed.isExpired) {
  throw new Error('Missing or expired pairing link');
}

const session = await deriveSession(parsed.secretB64u, APP_DOMAIN);

const channel = new EncryptedChannel({
  relayBaseUrl: parsed.relayHttpBase,
  session,
  role: { role: 'guest' },
  app: APP_ID,
  apiKey: import.meta.env.VITE_RELAY_API_KEY,
  codec: pollCodec,
  onJoined: async () => {
    await channel.send({ type: 'hello', name: 'Guest' });
  },
  onMessage: (msg) => {
    console.log('Received E2EE message:', msg);
  },
  onExpired: (reason) => {
    console.log('Session expired:', reason);
  },
});

channel.connect();
```

---

## Ephemeral E2EE Blobs (`BlobClient`)

Use `BlobClient` for files/images larger than the 64 KB WebSocket frame limit (up to the server's `maxBlobBytes`, default 10 MB, max 2-hour retention). `BlobClient` encrypts raw `Uint8Array` bytes with a fresh per-file 32-byte AES-256-GCM key before upload; send the returned `EncryptedBlobRef` over your `EncryptedChannel`:

```ts
import {
  BlobClient,
  BlobExpiredError,
  BlobRateLimitedError,
  BlobTooLargeError,
  BlobUnauthorizedError,
} from '@cloud-relay/sdk';

const blobs = new BlobClient(relayBaseUrl, {
  app: APP_ID,
  apiKey: import.meta.env.VITE_RELAY_API_KEY,
});

// Upload encrypted bytes (returns { blobId, downloadUrl, fileKeyB64, ivB64, ciphertextBytes, expiresAtMs })
const plaintextBytes = new Uint8Array(await file.arrayBuffer());
const ref = await blobs.uploadEncrypted(session.rendezvousId, plaintextBytes, {
  ttlSeconds: 3600,
  onStage: (stage) => console.log('Upload stage:', stage),
});

// Download & decrypt on another peer (share `ref` inside an EncryptedChannel message)
try {
  const decryptedBytes = await blobs.downloadDecrypted(ref);
} catch (err) {
  if (err instanceof BlobExpiredError) {
    console.warn('Blob expired (HTTP 403/404/410 or past expiresAtMs)');
  } else if (err instanceof BlobUnauthorizedError) {
    console.error('Missing or invalid API key');
  } else if (err instanceof BlobRateLimitedError || err instanceof BlobTooLargeError) {
    console.warn(err.message);
  } else {
    throw err;
  }
}
```

---

## Browser HTTP Fallback & Server Capabilities

- **Plain HTTP LAN environments:** Mobile browsers disable `crypto.subtle` on non-localhost `http://` origins. The SDK transparently falls back to pure-JS `@noble/hashes` and `@noble/ciphers` with identical wire output.
- **Runtime server config:** Call `await fetchRelayConfig(relayBaseUrl)` to inspect `maxPeersPerRoom`, `maxPeersPerRoomCeiling`, `maxFrameBytes`, `maxBlobBytes`, `blobMaxAgeSeconds`, and `requireApiKey`.
- **Raw Layer 1 transport:** If you want to manage encryption yourself, import `RelayTransport` directly from `@cloud-relay/sdk`.

---

## Developing & Testing This SDK Locally

From `sdks/ts/`:

```powershell
npm install
npm test        # Vitest suite (verifies ../../test-vectors/crypto-v1.json under WebCrypto & @noble)
npm run typecheck
npm run build   # Outputs ESM + .d.ts into dist/
npm pack --dry-run
```
