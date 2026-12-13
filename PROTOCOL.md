# Cloud Relay — Wire Protocol, Cryptography & Security Contract (v1)

This document defines the canonical **Layer 1 (Blind WebSocket Relay)** and **Layer 2 (End-to-End Encryption & Ephemeral Blob Storage)** contract shared by the Cloud Relay backend (`backend/`) and all client SDKs (`sdks/ts/`, `sdks/kotlin/`, and future SDKs).

Layer 3 (application-specific message schemas, UI, pairing rotation timers, and state machines) is owned exclusively by each consumer application.

---

## 1. Architecture & Layer Boundaries

| Layer | Responsibility | Server Visibility |
| :--- | :--- | :--- |
| **Layer 1: Transport (`/ws`)** | Ephemeral in-memory rooms (`"{app}:{room}"`), peer fan-out, host-authenticated room expiration (`4100`), idle eviction, rate limits & quotas. | Sees `app` slug, opaque `room` (`RendezvousID`), peer count, frame sizes, and hashed API key telemetry ID (`relay.key_id`). |
| **Layer 2: E2EE & Ephemeral Blobs** | HKDF-SHA256 key derivation (`appDomain` salt), AES-256-GCM message & blob encryption, short-lived blob upload grants & ≤ 2-hour ciphertext retention. | **Zero knowledge** of `SessionSecret`, `SessionKey`, `fileKey`, message plaintext, or blob plaintext. |
| **Layer 3: Application Protocol** | App-defined message types, codecs, QR/deep-link URLs, rotation policy, and app state. | Completely opaque to the relay. |

---

## 2. Cryptography Specification & Domain Separation

### 2.1 Key Derivation (HKDF-SHA256)

Every application isolates its room namespace and encryption keys using a distinct UTF-8 `appDomain` salt:
- Default convention for new apps: `"cloud-relay-v1:<appId>"` (e.g., `"cloud-relay-v1:demo"`).
- Existing apps may retain their legacy domain string (e.g., `"hearthboard-v1"` for Hearthboard).

Given:
- `IKM` = 32 cryptographically random bytes (`SessionSecret`, encoded as 43-char unpadded base64url when shared out-of-band such as a URL `#fragment`).
- `salt` = UTF-8 bytes of `appDomain`.

Clients derive:
- `RendezvousID` = `base64url_nopad(HKDF-SHA256(IKM, salt, info = "room-id", length = 32))` (43 chars).
- `SessionKey` = `HKDF-SHA256(IKM, salt, info = "e2ee-key", length = 32)` (32 bytes, AES-256-GCM).

> **URL Fragment Rule:** Out-of-band pairing links SHOULD place `SessionSecret` strictly inside the URL `#fragment` (e.g., `https://<app-origin>/#s=<SessionSecretB64Url>&e=<ExpiresAtUnixMs>[&r=<EncodedRelayBaseUrl>]`). URL fragments are never sent in HTTP requests or server access logs.

### 2.2 Message Encryption (AES-256-GCM)

- **Key:** `SessionKey` (32 bytes).
- **IV / Nonce:** 12 cryptographically random bytes per message, standard base64 on the wire.
- **AAD:** UTF-8 bytes of `RendezvousID` (the 43-character base64url string).
- **Ciphertext:** `ciphertext || 16-byte GCM tag` (128-bit tag appended), standard base64 on the wire.

### 2.3 Ephemeral Blob Encryption (AES-256-GCM)

- **Key:** Per-blob random 32-byte `fileKey` (shared between peers inside an E2EE Layer 3 message).
- **IV / Nonce:** Per-blob random 12-byte `iv`.
- **AAD:** Empty (none).
- **Payload:** Raw `ciphertext || 16-byte GCM tag` uploaded as `application/octet-stream`.

### 2.4 Verified Interoperability Test Vectors

Canonical test vectors live in [`test-vectors/crypto-v1.json`](test-vectors/crypto-v1.json) and MUST be verified by every SDK and backend test suite:

1. **`hearthboard-v1`** (`IKM = 000102...1f`, `iv = aabbccddeeff001122334455`, `plaintext = {"type":"hello","handle":"Warm Finch"}`):
   - `roomIdB64u`: `SviBvQA0Yet6By5kvRf2uyqjH9dngx3t7S26xjbut-w`
   - `sessionKeyHex`: `f00b5e8e3c13e9837c876a90accc030d05e53f85166b6af2a618786b3e821b89`
   - `ctB64`: `r8Oi3H0h4GI01UA8VMPi1D/YmKZijkNjJ5EUQxjH/Y0/sC3BObjfCIVN0g7rr4I1RgmLUUff`
2. **`cloud-relay-v1:demo`** (same `IKM`, `iv`, `plaintext` — verifies domain separation):
   - `roomIdB64u`: `TO1Sjb8pFonRiqptouWBPgQI7PFp8PlkT9riLPmcdqc`
   - `sessionKeyHex`: `3ff7d4951b517ff2c2ec86e559f9853f8dcac4b25883747b274a13adfffee461`
   - `ctB64`: `nVneaI+lVJLpA9kQRroLsJtSIVsHqDa85+RTX5pNA64eeNC2C8G4YG1xBnMkIXb2IWlTGgID`

---

## 3. API Key Authentication & Zero-PII Observability

Cloud Relay supports optional (enabled by default in Azure deployments) shared developer API keys so new apps can onboard without redeploying the relay while preventing unauthorized third-party free-riding.

### 3.1 API Key Hashing & Configuration

Raw API keys are **never** stored in relay configuration or logs:
- **Auth hash (stored in `Relay:ApiKeyHashes`):**
  `SHA256("cloud-relay-auth-v1:" + rawApiKey)` encoded as 64 lowercase hex characters.
- **`Relay:ApiKeyHashes` format:** Comma-, semicolon-, or newline-separated entries of either:
  - `<hex64>`
  - `<alias>:<hex64>` where `<alias>` matches `^[a-z0-9][a-z0-9_-]{0,31}$`
- Verification uses constant-time comparison (`CryptographicOperations.FixedTimeEquals`).
- **Fail-closed behavior:** If `Relay:RequireApiKey = true` and `Relay:ApiKeyHashes` contains zero valid entries, all authenticated requests (`join` and `POST /api/blobs/upload-grant`) are rejected as unauthorized (`1008` / `401`).

### 3.2 Non-PII Telemetry Policy

To enable multi-app traffic & cost analysis without sacrificing privacy:

- **Intentionally emitted (non-PII):**
  - `relay.app`: The optional application slug sent on `join` / `upload-grant` (matches `^[a-z0-9][a-z0-9-]{1,31}$`, default `"default"`). **`relay.app` is NOT considered PII** and is intentionally attached to OpenTelemetry metrics and structured logs.
  - `relay.key_id`: Non-PII developer key identifier:
    - `<alias>` if configured on the matched `Relay:ApiKeyHashes` entry, otherwise
    - `"k_" + first 12 lowercase hex chars of SHA256("cloud-relay-telemetry-v1:" + rawApiKey)`
    - `"anonymous"` when `RequireApiKey = false` and no key was provided.
- **Strictly scrubbed / NEVER logged or traced:**
  - `apiKey`, `X-Api-Key` header, `hostSecret`, `room` (`RendezvousID`), query strings (`url.query`, `http.query`, query portion of `url.full` / `http.url`), SAS signatures, and E2EE ciphertexts.

---

## 4. Layer 1: WebSocket Wire Protocol (`/ws`)

All frames are UTF-8 camelCase JSON text frames. Binary frames are rejected.

### Default Transport Limits & Guardrails
- **Max frame size:** `65,536` bytes (64 KB).
- **Join timeout:** `10` seconds after WS upgrade if no `join` frame is received.
- **Max peers per room:** Default `10`; host may request `maxPeers` clamped to `[2, 32]`.
- **Global & per-peer quotas:** `MaxActiveRooms = 200`, `MaxTombstones = 2000`, per-IP WS connect limit `60/min`, per-peer WS frame token bucket `30 frames/sec` (burst `60`).
- **Idle room TTL:** `900` seconds (15 minutes). **Tombstone TTL:** `7200` seconds (2 hours).

### Client → Relay Frames

1. **Join Room:**
   ```json
   {
     "t": "join",
     "room": "<RendezvousID>",
     "role": "host",
     "app": "announcement-board",
     "apiKey": "<raw-api-key>",
     "hostSecret": "<base64url, required if role=host, min 16 chars>",
     "maxPeers": 10
   }
   ```
   - `room`: Must match `^[A-Za-z0-9_-]{32,64}$`.
   - `app`: Optional slug matching `^[a-z0-9][a-z0-9-]{1,31}$` (defaults to `"default"`). Internal room key is `"{app}:{room}"`.
   - `apiKey`: Required when `Relay:RequireApiKey = true` (omittable when `false`). Sent in the `join` JSON frame rather than the WebSocket URL query string so browser APIs work cleanly and keys never appear in URL logs.
   - `role`: `"host"` (creates room or reconnects with matching constant-time SHA-256 `hostSecret`) or `"guest"` (joins existing active room; unknown room returns `room_expired` with reason `"room_not_found"` and closes with `4100`).
   - `maxPeers`: Optional integer (host-only, clamped to `[2, MaxPeersPerRoomCeiling]`).

2. **Relay Encrypted Frame:**
   ```json
   { "t": "relay", "iv": "<b64-12bytes>", "ct": "<b64-ciphertext+tag>" }
   ```
   - Validated against `MaxFrameBytes` and per-peer token bucket, then fanned out blindly to all OTHER peers in the same `"{app}:{room}"`.

3. **Expire Room (Host only):**
   ```json
   { "t": "expire_room", "hostSecret": "<base64url>", "reason": "qr_rotated" }
   ```
   - `reason`: Optional slug matching `^[a-z0-9_-]{1,32}$` (defaults to `"room_expired"`).
   - Verified via constant-time SHA-256 against the room's registered `hostSecret`. Broadcasts `room_expired` to all peers, closes sockets with `4100` (`"Room expired"`), removes room, and tombstones `"{app}:{room}"` for `TombstoneTtlSeconds`.

4. **Keepalive Ping:**
   ```json
   { "t": "ping" }
   ```
   - Touches room activity timestamp and replies `{ "t": "pong" }`.

### Relay → Client Frames

- `{ "t": "joined", "peerId": "<12-char-hex>", "peers": 2, "maxPeers": 10 }`
- `{ "t": "peer_count", "peers": 3 }`
- `{ "t": "relay", "from": "<peerId>", "iv": "<b64>", "ct": "<b64>" }`
- `{ "t": "room_expired", "reason": "<reason>" }` (followed by WS close code `4100`)
- `{ "t": "error", "code": "room_full" | "rate_limited" | "frame_too_large" | "invalid_message" | "unauthorized" | "quota_exceeded", "message": "..." }`
- `{ "t": "pong" }`

### WebSocket Close Codes

| Close Code | Meaning | Client Reconnect Behavior |
| :--- | :--- | :--- |
| `4100` | Room expired, tombstoned, or guest room not found | **Terminal — MUST NOT reconnect** |
| `1008` | Policy violation (`unauthorized`, `room_full`, `quota_exceeded`, join timeout) | **Terminal — MUST NOT reconnect** |
| `1009` | Frame exceeds `MaxFrameBytes` (`frame_too_large`) | Stop / surface error |
| `1000` | Normal closure / idle room timeout | Reconnect only if session still active |

---

## 5. HTTP API & Ephemeral Blob Storage

### `GET /`
Returns `200 OK`:
```json
{ "service": "cloud-relay", "status": "ok", "protocolVersion": 1 }
```

### `GET /api/health` (plus Aspire `/health`, `/alive`)
Returns `200 OK`: `{ "status": "ok" }`.

### `GET /api/config`
Returns `200 OK` with generic relay capabilities:
```json
{
  "protocolVersion": 1,
  "maxPeersPerRoom": 10,
  "maxPeersPerRoomCeiling": 32,
  "maxFrameBytes": 65536,
  "maxBlobBytes": 10485760,
  "blobMaxAgeSeconds": 7200,
  "uploadGrantTtlSeconds": 300,
  "idleRoomTtlSeconds": 900,
  "requireApiKey": false
}
```

### `POST /api/blobs/upload-grant`
- **Headers:** `Content-Type: application/json`, plus `X-Api-Key: <raw-api-key>` when `RequireApiKey = true`.
- **Request JSON:**
  ```json
  {
    "room": "<RendezvousID>",
    "contentLength": 245760,
    "app": "announcement-board",
    "ttlSeconds": 7200
  }
  ```
  - `app`: Optional slug (defaults to `"default"`), MUST match the `app` used when creating the room.
  - `ttlSeconds`: Optional integer clamped to `[60, BlobMaxAgeSeconds]` (defaults to `BlobMaxAgeSeconds`).
- **Validation & Status Codes:**
  - `401 Unauthorized` (`{ "code": "unauthorized", ... }`): Missing or invalid `X-Api-Key` when required.
  - `400 Bad Request` (`{ "code": "invalid_request", ... }`): Invalid `room`, `app`, or `contentLength` (`< 1` or `> MaxBlobBytes`).
  - `404 Not Found` (`{ "code": "room_not_active", ... }`): Room does not exist.
  - `410 Gone` (`{ "code": "room_expired", ... }`): Room is tombstoned.
  - `429 Too Many Requests` (`{ "code": "rate_limited" | "quota_exceeded", ... }`): Per-IP rate limit or per-room `MaxBlobsPerRoom` quota exceeded.
- **Response (`200 OK`):**
  ```json
  {
    "blobId": "e3b0c442-...",
    "uploadUrl": "https://... or /api/blobs/<blobId>?sig=...&exp=...&len=...",
    "downloadUrl": "https://... or /api/blobs/<blobId>?sig=...&exp=...",
    "uploadMethod": "PUT",
    "uploadHeaders": { "x-ms-blob-type": "BlockBlob" },
    "expiresAt": "2026-12-05T21:45:00Z",
    "expiresAtMs": 1796535900000
  }
  ```
- **Relative URL Resolution:** If `uploadUrl` or `downloadUrl` starts with `/`, clients resolve it against the relay's HTTP origin (e.g., `https://relay.<env>.azurecontainerapps.io` or `http://<LAN_IP>:5280`).
- **Retention Guarantee:** Upload URLs expire after `UploadGrantTtlSeconds` (5 minutes). Blobs expire at most `BlobMaxAgeSeconds` (2 hours) after creation: enforced by `BlobExpirationSweeper` (which also deletes any blob exceeding `MaxBlobBytes`) and backed in Azure Storage by a 1-day lifecycle management rule on `ephemeral-blobs/`.

### Blind Proxy Endpoints (`Blobs:ProxyMode = true` or Local Fallback)
- `PUT /api/blobs/{blobId}?sig=<hmac>&exp=<unix>&len=<maxLen>`: Verifies HMAC-SHA256 signature, expiry (`410`), and enforces exact `<= maxLen` stream cap (`413`). Returns `201 Created`.
- `GET /api/blobs/{blobId}?sig=<hmac>&exp=<unix>`: Verifies HMAC-SHA256 signature and expiry (`410`), enforces `BlobMaxAgeSeconds`, streams `application/octet-stream` with `Cache-Control: private, max-age=300`.

### Catch-all
- `* /api/{**catchall}` returns `404 Not Found` `{ "code": "not_found", "message": "API endpoint not found." }`.
