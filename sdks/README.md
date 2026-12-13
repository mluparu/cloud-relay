# Cloud Relay Client SDKs

Client SDKs for building zero-knowledge, end-to-end encrypted (E2EE) multi-device apps on top of **Cloud Relay**. Every SDK implements the same 3-layer architecture and passes the shared interoperability test vectors in [`../test-vectors/crypto-v1.json`](../test-vectors/crypto-v1.json).

---

## Available SDKs

| Language / Runtime | Package / Artifact | Status | Guide & Examples |
| :--- | :--- | :--- | :--- |
| **TypeScript / Web / Node 22+** | `@cloud-relay/sdk` | Ready | [TypeScript SDK README](ts/README.md) |
| **Kotlin / JVM 17 / Android** | `dev.cloudrelay.sdk` (`com.github.mluparu:cloud-relay`) | Ready | [Kotlin SDK README](kotlin/README.md) |
| **.NET (`net8.0` / `net10.0`)** | `CloudRelay.Client` | Planned | [.NET SDK README](dotnet/README.md) · [Roadmap](dotnet/TODO.md) |

---

## Architecture Overview (3 Layers)

1. **Layer 1 — Wire Transport (`RelayTransport`):**
   Manages the `/ws` WebSocket lifecycle, host/guest `join`, `ping`/`pong` keepalive (25 s), exponential backoff reconnects, `expire_room` / `room_expired` (`4100`), policy termination (`1008`), 64 KB pre-send frame validation, and `GET /api/config` discovery. The relay never inspects inner payloads.
2. **Layer 2 — Crypto, Channel & Blobs (`EncryptedChannel`, `BlobClient`, `PairingUrl`):**
   - Derives an opaque `RendezvousID` and 32-byte AES-256-GCM `SessionKey` via HKDF-SHA256 using your app's `appDomain` as the salt (`RendezvousID` is also bound as AEAD AAD).
   - Bridges encrypted frames to your app's typed payloads via a pluggable `PayloadCodec<TOut, TIn>`.
   - Provides raw-byte E2EE ephemeral blob upload (`POST /api/blobs/upload-grant` + `PUT`) and download (`GET` + AES-256-GCM decrypt) with per-file random 32-byte keys.
3. **Layer 3 — Your Application Protocol & State (App-Owned):**
   Define your own `app` slug, `appDomain` salt, message types, validation, state machine, and UI. **You do not need to modify or redeploy Cloud Relay to add a new app.**

---

## Getting Started (Step by Step)

### 1. Choose a Relay Endpoint
- **Local dev (no Docker required):**
  From the repository root, run:
  ```powershell
  .\scripts\run-local.ps1 -NoDocker
  ```
  The relay listens on `http://127.0.0.1:5280` (`Relay:RequireApiKey = false` locally). For Android emulators, reach the host machine via `http://10.0.2.2:5280`.
- **Azure (`devtest` / `prod`):**
  Use the HTTPS relay URL recorded in your local gitignored `azure-environments.json` (initialized from [`../azure-environments.example.json`](../azure-environments.example.json)) after running `.\scripts\deploy-azure.ps1`. Azure deployments enforce `Relay__RequireApiKey=true`.

### 2. Provision a Developer API Key (Required for Azure)
Ask the relay operator to generate and register a key (or run these yourself if you operate the relay):

```powershell
# Generate a key + SHA-256 auth hash
.\scripts\new-api-key.ps1 -Alias my-app

# Register only the hash on the Azure Container App (zero redeploy)
.\scripts\manage-api-keys.ps1 -Action add -Environment devtest -Alias my-app -Hash <hex64>
```

Keep the raw key out of git (use `.env.local`, CI secrets, `local.properties`, or environment variables). Locally with `run-local.ps1 -NoDocker`, `apiKey` can be omitted.

### 3. Pick an `app` Slug & `appDomain` Salt
Every application should define two constants:
- **`appId` (`app`):** A non-PII lowercase slug matching `^[a-z0-9][a-z0-9-]{1,31}$` (e.g., `"my-poll-app"`). Sent in `join` and `upload-grant` so the relay scopes room namespaces and emits per-app OpenTelemetry metrics (`relay.app`).
- **`appDomain`:** A unique HKDF-SHA256 salt string (recommended convention: `"cloud-relay-v1:<appId>"`, e.g., `"cloud-relay-v1:my-poll-app"`). Must match across all clients of your app; isolates both `RendezvousID` and `SessionKey` cryptographically from every other app on the relay.

### 4. Consume an SDK Directly from GitHub
SDK releases are tagged on GitHub as `sdk-vX.Y.Z` (e.g., `sdk-v1.0.0`) without requiring npm, Maven Central, or NuGet registries:
- **TypeScript:** Install the release `.tgz` tarball URL (or orphan `ts-vX.Y.Z` tag) in `package.json` — see [ts/README.md](ts/README.md).
- **Kotlin / Android:** Resolve `com.github.mluparu:cloud-relay:sdk-vX.Y.Z` via JitPack in Gradle KTS — see [kotlin/README.md](kotlin/README.md).
- **Local iteration before pushing:** Both language READMEs also show the opt-in gitignored local override (Vite alias / Gradle `includeBuild`) so you can test uncommitted SDK changes in an app repo immediately.

---

## Further Reading

- [`../PROTOCOL.md`](../PROTOCOL.md) — Canonical wire frames, HKDF/AES-GCM cryptography, blob grants, API key hashing, and telemetry privacy rules.
- [`../test-vectors/crypto-v1.json`](../test-vectors/crypto-v1.json) — Interoperability test vectors verified by `.NET`, `ts`, and `kotlin`.
- [`../samples/TODO.md`](../samples/TODO.md) — Planned multi-app demos and showcase samples.
