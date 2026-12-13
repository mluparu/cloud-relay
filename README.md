# Cloud Relay

**Cloud Relay** is a standalone, multi-app, zero-knowledge WebSocket relay and ephemeral E2EE blob storage service built with **.NET 10 + .NET Aspire 17** and deployed to **Azure Container Apps + Azure Blob Storage**, accompanied by first-party **TypeScript** and **Kotlin/JVM** client SDKs.

Any number of client applications (TV boards, phone companions, party games, ephemeral file drops) can share a single Cloud Relay deployment **without redeploying the relay**: each app self-isolates cryptographically via its own HKDF `appDomain` salt and optional `app` slug, while developer API keys (`Relay:ApiKeyHashes`), per-IP/per-peer rate limits, and room/blob quotas protect the shared infrastructure.

---

## Repository Layout

```text
cloud-relay/
├── PROTOCOL.md                     # Canonical Layer 1 (WS) & Layer 2 (HKDF/AES-GCM/Blobs) spec
├── azure-environments.example.json # Template for local gitignored azure-environments.json (schemaVersion: 1)
├── nuget.config                    # NuGet v3 package source configuration
├── test-vectors/
│   └── crypto-v1.json              # Verified HKDF-SHA256 + AES-256-GCM interop test vectors
├── backend/
│   ├── CloudRelay.sln
│   ├── azure.yaml                  # Azure Developer CLI (azd) manifest (host: containerapp)
│   ├── CloudRelay.AppHost/         # .NET Aspire orchestrator (Azurite / Azure Storage + ACA)
│   ├── CloudRelay.ServiceDefaults/ # Zero-PII OpenTelemetry scrubbing + /health, /alive
│   ├── CloudRelay.Server/          # Blind WS relay, API key auth, E2EE blob grants & proxy
│   └── CloudRelay.Server.Tests/    # xUnit + WebApplicationFactory integration tests
├── sdks/
│   ├── README.md                   # Getting started with Cloud Relay client SDKs
│   ├── ts/                         # TypeScript/Web SDK (@cloud-relay/sdk)
│   ├── kotlin/                     # Pure Kotlin/JVM 17 SDK (JitPack-ready)
│   └── dotnet/                     # Planned .NET client SDK (README.md & TODO.md)
├── samples/TODO.md                 # Roadmap for multi-app demos & Hearthboard showcase
└── scripts/
    ├── run-local.ps1               # Local dev via Aspire AppHost (Docker/Azurite) or -NoDocker
    ├── run-lan.ps1                 # LAN mode (auto LAN IP, single-port Blind Proxy, CORS=*)
    ├── deploy-azure.ps1            # Branch-gated multi-env Azure deployer (devtest / prod)
    ├── AzureDeployHelpers.psm1     # Git gate, URL discovery, and azure-environments.json helpers
    ├── deploy-azure.Tests.ps1      # Self-contained PowerShell tests for deploy-azure
    ├── new-api-key.ps1             # Generates a cryptographically random API key + SHA-256 hashes
    ├── manage-api-keys.ps1         # Add/list/revoke hashed API keys on Azure Container Apps
    └── manage-api-keys.Tests.ps1   # Offline unit tests for API key generation & management
```

---

## Quick Start (Local & LAN)

All commands run in PowerShell from the repository root (`D:\src\playground\cloud-relay`).

### 1. Local Mode (Docker + Aspire + Azurite, or Docker-less)

```powershell
# Full .NET Aspire AppHost (requires Docker Desktop for Azurite Blob Storage)
.\scripts\run-local.ps1

# Standalone Docker-less mode (ephemeral local temp-dir blob store via Blind Proxy)
.\scripts\run-local.ps1 -NoDocker
```

In `-NoDocker` mode, the relay listens on `http://127.0.0.1:5280` (`Relay:RequireApiKey = false` by default locally, `Cors:AllowedOrigins = ["*"]`).

### 2. LAN Mode (Real Phones + TVs on Local Wi-Fi)

```powershell
.\scripts\run-lan.ps1
```

Binds `http://0.0.0.0:5280`, enables single-port Blind Proxy mode (using Azurite on `127.0.0.1:10000` if running, otherwise ephemeral local temp fallback), sets `Cors__AllowedOrigins__0=*` for cross-origin Vite/SPA apps, and prints the LAN URL and Windows Firewall rule.

---

## Deploying to Microsoft Azure (`devtest` & `prod`)

Cloud Relay uses branch-based multi-environment deployment via `azd` and [`scripts/deploy-azure.ps1`](scripts/deploy-azure.ps1):

| Git Branch | Target Env | `azd` Environment | Safety Gates |
| :--- | :--- | :--- | :--- |
| `main` | `devtest` | `cloud-relay-devtest` | Ready anytime |
| `prod` | `prod` | `cloud-relay-prod` | Clean `git status --porcelain` **AND** git tag pointing directly at `HEAD` |
| Other / detached | *(blocked)* | — | Blocked unless `-Environment devtest` is explicitly passed (`-Environment prod` never bypasses gates) |

```powershell
# Dry-run validation
.\scripts\deploy-azure.ps1 -DryRun

# Deploy devtest (on main)
.\scripts\deploy-azure.ps1

# Deploy prod (on clean, tagged prod branch)
git checkout prod
git tag -a relay-v1.0.0 -m "Cloud Relay v1.0.0"
.\scripts\deploy-azure.ps1
```

> **Note:** `azure-environments.json` is gitignored so your deployed Azure URLs are never published in the public repository. On your first `deploy-azure.ps1` run, it auto-initializes from [`azure-environments.example.json`](azure-environments.example.json) and stores your local `devtest`/`prod` URLs.

### Managing Developer API Keys (Zero-Redeploy Onboarding)

Azure deployments enable `Relay__RequireApiKey=true` by default (fail-closed until at least one key hash is configured). Generate and manage hashed keys without rebuilding or redeploying code:

```powershell
# Generate a random key + auth hash + non-PII telemetry ID offline
.\scripts\new-api-key.ps1 -Alias announcement-board

# Add the key hash directly to the deployed Azure Container App (never sends raw key to Azure)
.\scripts\manage-api-keys.ps1 -Action add -Environment devtest -Alias announcement-board -Hash <hex64>

# List configured key hashes / aliases
.\scripts\manage-api-keys.ps1 -Action list -Environment devtest

# Revoke a key by alias or hash
.\scripts\manage-api-keys.ps1 -Action revoke -Environment devtest -Alias announcement-board
```

---

## Client SDKs

See [`sdks/README.md`](sdks/README.md) for how to choose an `app` slug and `appDomain`, obtain an API key, and consume the SDKs directly from GitHub:

- [TypeScript / Web / Node SDK (`sdks/ts/README.md`)](sdks/ts/README.md)
- [Kotlin / JVM 17 / Android SDK (`sdks/kotlin/README.md`)](sdks/kotlin/README.md)
- [.NET SDK (`sdks/dotnet/README.md`, planned)](sdks/dotnet/README.md)

---

## Running Automated Tests

```powershell
# .NET Backend integration & unit tests (WS, Blobs, API keys, CORS, Quotas, Crypto Vectors)
dotnet test .\backend\CloudRelay.sln

# PowerShell Azure deployment workflow tests
pwsh -NoProfile -File .\scripts\deploy-azure.Tests.ps1

# PowerShell API key helper & management tests
pwsh -NoProfile -File .\scripts\manage-api-keys.Tests.ps1
```
