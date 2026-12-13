# .NET Client SDK — Roadmap (`sdks/dotnet/`)

A lightweight .NET (`net10.0` / `net8.0`) client SDK (`CloudRelay.Client`) is planned for desktop apps, CLI tools, smart-home daemons, and .NET MAUI / Avalonia clients that want to participate in Cloud Relay rooms alongside Web (`sdks/ts/`) and Kotlin/Android (`sdks/kotlin/`) clients.

## Planned Scope

1. **Layer 1 — Transport (`RelayTransport`):**
   - Built on `System.Net.WebSockets.ClientWebSocket` with automatic exponential backoff reconnect.
   - Supports both `Host` (with `hostSecret`, `maxPeers`, `expire_room`) and `Guest` roles, plus `app` slug and `apiKey`.
   - Enforces the 64 KB (`65,536` bytes) frame limit pre-send and treats close codes `4100` (`room_expired`) and `1008` (`unauthorized` / `room_full` / `quota_exceeded`) as terminal (no reconnect loop).
   - 25-second `ping`/`pong` keepalive and `GET /api/config` capability discovery.

2. **Layer 2 — Crypto, Channel & Blobs (`RelayCrypto`, `EncryptedChannel<TOut, TIn>`, `BlobClient`):**
   - Zero third-party crypto dependencies: uses `System.Security.Cryptography.HKDF` (SHA-256) and `System.Security.Cryptography.AesGcm` directly.
   - Required `appDomain` salt parameter for HKDF domain separation, verified against [`../../test-vectors/crypto-v1.json`](../../test-vectors/crypto-v1.json).
   - `BlobClient` over `HttpClient` for raw `byte[]` / `ReadOnlyMemory<byte>` E2EE blob upload (`POST /api/blobs/upload-grant` with `X-Api-Key`, `PUT` ciphertext) and download (`GET` + AES-256-GCM decrypt), treating `403`/`404`/`410` as expired.
   - Pluggable `IPayloadCodec<TOut, TIn>` with a default `SystemTextJsonPayloadCodec<T>` (AOT-friendly `JsonTypeInfo<T>` overload).

3. **Distribution:**
   - GitHub Release `.nupkg` artifacts (consumable via local NuGet feed or GitHub Packages) or git submodule / `ProjectReference`.
   - Tracked in CI alongside `sdks/ts` and `sdks/kotlin` using the shared `test-vectors/crypto-v1.json`.
