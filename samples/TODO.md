# Multi-App Samples — Roadmap (`samples/`)

This directory will host minimal, focused sample applications demonstrating how multiple independent apps share a single Cloud Relay deployment with zero relay-side code changes.

## Planned Samples

1. **Ephemeral Scratchpad / Clipboard Drop (`samples/quick-drop/`):**
   - Minimal single-file TypeScript/Vite app (`appId = "quick-drop"`, `appDomain = "cloud-relay-v1:quick-drop"`).
   - Demonstrates QR pairing (`buildPairingUrl` / `parsePairingFragment`), E2EE text snippets, and 2-hour E2EE file transfer via `BlobClient` in ~150 lines of app code.

2. **Two-Device Party Buzzer / Quiz (`samples/party-buzzer/`):**
   - Demonstrates `maxPeers` negotiation (`maxPeers = 16`), host-authoritative state machine over `EncryptedChannel<TOut, TIn>`, and custom `expire_room` reason (`"game_ended"`).

3. **Hearthboard Announcement Board Showcase (`announcement-board`):**
   - Adapt the existing living-room TV + Phone companion prototype (`announcement-board`, using `appId = "announcement-board"` and `appDomain = "hearthboard-v1"`) as a full-featured reference showcase showing:
     - Native Android TV host (Kotlin SDK) + zero-install mobile web companion (TypeScript SDK).
     - Rotating 10-minute QR sessions with state preservation across room rotations.
     - Client-side JPEG compression + E2EE photo blobs + emoji reactions.
     - Independent static web hosting (Azure Static Web Apps) talking cross-origin to Cloud Relay (`devtest` / `prod`).
