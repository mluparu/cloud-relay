# `CloudRelay.Client` (.NET SDK — Planned)

> **Status:** Planned (not yet implemented). Ready-to-use SDKs currently exist for [TypeScript](../ts/README.md) and [Kotlin / JVM 17](../kotlin/README.md).
>
> Part of the [Cloud Relay SDKs](../README.md) · Wire & crypto spec: [`PROTOCOL.md`](../../PROTOCOL.md)

The planned .NET client SDK (`net8.0` / `net10.0`) will provide full Layer 1 (`RelayTransport` over `ClientWebSocket`) and Layer 2 (`RelayCrypto`, `EncryptedChannel<TOut, TIn>`, `BlobClient`) parity with the TypeScript and Kotlin SDKs using built-in .NET BCL cryptography (`HKDF`, `AesGcm`) with zero third-party crypto dependencies.

See [`TODO.md`](TODO.md) for the implementation checklist and [`../../test-vectors/crypto-v1.json`](../../test-vectors/crypto-v1.json) for the shared interoperability vectors.
