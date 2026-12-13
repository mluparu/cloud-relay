# `dev.cloudrelay.sdk` (Kotlin / JVM 17 / Android)

Pure Kotlin/JVM 17 client SDK for **Cloud Relay** with zero Android/AGP/Compose dependencies — works in Android apps, Android TV apps, desktop JVM apps, and CLI tools.

> Part of the [Cloud Relay SDKs](../README.md) · Wire & crypto spec: [`PROTOCOL.md`](../../PROTOCOL.md)

---

## Installation via JitPack (Gradle KTS)

No Maven Central or JitPack account is required. Add JitPack scoped strictly to `com.github.mluparu` in `settings.gradle.kts`:

```kotlin
// settings.gradle.kts
dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
        maven("https://jitpack.io") {
            content {
                includeGroup("com.github.mluparu")
            }
        }
    }
}
```

Then add the dependency in your module's `build.gradle.kts`:

```kotlin
// app/build.gradle.kts (or build.gradle.kts)
dependencies {
    implementation("com.github.mluparu:cloud-relay:sdk-v1.0.0")
}
```

Transitive API dependencies exposed by the SDK: `okhttp` (`4.12.0`), `kotlinx-coroutines-core` (`1.10.1`), and `kotlinx-serialization-json` (`1.8.1`). Requires **JVM 17** (`sourceCompatibility = JavaVersion.VERSION_17`).

### Optional Local Development Override (`includeBuild`)

To test uncommitted changes in `sdks/kotlin` without publishing a tag, keep `build.gradle.kts` pinned to `com.github.mluparu:cloud-relay:...` and add an opt-in composite build substitution in `settings.gradle.kts` driven by gitignored `local.properties`:

```kotlin
// settings.gradle.kts
val localPropsFile = file("local.properties")
val localProps = java.util.Properties().apply {
    if (localPropsFile.isFile) localPropsFile.inputStream().use { load(it) }
}
val localSdkPath = providers.gradleProperty("localCloudRelaySdk").orNull
    ?: localProps.getProperty("local.cloudRelaySdk")

if (!localSdkPath.isNullOrBlank()) {
    includeBuild(file(localSdkPath)) {
        dependencySubstitution {
            substitute(module("com.github.mluparu:cloud-relay")).using(project(":"))
        }
    }
}
```

```properties
# local.properties (gitignored)
local.cloudRelaySdk=D:/src/playground/cloud-relay/sdks/kotlin
```

---

## Quick Start

### 1. Define Your Layer 3 Models & Codec

```kotlin
import dev.cloudrelay.sdk.KotlinxJsonCodec
import kotlinx.serialization.Serializable

const val APP_ID = "my-poll"
const val APP_DOMAIN = "cloud-relay-v1:my-poll"

@Serializable
sealed interface PollMessage

@Serializable
data class HelloMessage(val type: String = "hello", val name: String) : PollMessage

@Serializable
data class PollStateMessage(
    val type: String = "poll_state",
    val question: String,
    val counts: Map<String, Int>,
) : PollMessage

// Or use a flat envelope data class with `DefaultRelayJson`
val pollCodec = KotlinxJsonCodec(
    outSerializer = PollStateMessage.serializer(),
    inDeserializer = HelloMessage.serializer(),
)
```

*(For custom text or binary formats, use `Utf8TextCodec`, `BytesCodec`, or implement `PayloadCodec<TOut, TIn>`.)*

### 2. Host Flow (Create a Room & Pairing URL)

```kotlin
import dev.cloudrelay.sdk.EncryptedChannel
import dev.cloudrelay.sdk.PairingUrl
import dev.cloudrelay.sdk.RelaySession
import kotlinx.coroutines.CoroutineScope

fun startHost(
    scope: CoroutineScope,
    relayBaseUrl: String,
    companionWebBaseUrl: String,
    apiKey: String?,
) {
    val session = RelaySession.createHost(
        appDomain = APP_DOMAIN,
        rotationSeconds = 600,
        appId = APP_ID,
        apiKey = apiKey,
        maxPeers = 12,
    )

    // Render as a QR code for phones to scan (secret lives only in #fragment)
    val qrUrl = PairingUrl.buildPairingUrl(
        pairingBaseUrl = companionWebBaseUrl,
        secretB64Url = session.sessionSecretB64Url,
        expiresAtMs = session.expiresAtMs,
        // Optional: omit if companionWebBaseUrl already bakes in relayBaseUrl
        relayOverride = if (companionWebBaseUrl != relayBaseUrl) relayBaseUrl else null,
    )

    lateinit var channel: EncryptedChannel<PollStateMessage, HelloMessage>
    channel = EncryptedChannel(
        scope = scope,
        codec = pollCodec,
        onJoined = { info -> println("Joined as ${info.peerId} (${info.peers}/${info.maxPeers})") },
        onMessage = { fromPeerId, msg ->
            println("Hello from ${msg.name} ($fromPeerId)")
            channel.send(PollStateMessage(question = "Lunch?", counts = mapOf("pizza" to 2)))
        },
        onRoomExpired = { reason -> println("Room expired: $reason") },
        onRelayError = { code, message -> println("Relay error [$code]: $message") },
    )

    channel.connect(relayBaseUrl, session)

    // Observe StateFlows: channel.connectionState, channel.peerCount, channel.lastError
    // Rotate cleanly to a fresh room:
    // val fresh = RelaySession.createHost(APP_DOMAIN, 600, APP_ID, apiKey)
    // channel.rotateSession(relayBaseUrl, fresh, beforeExpireMessage = ..., expireReason = "qr_rotated")
}
```

### 3. Guest Flow (Join from `#fragment` URL)

```kotlin
val parsed = PairingUrl.parsePairingFragment(
    hash = fragmentFromDeepLinkOrScanner,
    defaultRelayBaseUrl = relayBaseUrl,
) ?: error("Invalid pairing fragment")

if (!parsed.isExpired) {
    val guestSession = RelaySession.joinGuest(
        appDomain = APP_DOMAIN,
        secretB64Url = parsed.secretB64Url,
        appId = APP_ID,
        apiKey = apiKey,
        expiresAtMs = parsed.expiresAtMs ?: 0L,
    )
    channel.connect(parsed.relayHttpBase, guestSession)
}
```

---

## Ephemeral E2EE Blobs (`BlobClient`)

`BlobClient` operates on raw `ByteArray`s for both upload and download, keeping Android `BitmapFactory` / `ImageBitmap` decoding cleanly in your app:

```kotlin
import dev.cloudrelay.sdk.BlobClient
import dev.cloudrelay.sdk.BlobDescriptor
import dev.cloudrelay.sdk.BlobFetchResult
import dev.cloudrelay.sdk.BlobUploadResult

val blobClient = BlobClient()

// Upload encrypted bytes
when (val up = blobClient.uploadEncrypted(
    relayBaseUrl = relayBaseUrl,
    room = session.rendezvousId,
    plaintext = imageBytes,
    app = APP_ID,
    apiKey = apiKey,
    ttlSeconds = 3600,
)) {
    is BlobUploadResult.Uploaded -> {
        val ref = up.ref // send { blobId, downloadUrl, fileKeyB64, ivB64, expiresAtMs } over E2EE channel
    }
    BlobUploadResult.Unauthorized -> println("Missing or invalid API key")
    BlobUploadResult.Expired -> println("Room inactive or expired")
    BlobUploadResult.RateLimited -> println("Rate limit or room blob quota reached")
    BlobUploadResult.TooLarge -> println("Exceeds maxBlobBytes")
    is BlobUploadResult.Failed -> println("Upload failed: ${up.message}")
}

// Download & decrypt bytes
when (val dl = blobClient.downloadDecrypted(
    relayBaseUrl = relayBaseUrl,
    descriptor = BlobDescriptor(downloadUrl, fileKeyB64, ivB64, expiresAtMs),
)) {
    is BlobFetchResult.Decrypted -> {
        val plainBytes = dl.bytes
    }
    BlobFetchResult.Expired -> println("Blob expired (403/404/410 or past expiresAtMs)")
    BlobFetchResult.TooLarge -> println("Blob exceeded maxCiphertextBytes")
    is BlobFetchResult.Failed -> println("Download failed: ${dl.message}")
}
```

---

## Android Network Security Note

For Android / Android TV apps, allow cleartext traffic only for local emulator/LAN testing (`localhost`, `127.0.0.1`, `10.0.2.2`, local subnets) and enforce HTTPS (`cleartextTrafficPermitted="false"`) for `azurecontainerapps.io`, `blob.core.windows.net`, and your static web domain (e.g., `azurestaticapps.net`) in `res/xml/network_security_config.xml`.

---

## Developing & Testing This SDK Locally

From `sdks/kotlin/` (set `JAVA_HOME` to a JDK 17+ installation, e.g. Android Studio's JBR):

```powershell
$env:JAVA_HOME = "C:\Program Files\Android\Android Studio\jbr"
.\gradlew.bat test publishToMavenLocal
```

To simulate a JitPack coordinate build locally:

```powershell
.\gradlew.bat publishToMavenLocal -Pgroup=com.github.mluparu -PartifactId=cloud-relay -Pversion=sdk-v1.0.0
```
