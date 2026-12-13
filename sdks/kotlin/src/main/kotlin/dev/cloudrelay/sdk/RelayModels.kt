package dev.cloudrelay.sdk

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

@OptIn(ExperimentalSerializationApi::class)
val DefaultRelayJson: Json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
    explicitNulls = false
}

enum class ConnectionState {
    CONNECTING,
    CONNECTED,
    RECONNECTING,
    EXPIRED,
    CLOSED,
}

sealed interface RelayRole {
    data class Host(
        val hostControlSecret: String,
        val maxPeers: Int? = null,
    ) : RelayRole

    data object Guest : RelayRole
}

data class JoinedInfo(
    val peerId: String,
    val peers: Int,
    val maxPeers: Int,
)

data class RelaySession(
    val derived: RelayCrypto.DerivedSession,
    val role: RelayRole,
    val appId: String? = null,
    val apiKey: String? = null,
    val createdAtMs: Long = System.currentTimeMillis(),
    val expiresAtMs: Long = 0L,
) {
    val appDomain: String get() = derived.appDomain
    val rendezvousId: String get() = derived.rendezvousId
    val sessionKey: ByteArray get() = derived.sessionKey
    val sessionSecretB64Url: String get() = derived.sessionSecretB64Url

    companion object {
        fun createHost(
            appDomain: String,
            rotationSeconds: Int = 600,
            appId: String? = null,
            apiKey: String? = null,
            maxPeers: Int? = null,
            nowMs: Long = System.currentTimeMillis(),
        ): RelaySession {
            val secret = RelayCrypto.generateSessionSecret()
            val derived = RelayCrypto.deriveSession(secret, appDomain)
            val hostSecret = RelayCrypto.generateHostControlSecret()
            val expiresAt = if (rotationSeconds > 0) nowMs + rotationSeconds * 1000L else 0L
            return RelaySession(
                derived = derived,
                role = RelayRole.Host(hostControlSecret = hostSecret, maxPeers = maxPeers),
                appId = appId,
                apiKey = apiKey,
                createdAtMs = nowMs,
                expiresAtMs = expiresAt,
            )
        }

        fun joinGuest(
            appDomain: String,
            secretB64Url: String,
            appId: String? = null,
            apiKey: String? = null,
            expiresAtMs: Long = 0L,
            nowMs: Long = System.currentTimeMillis(),
        ): RelaySession {
            val derived = RelayCrypto.deriveSession(secretB64Url, appDomain)
            return RelaySession(
                derived = derived,
                role = RelayRole.Guest,
                appId = appId,
                apiKey = apiKey,
                createdAtMs = nowMs,
                expiresAtMs = expiresAtMs,
            )
        }
    }
}

@Serializable
data class RelayServerConfig(
    val protocolVersion: Int = 1,
    val maxPeersPerRoom: Int = 10,
    val maxPeersPerRoomCeiling: Int = 32,
    val maxFrameBytes: Int = RelayTransport.DEFAULT_MAX_WS_FRAME_BYTES,
    val maxBlobBytes: Long = 10_485_760L,
    val blobMaxAgeSeconds: Int = 7200,
    val uploadGrantTtlSeconds: Int = 300,
    val idleRoomTtlSeconds: Int = 900,
    val requireApiKey: Boolean = false,
)

// --- Layer 1 Wire Frames (camelCase JSON) ---

@Serializable
internal data class RelayJoinFrame(
    val t: String = "join",
    val room: String,
    val role: String,
    val app: String? = null,
    val apiKey: String? = null,
    val hostSecret: String? = null,
    val maxPeers: Int? = null,
)

@Serializable
internal data class RelaySendFrame(
    val t: String = "relay",
    val iv: String,
    val ct: String,
)

@Serializable
internal data class RelayExpireRoomFrame(
    val t: String = "expire_room",
    val hostSecret: String,
    val reason: String? = null,
)

@Serializable
internal data class RelayPingFrame(
    val t: String = "ping",
)

@Serializable
internal data class RelayIncomingFrame(
    val t: String,
    val peerId: String? = null,
    val peers: Int? = null,
    val maxPeers: Int? = null,
    val from: String? = null,
    val iv: String? = null,
    val ct: String? = null,
    val reason: String? = null,
    val code: String? = null,
    val message: String? = null,
)
