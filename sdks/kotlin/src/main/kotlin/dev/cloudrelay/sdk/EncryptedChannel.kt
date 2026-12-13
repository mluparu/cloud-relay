package dev.cloudrelay.sdk

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.StateFlow
import kotlinx.serialization.DeserializationStrategy
import kotlinx.serialization.SerializationStrategy
import kotlinx.serialization.json.Json
import okhttp3.OkHttpClient

/**
 * Pluggable Layer 3 payload serialization contract.
 */
interface PayloadCodec<TOut, TIn> {
    fun encode(message: TOut): ByteArray
    fun decode(bytes: ByteArray): TIn
}

/**
 * Standard kotlinx.serialization UTF-8 JSON codec for Layer 3 message models.
 */
class KotlinxJsonCodec<TOut, TIn>(
    private val outSerializer: SerializationStrategy<TOut>,
    private val inDeserializer: DeserializationStrategy<TIn>,
    private val json: Json = DefaultRelayJson,
) : PayloadCodec<TOut, TIn> {
    override fun encode(message: TOut): ByteArray =
        json.encodeToString(outSerializer, message).toByteArray(Charsets.UTF_8)

    override fun decode(bytes: ByteArray): TIn =
        json.decodeFromString(inDeserializer, String(bytes, Charsets.UTF_8))
}

object Utf8TextCodec : PayloadCodec<String, String> {
    override fun encode(message: String): ByteArray = message.toByteArray(Charsets.UTF_8)
    override fun decode(bytes: ByteArray): String = String(bytes, Charsets.UTF_8)
}

object BytesCodec : PayloadCodec<ByteArray, ByteArray> {
    override fun encode(message: ByteArray): ByteArray = message
    override fun decode(bytes: ByteArray): ByteArray = bytes
}

/**
 * Layer 2 -> Layer 3 Encrypted Channel combining [RelayTransport], AES-256-GCM AEAD,
 * and a pluggable [PayloadCodec].
 */
class EncryptedChannel<TOut, TIn>(
    scope: CoroutineScope,
    private val codec: PayloadCodec<TOut, TIn>,
    httpClient: OkHttpClient = RelayTransport.defaultOkHttpClient(),
    keepAliveIntervalMs: Long = RelayTransport.DEFAULT_KEEPALIVE_INTERVAL_MS,
    maxFrameBytes: Int = RelayTransport.DEFAULT_MAX_WS_FRAME_BYTES,
    onJoined: ((JoinedInfo) -> Unit)? = null,
    private val onMessage: (fromPeerId: String?, message: TIn) -> Unit,
    private val onDecryptError: ((fromPeerId: String?, error: Throwable) -> Unit)? = null,
    private val onDecodeError: ((fromPeerId: String?, error: Throwable) -> Unit)? = null,
    onRoomExpired: (reason: String) -> Unit,
    onRelayError: ((code: String, message: String) -> Unit)? = null,
    onInitialConnectionFailed: ((reason: String) -> Unit)? = null,
) {
    @Volatile
    private var currentSession: RelaySession? = null

    private val transport = RelayTransport(
        scope = scope,
        httpClient = httpClient,
        keepAliveIntervalMs = keepAliveIntervalMs,
        maxFrameBytes = maxFrameBytes,
        onJoined = onJoined,
        onRelayFrame = { fromPeerId, frame -> handleEncryptedFrame(fromPeerId, frame) },
        onRoomExpired = onRoomExpired,
        onRelayError = onRelayError,
        onInitialConnectionFailed = onInitialConnectionFailed,
    )

    val connectionState: StateFlow<ConnectionState> get() = transport.connectionState
    val peerCount: StateFlow<Int> get() = transport.peerCount
    val lastError: StateFlow<String?> get() = transport.lastError
    val peerId: StateFlow<String?> get() = transport.peerId

    fun connect(relayBaseUrl: String, session: RelaySession) {
        currentSession = session
        transport.connect(relayBaseUrl, session)
    }

    fun rotateSession(
        relayBaseUrl: String,
        newSession: RelaySession,
        beforeExpireMessage: TOut? = null,
        expireReason: String? = null,
    ) {
        val oldSession = currentSession
        val beforeFrame = if (beforeExpireMessage != null && oldSession != null) {
            try {
                RelayCrypto.encryptMessage(
                    plaintext = codec.encode(beforeExpireMessage),
                    sessionKey = oldSession.sessionKey,
                    rendezvousId = oldSession.rendezvousId,
                )
            } catch (_: Exception) {
                null
            }
        } else {
            null
        }
        currentSession = newSession
        transport.rotateSession(
            relayBaseUrl = relayBaseUrl,
            newSession = newSession,
            beforeExpireFrame = beforeFrame,
            expireReason = expireReason,
        )
    }

    fun expireAndClose(
        beforeExpireMessage: TOut? = null,
        expireReason: String? = null,
    ) {
        val oldSession = currentSession
        val beforeFrame = if (beforeExpireMessage != null && oldSession != null) {
            try {
                RelayCrypto.encryptMessage(
                    plaintext = codec.encode(beforeExpireMessage),
                    sessionKey = oldSession.sessionKey,
                    rendezvousId = oldSession.rendezvousId,
                )
            } catch (_: Exception) {
                null
            }
        } else {
            null
        }
        currentSession = null
        transport.expireAndClose(beforeExpireFrame = beforeFrame, expireReason = expireReason)
    }

    fun send(message: TOut): Boolean {
        val session = currentSession ?: return false
        val encrypted = try {
            RelayCrypto.encryptMessage(
                plaintext = codec.encode(message),
                sessionKey = session.sessionKey,
                rendezvousId = session.rendezvousId,
            )
        } catch (_: Exception) {
            return false
        }
        return transport.sendEncryptedFrame(encrypted)
    }

    fun markExpired(reason: String) {
        transport.markExpired(reason)
    }

    fun close() {
        currentSession = null
        transport.close()
    }

    private fun handleEncryptedFrame(fromPeerId: String?, frame: RelayCrypto.EncryptedFrame) {
        val session = currentSession ?: return
        val plaintext = try {
            RelayCrypto.decryptMessage(
                frame = frame,
                sessionKey = session.sessionKey,
                rendezvousId = session.rendezvousId,
            )
        } catch (t: Throwable) {
            onDecryptError?.invoke(fromPeerId, t)
            return
        }
        val decoded = try {
            codec.decode(plaintext)
        } catch (t: Throwable) {
            onDecodeError?.invoke(fromPeerId, t)
            return
        }
        onMessage(fromPeerId, decoded)
    }
}
