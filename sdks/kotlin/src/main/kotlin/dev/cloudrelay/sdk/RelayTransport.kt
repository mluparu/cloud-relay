package dev.cloudrelay.sdk

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

/**
 * Layer 1 OkHttp WebSocket Transport for Cloud Relay.
 *
 * Payload-agnostic: handles WS framing (`join`, `relay`, `expire_room`, `ping`/`pong`),
 * host & guest roles, optional `app`/`apiKey`/`maxPeers`, 25s keepalive, generation-guarded
 * reconnects, 64 KB pre-send frame validation, and terminal close handling (`4100`, `1008`, `1009`).
 */
class RelayTransport(
    private val scope: CoroutineScope,
    private val httpClient: OkHttpClient = defaultOkHttpClient(),
    private val keepAliveIntervalMs: Long = DEFAULT_KEEPALIVE_INTERVAL_MS,
    private val maxFrameBytes: Int = DEFAULT_MAX_WS_FRAME_BYTES,
    private val onJoined: ((JoinedInfo) -> Unit)? = null,
    private val onRelayFrame: (fromPeerId: String?, frame: RelayCrypto.EncryptedFrame) -> Unit,
    private val onRoomExpired: (reason: String) -> Unit,
    private val onRelayError: ((code: String, message: String) -> Unit)? = null,
    private val onInitialConnectionFailed: ((reason: String) -> Unit)? = null,
) {
    private val _connectionState = MutableStateFlow(ConnectionState.CLOSED)
    val connectionState: StateFlow<ConnectionState> = _connectionState.asStateFlow()

    private val _peerCount = MutableStateFlow(0)
    val peerCount: StateFlow<Int> = _peerCount.asStateFlow()

    private val _lastError = MutableStateFlow<String?>(null)
    val lastError: StateFlow<String?> = _lastError.asStateFlow()

    private val _peerId = MutableStateFlow<String?>(null)
    val peerId: StateFlow<String?> = _peerId.asStateFlow()

    private val generationCounter = AtomicLong(0L)

    @Volatile
    private var activeSession: RelaySession? = null

    @Volatile
    private var activeRelayBaseUrl: String = ""

    @Volatile
    private var activeSocket: WebSocket? = null

    @Volatile
    private var hasConnectedForCurrentSession = false

    private var reconnectJob: Job? = null
    private var keepAliveJob: Job? = null
    private var reconnectAttempt = 0

    fun connect(relayBaseUrl: String, session: RelaySession) {
        val wsUrl = PairingUrl.httpBaseToWsUrl(relayBaseUrl)
        val gen = generationCounter.incrementAndGet()
        reconnectJob?.cancel()
        keepAliveJob?.cancel()
        reconnectAttempt = 0

        activeSocket?.close(1000, "reconnecting")
        activeSocket = null

        activeRelayBaseUrl = relayBaseUrl
        activeSession = session
        hasConnectedForCurrentSession = false
        _peerCount.value = 0
        _peerId.value = null
        _lastError.value = null
        _connectionState.value = ConnectionState.CONNECTING

        openSocket(gen, wsUrl, session)
    }

    /**
     * Host-only rotation onto a new session:
     * 1. Optionally sends a final encrypted frame on the old socket.
     * 2. Sends `expire_room` with `hostSecret` and optional `reason`.
     * 3. Closes the old socket and opens a new socket for [newSession].
     */
    fun rotateSession(
        relayBaseUrl: String,
        newSession: RelaySession,
        beforeExpireFrame: RelayCrypto.EncryptedFrame? = null,
        expireReason: String? = null,
    ) {
        val oldSocket = activeSocket
        val oldSession = activeSession

        val nextGen = generationCounter.incrementAndGet()
        reconnectJob?.cancel()
        keepAliveJob?.cancel()
        reconnectAttempt = 0

        if (oldSocket != null && oldSession != null) {
            flushHostExpire(oldSocket, oldSession, beforeExpireFrame, expireReason)
            oldSocket.close(1000, expireReason ?: "room_rotated")
        }

        activeSocket = null
        activeRelayBaseUrl = relayBaseUrl
        activeSession = newSession
        hasConnectedForCurrentSession = false
        _peerCount.value = 0
        _peerId.value = null
        _lastError.value = null
        _connectionState.value = ConnectionState.CONNECTING

        openSocket(nextGen, PairingUrl.httpBaseToWsUrl(relayBaseUrl), newSession)
    }

    /**
     * Host-only teardown: optionally sends a final encrypted frame + `expire_room`, then closes cleanly.
     */
    fun expireAndClose(
        beforeExpireFrame: RelayCrypto.EncryptedFrame? = null,
        expireReason: String? = null,
    ) {
        val oldSocket = activeSocket
        val oldSession = activeSession
        generationCounter.incrementAndGet()
        reconnectJob?.cancel()
        keepAliveJob?.cancel()

        if (oldSocket != null && oldSession != null) {
            flushHostExpire(oldSocket, oldSession, beforeExpireFrame, expireReason)
            oldSocket.close(1000, expireReason ?: "room_expired")
        }

        activeSocket = null
        activeSession = null
        _peerCount.value = 0
        _peerId.value = null
        _connectionState.value = ConnectionState.CLOSED
    }

    fun sendEncryptedFrame(frame: RelayCrypto.EncryptedFrame): Boolean {
        val socket = activeSocket ?: return false
        if (_connectionState.value == ConnectionState.EXPIRED || _connectionState.value == ConnectionState.CLOSED) {
            return false
        }
        val wire = DefaultRelayJson.encodeToString(
            RelaySendFrame.serializer(),
            RelaySendFrame(iv = frame.ivB64, ct = frame.ctB64),
        )
        val byteLen = wire.toByteArray(Charsets.UTF_8).size
        if (byteLen > maxFrameBytes) {
            val msg = "Message exceeds $maxFrameBytes byte relay frame limit."
            _lastError.value = msg
            onRelayError?.invoke("frame_too_large", msg)
            return false
        }
        return try {
            socket.send(wire)
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Transitions the transport into terminal [ConnectionState.EXPIRED] with zero reconnects.
     */
    fun markExpired(reason: String) {
        if (_connectionState.value == ConnectionState.EXPIRED) return
        generationCounter.incrementAndGet()
        reconnectJob?.cancel()
        keepAliveJob?.cancel()
        activeSocket?.close(1000, "expired")
        activeSocket = null
        _peerCount.value = 0
        _connectionState.value = ConnectionState.EXPIRED
        onRoomExpired(reason)
    }

    fun close() {
        generationCounter.incrementAndGet()
        reconnectJob?.cancel()
        keepAliveJob?.cancel()
        activeSocket?.close(1000, "client_closed")
        activeSocket = null
        activeSession = null
        _peerCount.value = 0
        _peerId.value = null
        if (_connectionState.value != ConnectionState.EXPIRED) {
            _connectionState.value = ConnectionState.CLOSED
        }
    }

    private fun flushHostExpire(
        socket: WebSocket,
        session: RelaySession,
        beforeExpireFrame: RelayCrypto.EncryptedFrame?,
        expireReason: String?,
    ) {
        val hostRole = session.role as? RelayRole.Host ?: return
        try {
            if (beforeExpireFrame != null) {
                val wire = DefaultRelayJson.encodeToString(
                    RelaySendFrame.serializer(),
                    RelaySendFrame(iv = beforeExpireFrame.ivB64, ct = beforeExpireFrame.ctB64),
                )
                if (wire.toByteArray(Charsets.UTF_8).size <= maxFrameBytes) {
                    socket.send(wire)
                }
            }
            socket.send(
                DefaultRelayJson.encodeToString(
                    RelayExpireRoomFrame.serializer(),
                    RelayExpireRoomFrame(
                        hostSecret = hostRole.hostControlSecret,
                        reason = expireReason,
                    ),
                ),
            )
        } catch (_: Exception) {
            // Best-effort notification before closing old socket
        }
    }

    private fun openSocket(gen: Long, wsUrl: String, session: RelaySession) {
        val request = try {
            Request.Builder().url(wsUrl).build()
        } catch (_: IllegalArgumentException) {
            val reason = "Invalid relay URL: $wsUrl"
            _lastError.value = reason
            _connectionState.value = ConnectionState.CLOSED
            if (!hasConnectedForCurrentSession) {
                onInitialConnectionFailed?.invoke(reason)
            }
            return
        }

        val listener = object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                if (generationCounter.get() != gen) {
                    webSocket.close(1000, "stale")
                    return
                }
                reconnectAttempt = 0
                val joinFrame = when (val r = session.role) {
                    is RelayRole.Host -> RelayJoinFrame(
                        room = session.rendezvousId,
                        role = "host",
                        app = session.appId?.takeIf { it.isNotBlank() },
                        apiKey = session.apiKey?.takeIf { it.isNotBlank() },
                        hostSecret = r.hostControlSecret,
                        maxPeers = r.maxPeers,
                    )
                    is RelayRole.Guest -> RelayJoinFrame(
                        room = session.rendezvousId,
                        role = "guest",
                        app = session.appId?.takeIf { it.isNotBlank() },
                        apiKey = session.apiKey?.takeIf { it.isNotBlank() },
                    )
                }
                webSocket.send(DefaultRelayJson.encodeToString(RelayJoinFrame.serializer(), joinFrame))
                startKeepAlive(gen, webSocket)
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                if (generationCounter.get() != gen) return
                handleIncomingWireMessage(gen, text)
            }

            override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                webSocket.close(1000, null)
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                if (generationCounter.get() != gen) return
                keepAliveJob?.cancel()
                activeSocket = null
                when (code) {
                    CLOSE_CODE_ROOM_EXPIRED -> {
                        markExpired(reason.ifEmpty { "room_expired" })
                    }
                    CLOSE_CODE_POLICY_VIOLATION, CLOSE_CODE_MESSAGE_TOO_BIG -> {
                        generationCounter.incrementAndGet()
                        _peerCount.value = 0
                        _connectionState.value = ConnectionState.CLOSED
                    }
                    else -> {
                        scheduleReconnect(gen, session)
                    }
                }
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                if (generationCounter.get() != gen) return
                keepAliveJob?.cancel()
                activeSocket = null
                val reason = t.message ?: "Connection lost"
                _lastError.value = reason
                if (!hasConnectedForCurrentSession) {
                    onInitialConnectionFailed?.invoke(reason)
                }
                if (generationCounter.get() == gen) {
                    scheduleReconnect(gen, session)
                }
            }
        }

        activeSocket = httpClient.newWebSocket(request, listener)
    }

    private fun handleIncomingWireMessage(gen: Long, text: String) {
        val frame = try {
            DefaultRelayJson.decodeFromString(RelayIncomingFrame.serializer(), text)
        } catch (_: Exception) {
            return
        }
        when (frame.t) {
            "joined" -> {
                if (generationCounter.get() != gen) return
                hasConnectedForCurrentSession = true
                _connectionState.value = ConnectionState.CONNECTED
                _lastError.value = null
                val totalPeers = frame.peers ?: 1
                _peerCount.value = totalPeers
                _peerId.value = frame.peerId
                onJoined?.invoke(
                    JoinedInfo(
                        peerId = frame.peerId.orEmpty(),
                        peers = totalPeers,
                        maxPeers = frame.maxPeers ?: 10,
                    ),
                )
            }
            "peer_count" -> {
                if (generationCounter.get() != gen) return
                _peerCount.value = frame.peers ?: 0
            }
            "relay" -> {
                val iv = frame.iv ?: return
                val ct = frame.ct ?: return
                onRelayFrame(frame.from, RelayCrypto.EncryptedFrame(ivB64 = iv, ctB64 = ct))
            }
            "room_expired" -> {
                if (generationCounter.get() == gen) {
                    markExpired(frame.reason ?: "room_expired")
                }
            }
            "error" -> {
                val code = frame.code ?: "error"
                val message = frame.message ?: code
                _lastError.value = message
                onRelayError?.invoke(code, message)
            }
            "pong" -> Unit
        }
    }

    private fun startKeepAlive(gen: Long, socket: WebSocket) {
        keepAliveJob?.cancel()
        if (keepAliveIntervalMs <= 0L) return
        keepAliveJob = scope.launch {
            val pingJson = DefaultRelayJson.encodeToString(RelayPingFrame.serializer(), RelayPingFrame())
            while (isActive && generationCounter.get() == gen) {
                delay(keepAliveIntervalMs)
                if (generationCounter.get() != gen) break
                socket.send(pingJson)
            }
        }
    }

    private fun scheduleReconnect(gen: Long, session: RelaySession) {
        if (generationCounter.get() != gen) return
        _connectionState.value = ConnectionState.RECONNECTING
        _peerCount.value = 0
        reconnectJob?.cancel()
        reconnectJob = scope.launch {
            val backoffMs = (1000L * (1L shl reconnectAttempt.coerceAtMost(4))).coerceAtMost(15_000L)
            reconnectAttempt++
            delay(backoffMs)
            if (generationCounter.get() != gen) return@launch
            openSocket(gen, PairingUrl.httpBaseToWsUrl(activeRelayBaseUrl), session)
        }
    }

    companion object {
        const val PROTOCOL_VERSION = 1
        const val DEFAULT_MAX_WS_FRAME_BYTES = 65_536
        const val DEFAULT_KEEPALIVE_INTERVAL_MS = 25_000L
        const val CLOSE_CODE_ROOM_EXPIRED = 4100
        const val CLOSE_CODE_POLICY_VIOLATION = 1008
        const val CLOSE_CODE_MESSAGE_TOO_BIG = 1009

        fun defaultOkHttpClient(): OkHttpClient = OkHttpClient.Builder()
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(0, TimeUnit.MILLISECONDS) // Required for long-lived WebSockets
            .writeTimeout(15, TimeUnit.SECONDS)
            .pingInterval(30, TimeUnit.SECONDS)
            .build()

        suspend fun fetchRelayConfig(
            relayBaseUrl: String,
            httpClient: OkHttpClient = defaultOkHttpClient(),
        ): RelayServerConfig? = withContext(Dispatchers.IO) {
            val url = PairingUrl.resolveRelayUrl("/api/config", relayBaseUrl)
            val request = try {
                Request.Builder().url(url).get().header("Accept", "application/json").build()
            } catch (_: IllegalArgumentException) {
                return@withContext null
            }
            try {
                httpClient.newCall(request).execute().use { response ->
                    if (!response.isSuccessful) return@withContext null
                    val body = response.body?.string() ?: return@withContext null
                    DefaultRelayJson.decodeFromString(RelayServerConfig.serializer(), body)
                }
            } catch (_: Exception) {
                null
            }
        }
    }
}
