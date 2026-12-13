package dev.cloudrelay.sdk

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okio.Buffer
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

class CloudRelaySdkTest {

    private fun loadSharedVectorJson(): JsonArray {
        val vectorFile = File("../../test-vectors/crypto-v1.json").canonicalFile
        assertTrue("Expected shared test vector file at ${vectorFile.absolutePath}", vectorFile.isFile)
        val root = DefaultRelayJson.parseToJsonElement(vectorFile.readText(Charsets.UTF_8)).jsonObject
        return root["vectors"] as JsonArray
    }

    @Test
    fun cryptoMatchesSharedTestVectorsByteForByte() {
        val vectors = loadSharedVectorJson()
        assertTrue("Expected at least 2 test vectors", vectors.size >= 2)

        for (element in vectors) {
            val vec = element as JsonObject
            val appDomain = vec["appDomain"]!!.jsonPrimitive.content
            val secretHex = vec["secretHex"]!!.jsonPrimitive.content
            val secretB64u = vec["secretB64u"]!!.jsonPrimitive.content
            val roomIdB64u = vec["roomIdB64u"]!!.jsonPrimitive.content
            val sessionKeyHex = vec["sessionKeyHex"]!!.jsonPrimitive.content
            val ivHex = vec["ivHex"]!!.jsonPrimitive.content
            val ivB64 = vec["ivB64"]!!.jsonPrimitive.content
            val plaintextUtf8 = vec["plaintextUtf8"]!!.jsonPrimitive.content
            val ctB64 = vec["ctB64"]!!.jsonPrimitive.content

            val secretBytes = RelayCrypto.hexToBytes(secretHex)
            assertEquals(secretB64u, RelayCrypto.encodeBase64Url(secretBytes))
            assertArrayEquals(secretBytes, RelayCrypto.decodeBase64Url(secretB64u))

            val derived = RelayCrypto.deriveSession(secretBytes, appDomain)
            assertEquals(appDomain, derived.appDomain)
            assertEquals(secretB64u, derived.sessionSecretB64Url)
            assertEquals(roomIdB64u, derived.rendezvousId)
            assertEquals(sessionKeyHex, RelayCrypto.bytesToHex(derived.sessionKey))

            val derivedFromStr = RelayCrypto.deriveSession(secretB64u, appDomain)
            assertEquals(derived, derivedFromStr)

            val ivBytes = RelayCrypto.hexToBytes(ivHex)
            assertEquals(ivB64, RelayCrypto.encodeBase64(ivBytes))

            val encrypted = RelayCrypto.encryptMessageText(
                plaintextUtf8 = plaintextUtf8,
                sessionKey = derived.sessionKey,
                rendezvousId = derived.rendezvousId,
                iv = ivBytes,
            )
            assertEquals(ivB64, encrypted.ivB64)
            assertEquals(ctB64, encrypted.ctB64)

            val decrypted = RelayCrypto.decryptMessageText(
                frame = RelayCrypto.EncryptedFrame(ivB64 = ivB64, ctB64 = ctB64),
                sessionKey = derived.sessionKey,
                rendezvousId = derived.rendezvousId,
            )
            assertEquals(plaintextUtf8, decrypted)
        }
    }

    @Test
    fun cryptoEnforcesAppDomainSeparationAndRejectsBlankDomain() {
        val secret = RelayCrypto.generateSessionSecret()
        var threw = false
        try {
            RelayCrypto.deriveSession(secret, "   ")
        } catch (_: IllegalArgumentException) {
            threw = true
        }
        assertTrue("Blank appDomain must throw IllegalArgumentException", threw)

        val sessionA = RelayCrypto.deriveSession(secret, "hearthboard-v1")
        val sessionB = RelayCrypto.deriveSession(secret, "cloud-relay-v1:trivia")
        assertNotEquals(sessionA.rendezvousId, sessionB.rendezvousId)
        assertNotEquals(
            RelayCrypto.bytesToHex(sessionA.sessionKey),
            RelayCrypto.bytesToHex(sessionB.sessionKey),
        )

        val frame = RelayCrypto.encryptMessageText("secret", sessionA.sessionKey, sessionA.rendezvousId)
        var decryptFailed = false
        try {
            RelayCrypto.decryptMessageText(frame, sessionB.sessionKey, sessionB.rendezvousId)
        } catch (_: Exception) {
            decryptFailed = true
        }
        assertTrue("Cross-domain decryption must fail", decryptFailed)
    }

    @Test
    fun pairingUrlBuildsParsesAndHardensOverrides() {
        val secret = RelayCrypto.encodeBase64Url(RelayCrypto.generateSessionSecret())
        val now = 1_796_529_000_000L
        val exp = now + 600_000L

        val url = PairingUrl.buildPairingUrl(
            pairingBaseUrl = "https://hearthboard.azurestaticapps.net/",
            secretB64Url = secret,
            expiresAtMs = exp,
        )
        assertEquals("https://hearthboard.azurestaticapps.net/#s=$secret&e=$exp", url)

        val parsed = PairingUrl.parsePairingFragment(
            hash = "#s=$secret&e=$exp",
            defaultRelayBaseUrl = "https://cloud-relay.azurecontainerapps.io",
            pageOrigin = "https://hearthboard.azurestaticapps.net",
            nowMs = now,
        )
        assertNotNull(parsed)
        assertEquals(secret, parsed!!.secretB64Url)
        assertEquals("https://cloud-relay.azurecontainerapps.io", parsed.relayHttpBase)
        assertEquals("wss://cloud-relay.azurecontainerapps.io/ws", parsed.relayWsUrl)
        assertFalse(parsed.isExpired)
        assertFalse(parsed.usedRelayOverride)

        // Hardening checks
        assertFalse(PairingUrl.isSafeRelayUrl("javascript:alert(1)"))
        assertFalse(PairingUrl.isSafeRelayUrl("https://user:pass@relay.example.com"))
        assertFalse(PairingUrl.isSafeRelayUrl("http://192.168.1.42:5280", "https://app.example.com"))
        assertTrue(PairingUrl.isSafeRelayUrl("http://127.0.0.1:5280", "https://app.example.com"))
        assertTrue(PairingUrl.isSafeRelayUrl("https://other.example.com", "https://app.example.com"))

        // Unsafe #r= falls back to default relay
        val downgraded = PairingUrl.parsePairingFragment(
            hash = "#s=$secret&e=$exp&r=http%3A%2F%2F192.168.1.42%3A5280",
            defaultRelayBaseUrl = "https://cloud-relay.azurecontainerapps.io",
            pageOrigin = "https://hearthboard.azurestaticapps.net",
            nowMs = now,
        )
        assertEquals("https://cloud-relay.azurecontainerapps.io", downgraded!!.relayHttpBase)
        assertFalse(downgraded.usedRelayOverride)
    }

    @Test
    fun blobClientUploadsWithAppAndApiKeyAndDownloadsDecryptedRoundtrip() = runBlocking {
        val server = MockWebServer()
        server.start()
        try {
            val plaintext = ByteArray(4096) { i -> (i * 31).toByte() }
            val expiresAtMs = System.currentTimeMillis() + 3_600_000L

            // 1. Upload grant response
            server.enqueue(
                MockResponse()
                    .setResponseCode(200)
                    .setBody(
                        """
                        {
                          "blobId": "blob-abc",
                          "uploadUrl": "/api/blobs/blob-abc?sig=u&exp=9999999999&len=8192",
                          "downloadUrl": "/api/blobs/blob-abc?sig=d&exp=9999999999",
                          "uploadMethod": "PUT",
                          "uploadHeaders": { "x-ms-blob-type": "BlockBlob" },
                          "expiresAtMs": $expiresAtMs
                        }
                        """.trimIndent(),
                    ),
            )
            // 2. PUT upload response
            server.enqueue(MockResponse().setResponseCode(201))

            val client = BlobClient()
            val baseUrl = server.url("/").toString().trimEnd('/')

            val uploadResult = client.uploadEncrypted(
                relayBaseUrl = baseUrl,
                room = "room-xyz",
                plaintext = plaintext,
                app = "hearthboard",
                apiKey = "cr_test_secret",
                ttlSeconds = 3600,
            )
            assertTrue("Expected Uploaded, got $uploadResult", uploadResult is BlobUploadResult.Uploaded)
            val ref = (uploadResult as BlobUploadResult.Uploaded).ref
            assertEquals("blob-abc", ref.blobId)
            assertEquals(plaintext.size + 16, ref.ciphertextBytes)

            val grantReq = server.takeRequest(2, TimeUnit.SECONDS)!!
            assertEquals("/api/blobs/upload-grant", grantReq.path)
            assertEquals("cr_test_secret", grantReq.getHeader("X-Api-Key"))
            val grantBody = grantReq.body.readUtf8()
            assertTrue(grantBody.contains("\"room\":\"room-xyz\""))
            assertTrue(grantBody.contains("\"app\":\"hearthboard\""))
            assertTrue(grantBody.contains("\"ttlSeconds\":3600"))

            val putReq = server.takeRequest(2, TimeUnit.SECONDS)!!
            assertEquals("PUT", putReq.method)
            assertEquals("BlockBlob", putReq.getHeader("x-ms-blob-type"))
            assertTrue(putReq.getHeader("Content-Type")!!.startsWith("application/octet-stream"))
            val uploadedCiphertext = putReq.body.readByteArray()
            assertFalse(uploadedCiphertext.contentEquals(plaintext))

            // 3. Download & decrypt roundtrip
            server.enqueue(
                MockResponse()
                    .setResponseCode(200)
                    .setBody(Buffer().write(uploadedCiphertext)),
            )
            val fetchResult = client.downloadDecrypted(
                relayBaseUrl = baseUrl,
                descriptor = BlobDescriptor(
                    downloadUrl = ref.downloadUrl,
                    fileKeyB64 = ref.fileKeyB64,
                    ivB64 = ref.ivB64,
                    expiresAtMs = ref.expiresAtMs,
                ),
            )
            assertTrue("Expected Decrypted, got $fetchResult", fetchResult is BlobFetchResult.Decrypted)
            assertArrayEquals(plaintext, (fetchResult as BlobFetchResult.Decrypted).bytes)
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun blobClientMaps401And403And404And410AndTooLargeProperly() = runBlocking {
        val server = MockWebServer()
        server.start()
        try {
            val baseUrl = server.url("/").toString().trimEnd('/')
            val client = BlobClient(maxCiphertextBytes = 128)

            // 401 unauthorized on upload grant
            server.enqueue(MockResponse().setResponseCode(401))
            val unauth = client.uploadEncrypted(baseUrl, "r1", byteArrayOf(1, 2, 3))
            assertEquals(BlobUploadResult.Unauthorized, unauth)

            // 429 rate limited on upload grant
            server.enqueue(MockResponse().setResponseCode(429))
            val limited = client.uploadEncrypted(baseUrl, "r1", byteArrayOf(1, 2, 3))
            assertEquals(BlobUploadResult.RateLimited, limited)

            val descriptor = BlobDescriptor(
                downloadUrl = "/api/blobs/b1?sig=1&exp=9999999999",
                fileKeyB64 = RelayCrypto.encodeBase64(RelayCrypto.randomBytes(32)),
                ivB64 = RelayCrypto.encodeBase64(RelayCrypto.randomBytes(12)),
                expiresAtMs = System.currentTimeMillis() + 60_000L,
            )

            // 403, 404, 410 all map to Expired
            for (code in listOf(403, 404, 410)) {
                server.enqueue(MockResponse().setResponseCode(code))
                val res = client.downloadDecrypted(baseUrl, descriptor)
                assertEquals("HTTP $code should map to Expired", BlobFetchResult.Expired, res)
            }

            // Oversized download maps to TooLarge
            server.enqueue(MockResponse().setResponseCode(200).setBody(Buffer().write(ByteArray(256))))
            val tooLarge = client.downloadDecrypted(baseUrl, descriptor)
            assertEquals(BlobFetchResult.TooLarge, tooLarge)
        } finally {
            server.shutdown()
        }
    }

    @Serializable
    private data class DemoLayer3Message(
        val kind: String,
        val value: String,
    )

    @Test
    fun encryptedChannelSupportsHostAndGuestFramingAndStopsOn4100And1008() {
        val server = MockWebServer()
        server.start()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        try {
            val baseUrl = server.url("/").toString().trimEnd('/')
            val receivedFrames = CopyOnWriteArrayList<String>()
            val joinedLatch = CountDownLatch(1)
            val msgLatch = CountDownLatch(1)
            val expiredLatch = CountDownLatch(1)
            val receivedMsg = AtomicReference<DemoLayer3Message?>()
            val expiredReason = AtomicReference<String?>()
            val session = RelaySession.createHost(
                appDomain = "cloud-relay-v1:demo",
                rotationSeconds = 600,
                appId = "demo-app",
                apiKey = "cr_key_1",
                maxPeers = 8,
            )

            server.enqueue(
                MockResponse().withWebSocketUpgrade(
                    object : WebSocketListener() {
                        override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                            webSocket.close(1000, null)
                        }

                        override fun onMessage(webSocket: WebSocket, text: String) {
                            receivedFrames.add(text)
                            val parsed = DefaultRelayJson.decodeFromString(RelayIncomingFrame.serializer(), text)
                            if (parsed.t == "join") {
                                webSocket.send("""{"t":"joined","peerId":"host1","peers":1,"maxPeers":8}""")
                            } else if (parsed.t == "relay") {
                                // Echo encrypted frame back as from peer "guest1"
                                webSocket.send(
                                    """{"t":"relay","from":"guest1","iv":"${parsed.iv}","ct":"${parsed.ct}"}""",
                                )
                            } else if (parsed.t == "expire_room") {
                                webSocket.send("""{"t":"room_expired","reason":"qr_rotated"}""")
                                webSocket.close(RelayTransport.CLOSE_CODE_ROOM_EXPIRED, "Room expired")
                            }
                        }
                    },
                ),
            )

            val codec = KotlinxJsonCodec(
                outSerializer = DemoLayer3Message.serializer(),
                inDeserializer = DemoLayer3Message.serializer(),
            )
            val channel = EncryptedChannel(
                scope = scope,
                codec = codec,
                keepAliveIntervalMs = 0L,
                onJoined = { joinedLatch.countDown() },
                onMessage = { _, msg ->
                    receivedMsg.set(msg)
                    msgLatch.countDown()
                },
                onRoomExpired = { reason ->
                    expiredReason.set(reason)
                    expiredLatch.countDown()
                },
            )

            channel.connect(baseUrl, session)
            assertTrue("Expected join handshake", joinedLatch.await(5, TimeUnit.SECONDS))
            assertEquals(ConnectionState.CONNECTED, channel.connectionState.value)

            // Verify join frame carries app, apiKey, hostSecret, maxPeers
            val joinFrameText = receivedFrames.first()
            assertTrue(joinFrameText.contains("\"role\":\"host\""))
            assertTrue(joinFrameText.contains("\"app\":\"demo-app\""))
            assertTrue(joinFrameText.contains("\"apiKey\":\"cr_key_1\""))
            assertTrue(joinFrameText.contains("\"maxPeers\":8"))

            // Verify 64 KB frame size guard rejects huge message locally
            val hugeOk = channel.send(DemoLayer3Message(kind = "huge", value = "x".repeat(70_000)))
            assertFalse("Oversized frame must be rejected before send", hugeOk)

            // Verify E2EE roundtrip
            assertTrue(channel.send(DemoLayer3Message(kind = "ping", value = "hello")))
            assertTrue("Expected echoed E2EE message", msgLatch.await(5, TimeUnit.SECONDS))
            assertEquals(DemoLayer3Message(kind = "ping", value = "hello"), receivedMsg.get())

            // Verify markExpired transitions cleanly
            channel.markExpired("manual_test")
            assertTrue(expiredLatch.await(5, TimeUnit.SECONDS))
            assertEquals(ConnectionState.EXPIRED, channel.connectionState.value)
            assertEquals("manual_test", expiredReason.get())

            // Verify Guest close code 1008 (policy violation / unauthorized) stops reconnect cleanly
            val policyClosedLatch = CountDownLatch(1)
            val errCode = AtomicReference<String?>()
            server.enqueue(
                MockResponse().withWebSocketUpgrade(
                    object : WebSocketListener() {
                        override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                            webSocket.close(1000, null)
                        }

                        override fun onMessage(webSocket: WebSocket, text: String) {
                            webSocket.send("""{"t":"error","code":"unauthorized","message":"Missing API key"}""")
                            webSocket.close(RelayTransport.CLOSE_CODE_POLICY_VIOLATION, "Unauthorized")
                        }
                    },
                ),
            )
            val guestSession = RelaySession.joinGuest(
                appDomain = "cloud-relay-v1:demo",
                secretB64Url = session.sessionSecretB64Url,
                appId = "demo-app",
            )
            val guestChannel = EncryptedChannel(
                scope = scope,
                codec = codec,
                keepAliveIntervalMs = 0L,
                onMessage = { _, _ -> },
                onRoomExpired = { _ -> },
                onRelayError = { code, _ ->
                    errCode.set(code)
                    policyClosedLatch.countDown()
                },
            )
            guestChannel.connect(baseUrl, guestSession)
            assertTrue(policyClosedLatch.await(5, TimeUnit.SECONDS))
            assertEquals("unauthorized", errCode.get())
            // Give OkHttp a brief moment to complete onClosed
            Thread.sleep(250)
            assertEquals(ConnectionState.CLOSED, guestChannel.connectionState.value)
            guestChannel.close()
        } finally {
            scope.cancel()
            server.shutdown()
        }
    }

    @Test
    fun fetchRelayConfigParsesAllFields() = runBlocking {
        val server = MockWebServer()
        server.start()
        try {
            server.enqueue(
                MockResponse()
                    .setResponseCode(200)
                    .setBody(
                        """
                        {
                          "protocolVersion": 1,
                          "maxPeersPerRoom": 10,
                          "maxPeersPerRoomCeiling": 32,
                          "maxFrameBytes": 65536,
                          "maxBlobBytes": 10485760,
                          "blobMaxAgeSeconds": 7200,
                          "uploadGrantTtlSeconds": 300,
                          "idleRoomTtlSeconds": 900,
                          "requireApiKey": true
                        }
                        """.trimIndent(),
                    ),
            )
            val cfg = RelayTransport.fetchRelayConfig(server.url("/").toString().trimEnd('/'))
            assertNotNull(cfg)
            assertEquals(1, cfg!!.protocolVersion)
            assertEquals(32, cfg.maxPeersPerRoomCeiling)
            assertTrue(cfg.requireApiKey)
        } finally {
            server.shutdown()
        }
    }
}
