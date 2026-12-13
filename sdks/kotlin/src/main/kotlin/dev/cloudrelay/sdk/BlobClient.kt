package dev.cloudrelay.sdk

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.time.Instant
import java.util.concurrent.TimeUnit

data class EncryptedBlobRef(
    val blobId: String,
    val downloadUrl: String,
    val fileKeyB64: String,
    val ivB64: String,
    val ciphertextBytes: Int,
    val expiresAtMs: Long,
)

data class BlobDescriptor(
    val downloadUrl: String,
    val fileKeyB64: String,
    val ivB64: String,
    val expiresAtMs: Long = 0L,
)

sealed interface BlobUploadResult {
    data class Uploaded(val ref: EncryptedBlobRef) : BlobUploadResult
    data object Unauthorized : BlobUploadResult
    data object Expired : BlobUploadResult
    data object RateLimited : BlobUploadResult
    data object TooLarge : BlobUploadResult
    data class Failed(val message: String) : BlobUploadResult
}

sealed interface BlobFetchResult {
    data class Decrypted(val bytes: ByteArray) : BlobFetchResult {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Decrypted) return false
            return bytes.contentEquals(other.bytes)
        }

        override fun hashCode(): Int = bytes.contentHashCode()
    }

    data object Expired : BlobFetchResult
    data object TooLarge : BlobFetchResult
    data class Failed(val message: String) : BlobFetchResult
}

@Serializable
internal data class UploadGrantRequestDto(
    val room: String,
    val contentLength: Long,
    val app: String? = null,
    val ttlSeconds: Int? = null,
)

@Serializable
internal data class UploadGrantResponseDto(
    val blobId: String,
    val uploadUrl: String,
    val downloadUrl: String,
    val uploadMethod: String? = null,
    val uploadHeaders: Map<String, String>? = null,
    val expiresAt: String? = null,
    val expiresAtMs: Long? = null,
)

/**
 * Pure JVM symmetric E2EE ephemeral blob client (both upload & download on raw ByteArrays).
 */
class BlobClient(
    private val httpClient: OkHttpClient = defaultHttpClient(),
    private val maxCiphertextBytes: Int = MAX_CIPHERTEXT_BYTES,
) {
    suspend fun uploadEncrypted(
        relayBaseUrl: String,
        room: String,
        plaintext: ByteArray,
        app: String? = null,
        apiKey: String? = null,
        ttlSeconds: Int? = null,
    ): BlobUploadResult = withContext(Dispatchers.IO) {
        uploadEncryptedBlocking(
            relayBaseUrl = relayBaseUrl,
            room = room,
            plaintext = plaintext,
            app = app,
            apiKey = apiKey,
            ttlSeconds = ttlSeconds,
        )
    }

    fun uploadEncryptedBlocking(
        relayBaseUrl: String,
        room: String,
        plaintext: ByteArray,
        app: String? = null,
        apiKey: String? = null,
        ttlSeconds: Int? = null,
    ): BlobUploadResult {
        val encrypted = try {
            RelayCrypto.encryptBlob(plaintext)
        } catch (e: Exception) {
            return BlobUploadResult.Failed("Encrypt failed: ${e.message}")
        }

        if (encrypted.ciphertext.size > maxCiphertextBytes) {
            return BlobUploadResult.TooLarge
        }

        val grantUrl = PairingUrl.resolveRelayUrl("/api/blobs/upload-grant", relayBaseUrl)
        val grantBodyJson = DefaultRelayJson.encodeToString(
            UploadGrantRequestDto.serializer(),
            UploadGrantRequestDto(
                room = room,
                contentLength = encrypted.ciphertext.size.toLong(),
                app = app?.takeIf { it.isNotBlank() },
                ttlSeconds = ttlSeconds,
            ),
        )

        val grantReqBuilder = try {
            Request.Builder()
                .url(grantUrl)
                .post(grantBodyJson.toRequestBody(JSON_MEDIA_TYPE))
                .header("Accept", "application/json")
        } catch (e: IllegalArgumentException) {
            return BlobUploadResult.Failed("Invalid grant URL: ${e.message}")
        }

        if (!apiKey.isNullOrBlank()) {
            grantReqBuilder.header("X-Api-Key", apiKey)
        }

        val grant: UploadGrantResponseDto = try {
            httpClient.newCall(grantReqBuilder.build()).execute().use { response ->
                when (response.code) {
                    401 -> return BlobUploadResult.Unauthorized
                    404, 410 -> return BlobUploadResult.Expired
                    429 -> return BlobUploadResult.RateLimited
                    in 200..299 -> {
                        val text = response.body?.string()
                            ?: return BlobUploadResult.Failed("Empty upload grant response")
                        DefaultRelayJson.decodeFromString(UploadGrantResponseDto.serializer(), text)
                    }
                    else -> return BlobUploadResult.Failed("Upload grant HTTP ${response.code}")
                }
            }
        } catch (e: IOException) {
            return BlobUploadResult.Failed(e.message ?: "Network error requesting upload grant")
        } catch (e: Exception) {
            return BlobUploadResult.Failed("Invalid upload grant: ${e.message}")
        }

        val uploadUrl = PairingUrl.resolveRelayUrl(grant.uploadUrl, relayBaseUrl)
        val method = grant.uploadMethod?.takeIf { it.isNotBlank() } ?: "PUT"
        val putReqBuilder = try {
            Request.Builder()
                .url(uploadUrl)
                .method(method, encrypted.ciphertext.toRequestBody(OCTET_STREAM_MEDIA_TYPE))
        } catch (e: IllegalArgumentException) {
            return BlobUploadResult.Failed("Invalid upload URL: ${e.message}")
        }

        grant.uploadHeaders?.forEach { (k, v) ->
            if (!k.equals("Content-Type", ignoreCase = true)) {
                putReqBuilder.header(k, v)
            }
        }

        try {
            httpClient.newCall(putReqBuilder.build()).execute().use { putRes ->
                when (putRes.code) {
                    in 200..299 -> Unit
                    403, 410 -> return BlobUploadResult.Expired
                    413 -> return BlobUploadResult.TooLarge
                    else -> return BlobUploadResult.Failed("Blob upload HTTP ${putRes.code}")
                }
            }
        } catch (e: IOException) {
            return BlobUploadResult.Failed(e.message ?: "Network error uploading blob")
        }

        val expiresAtMs = grant.expiresAtMs?.takeIf { it > 0L }
            ?: grant.expiresAt?.let { runCatching { Instant.parse(it).toEpochMilli() }.getOrNull() }
            ?: (System.currentTimeMillis() + 7200_000L)

        return BlobUploadResult.Uploaded(
            EncryptedBlobRef(
                blobId = grant.blobId,
                downloadUrl = grant.downloadUrl,
                fileKeyB64 = encrypted.fileKeyB64,
                ivB64 = encrypted.ivB64,
                ciphertextBytes = encrypted.ciphertext.size,
                expiresAtMs = expiresAtMs,
            ),
        )
    }

    suspend fun downloadDecrypted(
        relayBaseUrl: String,
        descriptor: BlobDescriptor,
        nowMs: Long = System.currentTimeMillis(),
    ): BlobFetchResult = withContext(Dispatchers.IO) {
        downloadDecryptedBlocking(relayBaseUrl, descriptor, nowMs)
    }

    fun downloadDecryptedBlocking(
        relayBaseUrl: String,
        descriptor: BlobDescriptor,
        nowMs: Long = System.currentTimeMillis(),
    ): BlobFetchResult {
        if (descriptor.expiresAtMs > 0L && nowMs >= descriptor.expiresAtMs) {
            return BlobFetchResult.Expired
        }
        val resolvedUrl = PairingUrl.resolveRelayUrl(descriptor.downloadUrl, relayBaseUrl)
        val request = try {
            Request.Builder().url(resolvedUrl).get().build()
        } catch (e: IllegalArgumentException) {
            return BlobFetchResult.Failed("Invalid blob URL: ${e.message}")
        }

        return try {
            httpClient.newCall(request).execute().use { response ->
                when (response.code) {
                    403, 404, 410 -> BlobFetchResult.Expired
                    in 200..299 -> {
                        val contentLength = response.body?.contentLength() ?: -1L
                        if (contentLength > maxCiphertextBytes) {
                            return BlobFetchResult.TooLarge
                        }
                        val body = response.body?.bytes()
                            ?: return BlobFetchResult.Failed("Empty blob response")
                        if (body.size > maxCiphertextBytes) {
                            return BlobFetchResult.TooLarge
                        }
                        val plaintext = RelayCrypto.decryptBlob(
                            cipherBytes = body,
                            fileKeyB64 = descriptor.fileKeyB64,
                            ivB64 = descriptor.ivB64,
                        )
                        BlobFetchResult.Decrypted(plaintext)
                    }
                    else -> BlobFetchResult.Failed("HTTP ${response.code}")
                }
            }
        } catch (e: IOException) {
            BlobFetchResult.Failed(e.message ?: "Network error")
        } catch (e: Exception) {
            BlobFetchResult.Failed("Decrypt failed: ${e.message}")
        }
    }

    companion object {
        // 10 MB plaintext + GCM tag overhead
        const val MAX_CIPHERTEXT_BYTES = 10 * 1024 * 1024 + 1024

        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()
        private val OCTET_STREAM_MEDIA_TYPE = "application/octet-stream".toMediaType()

        fun defaultHttpClient(): OkHttpClient = OkHttpClient.Builder()
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(20, TimeUnit.SECONDS)
            .writeTimeout(30, TimeUnit.SECONDS)
            .build()
    }
}
