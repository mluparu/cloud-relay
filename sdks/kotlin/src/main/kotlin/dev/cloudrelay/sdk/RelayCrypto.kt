package dev.cloudrelay.sdk

import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Pure Kotlin/JVM 17 implementation of the Cloud Relay Layer 2 E2EE specification:
 * - HKDF-SHA256 key derivation (`salt = UTF-8(appDomain)`, `info = "room-id"` / `"e2ee-key"`)
 * - AES-256-GCM message encryption with `RendezvousID` UTF-8 bytes as AAD
 * - AES-256-GCM ephemeral blob encryption/decryption with fresh 32-byte key + 12-byte IV and empty AAD
 */
object RelayCrypto {
    private const val HMAC_SHA256 = "HmacSHA256"
    private const val AES_GCM = "AES/GCM/NoPadding"
    private const val GCM_TAG_BITS = 128
    private const val HASH_LEN = 32

    const val SECRET_BYTES = 32
    const val IV_BYTES = 12
    const val HKDF_INFO_ROOM_ID = "room-id"
    const val HKDF_INFO_E2EE_KEY = "e2ee-key"

    private val INFO_ROOM_ID_BYTES: ByteArray = HKDF_INFO_ROOM_ID.toByteArray(Charsets.UTF_8)
    private val INFO_E2EE_KEY_BYTES: ByteArray = HKDF_INFO_E2EE_KEY.toByteArray(Charsets.UTF_8)

    private val secureRandom = SecureRandom()

    data class DerivedSession(
        val appDomain: String,
        val sessionSecret: ByteArray,
        val sessionSecretB64Url: String,
        val rendezvousId: String,
        val sessionKey: ByteArray,
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is DerivedSession) return false
            return appDomain == other.appDomain &&
                sessionSecret.contentEquals(other.sessionSecret) &&
                sessionSecretB64Url == other.sessionSecretB64Url &&
                rendezvousId == other.rendezvousId &&
                sessionKey.contentEquals(other.sessionKey)
        }

        override fun hashCode(): Int {
            var result = appDomain.hashCode()
            result = 31 * result + sessionSecret.contentHashCode()
            result = 31 * result + sessionSecretB64Url.hashCode()
            result = 31 * result + rendezvousId.hashCode()
            result = 31 * result + sessionKey.contentHashCode()
            return result
        }
    }

    data class EncryptedFrame(
        val ivB64: String,
        val ctB64: String,
    )

    data class EncryptedBlob(
        val ciphertext: ByteArray,
        val fileKeyB64: String,
        val ivB64: String,
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is EncryptedBlob) return false
            return ciphertext.contentEquals(other.ciphertext) &&
                fileKeyB64 == other.fileKeyB64 &&
                ivB64 == other.ivB64
        }

        override fun hashCode(): Int {
            var result = ciphertext.contentHashCode()
            result = 31 * result + fileKeyB64.hashCode()
            result = 31 * result + ivB64.hashCode()
            return result
        }
    }

    fun randomBytes(length: Int): ByteArray {
        val bytes = ByteArray(length)
        secureRandom.nextBytes(bytes)
        return bytes
    }

    fun generateSessionSecret(): ByteArray = randomBytes(SECRET_BYTES)

    fun generateHostControlSecret(): String = encodeBase64Url(randomBytes(SECRET_BYTES))

    fun deriveSession(sessionSecretB64Url: String, appDomain: String): DerivedSession {
        val decoded = decodeBase64Url(sessionSecretB64Url.trim())
        return deriveSession(decoded, appDomain)
    }

    fun deriveSession(sessionSecret: ByteArray, appDomain: String): DerivedSession {
        val trimmedDomain = appDomain.trim()
        require(trimmedDomain.isNotEmpty()) {
            "appDomain must be a non-empty string for HKDF domain separation"
        }
        require(sessionSecret.size == SECRET_BYTES) {
            "SessionSecret must be exactly $SECRET_BYTES bytes, got ${sessionSecret.size}"
        }
        val saltBytes = trimmedDomain.toByteArray(Charsets.UTF_8)
        val roomIdRaw = hkdfSha256(
            ikm = sessionSecret,
            salt = saltBytes,
            info = INFO_ROOM_ID_BYTES,
            length = 32,
        )
        val sessionKey = hkdfSha256(
            ikm = sessionSecret,
            salt = saltBytes,
            info = INFO_E2EE_KEY_BYTES,
            length = 32,
        )
        return DerivedSession(
            appDomain = trimmedDomain,
            sessionSecret = sessionSecret.copyOf(),
            sessionSecretB64Url = encodeBase64Url(sessionSecret),
            rendezvousId = encodeBase64Url(roomIdRaw),
            sessionKey = sessionKey,
        )
    }

    fun hkdfSha256(
        ikm: ByteArray,
        salt: ByteArray,
        info: ByteArray,
        length: Int,
    ): ByteArray {
        require(length in 1..(255 * HASH_LEN)) { "Invalid HKDF length: $length" }
        val effectiveSalt = if (salt.isEmpty()) ByteArray(HASH_LEN) else salt
        val prk = hmacSha256(effectiveSalt, ikm)

        val okm = ByteArray(length)
        var t = ByteArray(0)
        var offset = 0
        var counter = 1
        while (offset < length) {
            val mac = Mac.getInstance(HMAC_SHA256)
            mac.init(SecretKeySpec(prk, HMAC_SHA256))
            if (t.isNotEmpty()) {
                mac.update(t)
            }
            if (info.isNotEmpty()) {
                mac.update(info)
            }
            mac.update(counter.toByte())
            t = mac.doFinal()
            val toCopy = minOf(t.size, length - offset)
            System.arraycopy(t, 0, okm, offset, toCopy)
            offset += toCopy
            counter++
        }
        return okm
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance(HMAC_SHA256)
        mac.init(SecretKeySpec(key, HMAC_SHA256))
        return mac.doFinal(data)
    }

    fun encryptMessage(
        plaintext: ByteArray,
        sessionKey: ByteArray,
        rendezvousId: String,
        iv: ByteArray = randomBytes(IV_BYTES),
    ): EncryptedFrame {
        require(sessionKey.size == SECRET_BYTES) { "SessionKey must be 32 bytes" }
        require(iv.size == IV_BYTES) { "IV must be 12 bytes" }
        val cipher = Cipher.getInstance(AES_GCM)
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(sessionKey, "AES"),
            GCMParameterSpec(GCM_TAG_BITS, iv),
        )
        cipher.updateAAD(rendezvousId.toByteArray(Charsets.UTF_8))
        val ciphertext = cipher.doFinal(plaintext)
        return EncryptedFrame(
            ivB64 = encodeBase64(iv),
            ctB64 = encodeBase64(ciphertext),
        )
    }

    fun encryptMessageText(
        plaintextUtf8: String,
        sessionKey: ByteArray,
        rendezvousId: String,
        iv: ByteArray = randomBytes(IV_BYTES),
    ): EncryptedFrame = encryptMessage(
        plaintext = plaintextUtf8.toByteArray(Charsets.UTF_8),
        sessionKey = sessionKey,
        rendezvousId = rendezvousId,
        iv = iv,
    )

    fun decryptMessage(
        frame: EncryptedFrame,
        sessionKey: ByteArray,
        rendezvousId: String,
    ): ByteArray {
        require(sessionKey.size == SECRET_BYTES) { "SessionKey must be 32 bytes" }
        val iv = decodeBase64(frame.ivB64)
        require(iv.size == IV_BYTES) { "IV must be 12 bytes" }
        val ciphertext = decodeBase64(frame.ctB64)
        val cipher = Cipher.getInstance(AES_GCM)
        cipher.init(
            Cipher.DECRYPT_MODE,
            SecretKeySpec(sessionKey, "AES"),
            GCMParameterSpec(GCM_TAG_BITS, iv),
        )
        cipher.updateAAD(rendezvousId.toByteArray(Charsets.UTF_8))
        return cipher.doFinal(ciphertext)
    }

    fun decryptMessageText(
        frame: EncryptedFrame,
        sessionKey: ByteArray,
        rendezvousId: String,
    ): String = String(decryptMessage(frame, sessionKey, rendezvousId), Charsets.UTF_8)

    fun encryptBlob(
        plainBytes: ByteArray,
        fileKey: ByteArray = randomBytes(SECRET_BYTES),
        iv: ByteArray = randomBytes(IV_BYTES),
    ): EncryptedBlob {
        require(fileKey.size == SECRET_BYTES) { "fileKey must be 32 bytes" }
        require(iv.size == IV_BYTES) { "iv must be 12 bytes" }
        val cipher = Cipher.getInstance(AES_GCM)
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(fileKey, "AES"),
            GCMParameterSpec(GCM_TAG_BITS, iv),
        )
        val ciphertext = cipher.doFinal(plainBytes)
        return EncryptedBlob(
            ciphertext = ciphertext,
            fileKeyB64 = encodeBase64(fileKey),
            ivB64 = encodeBase64(iv),
        )
    }

    fun decryptBlob(
        cipherBytes: ByteArray,
        fileKeyB64: String,
        ivB64: String,
    ): ByteArray {
        val fileKey = decodeBase64(fileKeyB64)
        val iv = decodeBase64(ivB64)
        require(fileKey.size == SECRET_BYTES) { "fileKey must be 32 bytes" }
        require(iv.size == IV_BYTES) { "iv must be 12 bytes" }
        val cipher = Cipher.getInstance(AES_GCM)
        cipher.init(
            Cipher.DECRYPT_MODE,
            SecretKeySpec(fileKey, "AES"),
            GCMParameterSpec(GCM_TAG_BITS, iv),
        )
        return cipher.doFinal(cipherBytes)
    }

    fun encodeBase64Url(bytes: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    fun decodeBase64Url(value: String): ByteArray =
        Base64.getUrlDecoder().decode(value)

    fun encodeBase64(bytes: ByteArray): String =
        Base64.getEncoder().encodeToString(bytes)

    fun decodeBase64(value: String): ByteArray =
        Base64.getDecoder().decode(value)

    fun hexToBytes(hex: String): ByteArray {
        val clean = hex.trim()
        require(clean.length % 2 == 0) { "Hex string must have even length" }
        return ByteArray(clean.length / 2) { i ->
            clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it) }
}
