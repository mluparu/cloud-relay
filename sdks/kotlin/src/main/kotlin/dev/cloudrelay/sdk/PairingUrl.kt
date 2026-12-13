package dev.cloudrelay.sdk

import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder

/**
 * Fragment pairing URL & relay URL resolution helpers.
 * Keeps `pairingBaseUrl` (web companion origin) strictly separate from `relayBaseUrl` (cloud-relay origin).
 */
object PairingUrl {
    private val SECRET_B64U_REGEX = Regex("^[A-Za-z0-9_-]{43}$")

    data class ParsedFragment(
        val secretB64Url: String,
        val expiresAtMs: Long?,
        val isExpired: Boolean,
        val relayHttpBase: String,
        val relayWsUrl: String,
        val usedRelayOverride: Boolean,
    )

    fun stripTrailingSlash(url: String): String = url.trim().trimEnd('/')

    fun httpBaseToWsUrl(httpBase: String): String {
        val clean = stripTrailingSlash(httpBase)
        val wsBase = when {
            clean.startsWith("https://", ignoreCase = true) -> "wss://" + clean.substring(8)
            clean.startsWith("http://", ignoreCase = true) -> "ws://" + clean.substring(7)
            clean.startsWith("wss://", ignoreCase = true) || clean.startsWith("ws://", ignoreCase = true) -> clean
            else -> "ws://$clean"
        }
        return if (wsBase.endsWith("/ws", ignoreCase = true)) wsBase else "$wsBase/ws"
    }

    fun wsUrlToHttpBase(wsUrl: String): String {
        val clean = stripTrailingSlash(wsUrl).let {
            if (it.endsWith("/ws", ignoreCase = true)) it.dropLast(3) else it
        }
        return when {
            clean.startsWith("wss://", ignoreCase = true) -> "https://" + clean.substring(6)
            clean.startsWith("ws://", ignoreCase = true) -> "http://" + clean.substring(5)
            else -> clean
        }
    }

    fun resolveRelayUrl(urlOrPath: String, relayHttpBase: String): String {
        val trimmed = urlOrPath.trim()
        if (trimmed.startsWith("http://", ignoreCase = true) ||
            trimmed.startsWith("https://", ignoreCase = true)
        ) {
            return trimmed
        }
        val base = stripTrailingSlash(relayHttpBase)
        return if (trimmed.startsWith("/")) "$base$trimmed" else "$base/$trimmed"
    }

    private fun isLoopbackHost(host: String?): Boolean {
        val lower = host?.lowercase().orEmpty()
        return lower == "localhost" || lower == "127.0.0.1" || lower == "::1" || lower == "[::1]"
    }

    fun isSafeRelayUrl(raw: String, pageOrigin: String? = null): Boolean {
        val uri = try {
            URI(raw.trim())
        } catch (_: Exception) {
            return false
        }
        val scheme = uri.scheme?.lowercase() ?: return false
        if (scheme !in setOf("http", "https", "ws", "wss")) return false
        if (uri.host.isNullOrBlank()) return false
        if (!uri.userInfo.isNullOrEmpty()) return false

        if (!pageOrigin.isNullOrBlank()) {
            val pageUri = try {
                URI(pageOrigin.trim())
            } catch (_: Exception) {
                null
            }
            if (pageUri?.scheme.equals("https", ignoreCase = true) &&
                (scheme == "http" || scheme == "ws") &&
                !isLoopbackHost(uri.host)
            ) {
                return false
            }
        }
        return true
    }

    fun buildPairingUrl(
        pairingBaseUrl: String,
        secretB64Url: String,
        expiresAtMs: Long? = null,
        relayOverride: String? = null,
    ): String {
        val base = stripTrailingSlash(pairingBaseUrl)
        val parts = mutableListOf("s=${URLEncoder.encode(secretB64Url, Charsets.UTF_8)}")
        if (expiresAtMs != null && expiresAtMs > 0L) {
            parts += "e=$expiresAtMs"
        }
        val trimmedRelay = relayOverride?.trim().orEmpty()
        if (trimmedRelay.isNotEmpty()) {
            parts += "r=${URLEncoder.encode(stripTrailingSlash(trimmedRelay), Charsets.UTF_8)}"
        }
        return "$base/#${parts.joinToString("&")}"
    }

    fun parsePairingFragment(
        hash: String,
        defaultRelayBaseUrl: String,
        pageOrigin: String? = null,
        nowMs: Long = System.currentTimeMillis(),
    ): ParsedFragment? {
        val trimmed = hash.removePrefix("#").trim()
        if (trimmed.isEmpty()) return null

        val params = parseQueryLike(trimmed)
        val secretB64Url = params["s"]?.trim().orEmpty()
        if (!SECRET_B64U_REGEX.matches(secretB64Url)) return null
        val decoded = try {
            RelayCrypto.decodeBase64Url(secretB64Url)
        } catch (_: Exception) {
            return null
        }
        if (decoded.size != RelayCrypto.SECRET_BYTES) return null

        val expiresAtMs = params["e"]?.trim()?.toLongOrNull()?.takeIf { it > 0L }
        val isExpired = expiresAtMs != null && nowMs > expiresAtMs

        var relayHttpBase = stripTrailingSlash(defaultRelayBaseUrl)
        var relayWsUrl = httpBaseToWsUrl(relayHttpBase)
        var usedRelayOverride = false

        val customRelay = params["r"]?.trim().orEmpty()
        if (customRelay.isNotEmpty() && isSafeRelayUrl(customRelay, pageOrigin)) {
            relayHttpBase = stripTrailingSlash(
                if (customRelay.startsWith("ws", ignoreCase = true)) {
                    wsUrlToHttpBase(customRelay)
                } else {
                    customRelay
                },
            )
            relayWsUrl = httpBaseToWsUrl(relayHttpBase)
            usedRelayOverride = true
        }

        val customWs = params["ws"]?.trim().orEmpty()
        if (customWs.isNotEmpty() && isSafeRelayUrl(customWs, pageOrigin)) {
            relayWsUrl = httpBaseToWsUrl(customWs)
            if (!usedRelayOverride) {
                relayHttpBase = wsUrlToHttpBase(customWs)
            }
            usedRelayOverride = true
        }

        return ParsedFragment(
            secretB64Url = secretB64Url,
            expiresAtMs = expiresAtMs,
            isExpired = isExpired,
            relayHttpBase = relayHttpBase,
            relayWsUrl = relayWsUrl,
            usedRelayOverride = usedRelayOverride,
        )
    }

    private fun parseQueryLike(raw: String): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        for (pair in raw.split('&')) {
            if (pair.isEmpty()) continue
            val idx = pair.indexOf('=')
            val rawKey = if (idx >= 0) pair.substring(0, idx) else pair
            val rawVal = if (idx >= 0) pair.substring(idx + 1) else ""
            val key = URLDecoder.decode(rawKey, Charsets.UTF_8)
            val value = URLDecoder.decode(rawVal, Charsets.UTF_8)
            if (key.isNotEmpty() && !out.containsKey(key)) {
                out[key] = value
            }
        }
        return out
    }
}
