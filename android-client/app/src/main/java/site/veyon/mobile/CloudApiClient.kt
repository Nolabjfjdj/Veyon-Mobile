package site.veyon.mobile

import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.security.SecureRandom
import java.util.UUID
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

internal data class CloudSession(
    val token: String,
    val accountId: Long,
    val username: String,
    val expiresAt: Long
)

internal data class CloudDevice(
    val id: String,
    val name: String,
    val createdAt: Long,
    val lastSeenAt: Long?
)

internal class CloudApiException(
    val statusCode: Int,
    val errorCode: String
) : Exception("Cloud API request failed ($statusCode): $errorCode")

internal class CloudApiClient(baseUrl: URL) {
    private val baseUrl = URL(baseUrl.toString().trimEnd('/') + "/")

    init {
        require(this.baseUrl.protocol.equals("https", ignoreCase = true)) {
            "The Veyon-Mobile API must use HTTPS."
        }
        require(this.baseUrl.host.isNotBlank() && this.baseUrl.userInfo == null)
    }

    fun registerAccount(username: String, password: CharArray) {
        try {
            validateUsername(username)
            val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
            val verifier = deriveVerifier(password, salt)
            try {
                request(
                    "/v1/accounts/register",
                    "POST",
                    body = JSONObject()
                        .put("username", username.lowercase())
                        .put("salt", Base64Url.encode(salt))
                        .put("verifier", Base64Url.encode(verifier))
                )
            } finally {
                salt.fill(0)
                verifier.fill(0)
            }
        } finally {
            password.fill('\u0000')
        }
    }

    fun login(username: String, password: CharArray): CloudSession {
        try {
            validateUsername(username)
            val challenge = request(
                "/v1/sessions/challenge",
                "POST",
                body = JSONObject().put("username", username.lowercase())
            )
            val challengeId = challenge.getString("challengeId")
            val challengeBytes = Base64Url.decode(challenge.getString("challenge"))
            val salt = Base64Url.decode(challenge.getString("salt"))
            require(challengeBytes.size == 32 && salt.size == 16)

            val verifier = deriveVerifier(password, salt)
            val proof = hmacSha256(verifier, challengeBytes)
            try {
                val sessionJson = request(
                    "/v1/sessions",
                    "POST",
                    body = JSONObject()
                        .put("challengeId", challengeId)
                        .put("proof", Base64Url.encode(proof))
                )
                val account = sessionJson.getJSONObject("account")
                val session = CloudSession(
                    token = sessionJson.getString("token"),
                    accountId = account.getLong("id"),
                    username = account.getString("username"),
                    expiresAt = sessionJson.getLong("expiresAt")
                )
                require(session.accountId > 0 && session.token.isNotBlank())
                try {
                    registerAccountIdentityKey(session.token)
                } catch (error: Exception) {
                    runCatching { request("/v1/sessions/current", "DELETE", session.token) }
                    throw error
                }
                return session
            } finally {
                verifier.fill(0)
                proof.fill(0)
                challengeBytes.fill(0)
                salt.fill(0)
            }
        } finally {
            password.fill('\u0000')
        }
    }

    fun createPairingCode(session: CloudSession): PairingCode {
        val json = request("/v1/pairings", "POST", session.token)
        return PairingCode(
            code = json.getString("code"),
            expiresAt = json.getLong("expiresAt"),
            expiresInSeconds = json.getLong("expiresInSeconds")
        )
    }

    fun listDevices(session: CloudSession): List<CloudDevice> {
        val json = request("/v1/devices", "GET", session.token)
        val devices = json.getJSONArray("devices")
        return buildList(devices.length()) {
            for (index in 0 until devices.length()) {
                val item = devices.getJSONObject(index)
                add(
                    CloudDevice(
                        id = item.getString("id"),
                        name = item.getString("name"),
                        createdAt = item.getLong("created_at"),
                        lastSeenAt = if (item.isNull("last_seen_at")) null else item.getLong("last_seen_at")
                    )
                )
            }
        }
    }

    fun getDeviceIdentityKey(session: CloudSession, deviceId: String): String {
        requireCanonicalDeviceId(deviceId)
        val json = request(
            "/v1/devices/$deviceId/identity-key",
            "GET",
            session.token
        )
        require(json.optString("algorithm") == "ECDSA-P256-SHA256")
        return json.getString("publicKey")
    }

    fun revokeDevice(session: CloudSession, deviceId: String) {
        requireCanonicalDeviceId(deviceId)
        request("/v1/devices/$deviceId", "DELETE", session.token)
    }

    fun logout(session: CloudSession) {
        request("/v1/sessions/current", "DELETE", session.token)
    }

    private fun registerAccountIdentityKey(token: String) {
        request(
            "/v1/accounts/identity-key",
            "PUT",
            token,
            JSONObject().put("publicKey", AndroidIdentityStore.publicKeyBase64Url())
        )
    }

    private fun request(
        path: String,
        method: String,
        token: String? = null,
        body: JSONObject? = null
    ): JSONObject {
        val connection = URL(baseUrl, path.removePrefix("/")).openConnection() as HttpURLConnection
        try {
            connection.requestMethod = method
            connection.connectTimeout = 15000
            connection.readTimeout = 15000
            connection.setRequestProperty("Accept", "application/json")
            if (token != null) {
                connection.setRequestProperty("Authorization", "Bearer $token")
            }
            if (body != null) {
                connection.doOutput = true
                connection.setRequestProperty("Content-Type", "application/json; charset=utf-8")
                connection.outputStream.use {
                    it.write(body.toString().toByteArray(Charsets.UTF_8))
                }
            }

            val status = connection.responseCode
            val stream = if (status in 200..299) connection.inputStream else connection.errorStream
            val responseText = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
            val json = if (responseText.isBlank()) JSONObject() else JSONObject(responseText)
            if (status !in 200..299) {
                throw CloudApiException(status, json.optString("error", "request_failed"))
            }
            return json
        } finally {
            connection.disconnect()
        }
    }

    private fun deriveVerifier(password: CharArray, salt: ByteArray): ByteArray {
        val spec = PBEKeySpec(password, salt, PBKDF2_ITERATIONS, VERIFIER_BITS)
        return try {
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }

    private fun hmacSha256(key: ByteArray, message: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(message)
    }

    private fun validateUsername(username: String) {
        require(Regex("^[a-zA-Z0-9_]{3,32}$").matches(username))
    }

    private fun requireCanonicalDeviceId(deviceId: String) {
        require(UUID.fromString(deviceId).toString() == deviceId)
    }

    companion object {
        private const val PBKDF2_ITERATIONS = 600_000
        private const val VERIFIER_BITS = 256
    }
}

internal data class PairingCode(
    val code: String,
    val expiresAt: Long,
    val expiresInSeconds: Long
)
