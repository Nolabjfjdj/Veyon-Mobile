package site.veyon.mobile

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONObject
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal class CloudSessionStore(context: Context) {
    private val preferences = context.getSharedPreferences(PREFERENCES_NAME, Context.MODE_PRIVATE)

    fun save(session: CloudSession) {
        val plaintext = JSONObject()
            .put("token", session.token)
            .put("accountId", session.accountId)
            .put("username", session.username)
            .put("expiresAt", session.expiresAt)
            .toString()
            .toByteArray(Charsets.UTF_8)

        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
            val ciphertext = cipher.doFinal(plaintext)
            preferences.edit()
                .putString(KEY_IV, Base64Url.encode(cipher.iv))
                .putString(KEY_DATA, Base64Url.encode(ciphertext))
                .apply()
            ciphertext.fill(0)
        } finally {
            plaintext.fill(0)
        }
    }

    fun load(): CloudSession? {
        val ivValue = preferences.getString(KEY_IV, null) ?: return null
        val dataValue = preferences.getString(KEY_DATA, null) ?: return null
        return try {
            val iv = Base64Url.decode(ivValue)
            val ciphertext = Base64Url.decode(dataValue)
            require(iv.size == 12)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(128, iv))
            val plaintext = cipher.doFinal(ciphertext)
            try {
                val json = JSONObject(plaintext.toString(Charsets.UTF_8))
                val session = CloudSession(
                    token = json.getString("token"),
                    accountId = json.getLong("accountId"),
                    username = json.getString("username"),
                    expiresAt = json.getLong("expiresAt")
                )
                if (session.accountId < 1 || session.expiresAt <= System.currentTimeMillis()) {
                    clear()
                    null
                } else {
                    session
                }
            } finally {
                plaintext.fill(0)
                ciphertext.fill(0)
                iv.fill(0)
            }
        } catch (_: Exception) {
            clear()
            null
        }
    }

    fun clear() {
        preferences.edit().clear().apply()
    }

    private fun getOrCreateKey(): SecretKey {
        val store = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = store.getKey(KEY_ALIAS, null)
        if (existing is SecretKey) return existing

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        generator.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .setUserAuthenticationRequired(false)
                .build()
        )
        return generator.generateKey()
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val PREFERENCES_NAME = "veyon_mobile_session"
        private const val KEY_ALIAS = "veyon-mobile-session-storage-v1"
        private const val KEY_IV = "session_iv"
        private const val KEY_DATA = "session_data"
    }
}
