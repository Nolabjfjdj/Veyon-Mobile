package site.veyon.mobile

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

internal object AndroidIdentityStore {
    private const val STORE = "AndroidKeyStore"
    private const val IDENTITY_ALIAS = "veyon-mobile-account-identity-v1"

    fun getOrCreate(): KeyPair {
        val store = KeyStore.getInstance(STORE).apply { load(null) }
        if (store.containsAlias(IDENTITY_ALIAS)) {
            val privateKey = store.getKey(IDENTITY_ALIAS, null) as java.security.PrivateKey
            val publicKey = store.getCertificate(IDENTITY_ALIAS).publicKey
            return KeyPair(publicKey, privateKey)
        }

        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, STORE)
        val spec = KeyGenParameterSpec.Builder(
            IDENTITY_ALIAS,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(false)
            .build()
        generator.initialize(spec)
        return generator.generateKeyPair()
    }

    fun publicKeyBase64Url(): String {
        val encoded = getOrCreate().public.encoded
        return Base64Url.encode(encoded)
    }
}

internal object Base64Url {
    fun encode(value: ByteArray): String =
        android.util.Base64.encodeToString(value, android.util.Base64.URL_SAFE or android.util.Base64.NO_WRAP or android.util.Base64.NO_PADDING)

    fun decode(value: String): ByteArray =
        android.util.Base64.decode(value, android.util.Base64.URL_SAFE or android.util.Base64.NO_WRAP or android.util.Base64.NO_PADDING)
}

internal class MobileHandshake private constructor(
    val hello: ByteArray,
    val sessionId: ByteArray,
    val accountId: Long,
    val deviceId: String,
    private val ephemeralAlias: String
) : AutoCloseable {
    private var completed = false

    override fun close() {
        if (!completed) deleteEphemeralKey(ephemeralAlias)
        completed = true
    }

    fun complete(agentResponse: ByteArray, agentIdentitySpki: ByteArray): MobileSession {
        check(!completed) { "Handshake state has already been consumed." }
        try {
            requireP256Spki(agentIdentitySpki)
            val parsed = parseAgentResponse(agentResponse)
            requireP256Spki(parsed.mobileSpki)
            requireP256Spki(parsed.agentSpki)
            require(parsed.accountId == accountId) { "Agent account ID mismatch." }
            require(parsed.deviceId == deviceId) { "Agent device ID mismatch." }
            require(parsed.sessionId.contentEqualsConstantTime(sessionId)) { "Agent session ID mismatch." }
            require(parsed.mobileNonce.contentEqualsConstantTime(hello.copyOfRange(62, 94))) { "Agent nonce echo mismatch." }

            val mobileSpkiLengthOffset = 94
            val mobileSpkiLength = readU16(hello, mobileSpkiLengthOffset)
            val mobileSpki = hello.copyOfRange(mobileSpkiLengthOffset + 2, mobileSpkiLengthOffset + 2 + mobileSpkiLength)
            require(parsed.mobileSpki.contentEqualsConstantTime(mobileSpki)) { "Agent ephemeral key echo mismatch." }

            val agentPublicKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(agentIdentitySpki))
            val signed = join(
                AGENT_DOMAIN,
                hello,
                agentResponse.copyOfRange(0, parsed.signaturePrefixLength)
            )
            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(agentPublicKey)
            verifier.update(signed)
            require(verifier.verify(parsed.signature)) { "Agent identity signature is invalid." }

            val transcript = join(hello, agentResponse)
            val transcriptHash = sha256(transcript)
            val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            val ephemeralPrivate = store.getKey(ephemeralAlias, null) as java.security.PrivateKey
            val agreement = KeyAgreement.getInstance("ECDH")
            agreement.init(ephemeralPrivate)
            agreement.doPhase(
                KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(parsed.agentSpki)),
                true
            )
            val sharedSecret = agreement.generateSecret()
            try {
                require(sharedSecret.size == 32) { "ECDH returned an invalid P-256 secret length." }
                val material = hkdfSha256(sharedSecret, transcriptHash, KEY_SCHEDULE_INFO, 72)
                try {
                    val codec = SecureFrameCodec(
                        sessionId,
                        material.copyOfRange(0, 32),
                        material.copyOfRange(32, 36),
                        material.copyOfRange(36, 68),
                        material.copyOfRange(68, 72)
                    )
                    completed = true
                    deleteEphemeralKey(ephemeralAlias)
                    return MobileSession(codec, transcriptHash, sessionId.copyOf())
                } finally {
                    material.fill(0)
                }
            } finally {
                sharedSecret.fill(0)
                transcript.fill(0)
                signed.fill(0)
                mobileSpki.fill(0)
            }
        } finally {
            completed = true
            deleteEphemeralKey(ephemeralAlias)
        }
    }

    companion object {
        private const val VERSION: Byte = 1
        private const val MOBILE_HELLO_TYPE: Byte = 0x01
        private const val MAX_SPKI_BYTES = 512
        private const val MIN_SIGNATURE_BYTES = 8
        private const val MAX_SIGNATURE_BYTES = 128
        private const val EPHEMERAL_ALIAS_PREFIX = "veyon-mobile-ephemeral-"

        private val MOBILE_DOMAIN = "Veyon-Mobile/relay/v1/mobile-hello".toByteArray(Charsets.UTF_8)
        private val AGENT_DOMAIN = "Veyon-Mobile/relay/v1/agent-response".toByteArray(Charsets.UTF_8)
        private val KEY_SCHEDULE_INFO = "Veyon-Mobile/relay/v1 key schedule".toByteArray(Charsets.UTF_8)

        fun create(accountId: Long, deviceId: String, identity: KeyPair): MobileHandshake {
            require(accountId > 0) { "Account ID must be positive." }
            val canonicalDeviceId = UUID.fromString(deviceId).toString()
            require(canonicalDeviceId == deviceId && deviceId == deviceId.lowercase()) {
                "Device ID must be a lowercase canonical UUID."
            }

            val alias = EPHEMERAL_ALIAS_PREFIX + UUID.randomUUID().toString()
            val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
            generator.initialize(
                KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_AGREE_KEY)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setUserAuthenticationRequired(false)
                    .build()
            )
            val ephemeral = generator.generateKeyPair()
            val spki = ephemeral.public.encoded
            require(spki.size in 1..MAX_SPKI_BYTES)

            val sessionId = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) }
            val nonce = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }
            val prefix = ByteArrayOutputStream().apply {
                write(byteArrayOf(MOBILE_HELLO_TYPE, VERSION))
                write(longToBytes(accountId))
                write(deviceId.toByteArray(Charsets.US_ASCII))
                write(sessionId)
                write(nonce)
                write(u16(spki.size))
                write(spki)
            }.toByteArray()

            val signer = Signature.getInstance("SHA256withECDSA")
            signer.initSign(identity.private)
            signer.update(join(MOBILE_DOMAIN, prefix))
            val signature = signer.sign()
            require(signature.size in MIN_SIGNATURE_BYTES..MAX_SIGNATURE_BYTES)
            val hello = join(prefix, u16(signature.size), signature)

            nonce.fill(0)
            prefix.fill(0)
            spki.fill(0)
            signature.fill(0)
            return MobileHandshake(hello, sessionId, accountId, deviceId, alias)
        }

        private fun deleteEphemeralKey(alias: String) {
            runCatching {
                KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(alias)
            }
        }

        private data class ParsedAgentResponse(
            val accountId: Long,
            val deviceId: String,
            val sessionId: ByteArray,
            val mobileNonce: ByteArray,
            val mobileSpki: ByteArray,
            val agentSpki: ByteArray,
            val signature: ByteArray,
            val signaturePrefixLength: Int
        )

        private fun parseAgentResponse(data: ByteArray): ParsedAgentResponse {
            var offset = 0
            require(data.size >= 2 + 8 + 36 + 16 + 64 + 2 + 1 + 2 + 1 + 2 + MIN_SIGNATURE_BYTES)
            require((data[offset++].toInt() and 0xff) == 0x02)
            require((data[offset++].toInt() and 0xff) == VERSION.toInt())
            val accountId = ByteBuffer.wrap(data, offset, 8).order(ByteOrder.BIG_ENDIAN).long
            offset += 8
            require(accountId > 0)
            val deviceId = data.copyOfRange(offset, offset + 36).toString(Charsets.US_ASCII)
            require(UUID.fromString(deviceId).toString() == deviceId)
            offset += 36
            val sessionId = data.copyOfRange(offset, offset + 16)
            offset += 16
            val mobileNonce = data.copyOfRange(offset, offset + 32)
            offset += 32
            offset += 32
            val mobileLength = readU16(data, offset)
            offset += 2
            require(mobileLength in 1..MAX_SPKI_BYTES && offset + mobileLength + 2 <= data.size)
            val mobileSpki = data.copyOfRange(offset, offset + mobileLength)
            offset += mobileLength
            val agentLength = readU16(data, offset)
            offset += 2
            require(agentLength in 1..MAX_SPKI_BYTES && offset + agentLength + 2 <= data.size)
            val agentSpki = data.copyOfRange(offset, offset + agentLength)
            offset += agentLength
            val prefixLength = offset
            val signatureLength = readU16(data, offset)
            offset += 2
            require(signatureLength in MIN_SIGNATURE_BYTES..MAX_SIGNATURE_BYTES)
            require(data.size == offset + signatureLength) { "Agent response has trailing or missing bytes." }
            return ParsedAgentResponse(
                accountId, deviceId, sessionId, mobileNonce, mobileSpki, agentSpki,
                data.copyOfRange(offset, data.size), prefixLength
            )
        }

        private fun requireP256Spki(encoded: ByteArray) {
            val prefix = byteArrayOf(
                0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86.toByte(),
                0x48, 0xce.toByte(), 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
                0x86.toByte(), 0x48, 0xce.toByte(), 0x3d, 0x03, 0x01, 0x07,
                0x03, 0x42, 0x00, 0x04
            )
            require(encoded.size == 91 && encoded.copyOfRange(0, prefix.size).contentEquals(prefix)) {
                "Public key must be a P-256 SubjectPublicKeyInfo key."
            }
        }

        private fun readU16(data: ByteArray, offset: Int): Int {
            require(offset >= 0 && offset + 2 <= data.size)
            return ((data[offset].toInt() and 0xff) shl 8) or (data[offset + 1].toInt() and 0xff)
        }

        private fun longToBytes(value: Long): ByteArray =
            ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(value).array()

        private fun u16(value: Int): ByteArray =
            ByteBuffer.allocate(2).order(ByteOrder.BIG_ENDIAN).putShort(value.toShort()).array()

        private fun join(vararg arrays: ByteArray): ByteArray =
            ByteArrayOutputStream().apply { arrays.forEach { write(it) } }.toByteArray()

        private fun sha256(value: ByteArray): ByteArray =
            java.security.MessageDigest.getInstance("SHA-256").digest(value)

        private fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(salt, "HmacSHA256"))
            val prk = mac.doFinal(ikm)
            val output = ByteArrayOutputStream()
            var previous = ByteArray(0)
            var counter = 1
            while (output.size() < length) {
                mac.init(SecretKeySpec(prk, "HmacSHA256"))
                mac.update(previous)
                mac.update(info)
                mac.update(counter.toByte())
                previous.fill(0)
                previous = mac.doFinal()
                output.write(previous)
                counter++
            }
            prk.fill(0)
            previous.fill(0)
            return output.toByteArray().copyOf(length)
        }
    }
}

internal class MobileSession(
    val codec: SecureFrameCodec,
    val transcriptHash: ByteArray,
    val sessionId: ByteArray
) : AutoCloseable {
    fun createKeyConfirmation(): ByteArray {
        val payload = byteArrayOf(0x01) + transcriptHash
        return try {
            codec.encrypt(0x03, payload)
        } finally {
            payload.fill(0)
        }
    }

    fun verifyAgentConfirmation(frame: ByteArray) {
        val decrypted = codec.decrypt(frame)
        try {
            require(decrypted.type == 0x03 && decrypted.payload.size == 33)
            require(decrypted.payload[0] == 0x02.toByte())
            require(decrypted.payload.copyOfRange(1, 33).contentEqualsConstantTime(transcriptHash))
        } finally {
            decrypted.payload.fill(0)
        }
    }

    override fun close() {
        codec.close()
        transcriptHash.fill(0)
        sessionId.fill(0)
    }
}

internal data class DecryptedFrame(val type: Int, val sequence: Long, val payload: ByteArray)

internal class SecureFrameCodec(
    sessionId: ByteArray,
    sendKey: ByteArray,
    sendNoncePrefix: ByteArray,
    receiveKey: ByteArray,
    receiveNoncePrefix: ByteArray
) : AutoCloseable {
    private val session = sessionId.copyOf()
    private val outboundKey = sendKey.copyOf()
    private val outboundPrefix = sendNoncePrefix.copyOf()
    private val inboundKey = receiveKey.copyOf()
    private val inboundPrefix = receiveNoncePrefix.copyOf()
    private var sendSequence = 0L
    private var receiveSequence = 0L
    private var closed = false

    init {
        require(session.size == 16)
        require(outboundKey.size == 32 && inboundKey.size == 32)
        require(outboundPrefix.size == 4 && inboundPrefix.size == 4)
    }

    @Synchronized
    fun encrypt(type: Int, plaintext: ByteArray): ByteArray {
        check(!closed)
        require(type in 1..255)
        require(plaintext.size <= MAX_PLAINTEXT)
        check(sendSequence != Long.MAX_VALUE) { "Sequence exhausted." }
        val header = ByteBuffer.allocate(HEADER_BYTES).order(ByteOrder.BIG_ENDIAN)
            .put(1.toByte()).put(type.toByte()).put(session)
            .putLong(sendSequence).array()
        val nonce = nonce(outboundPrefix, sendSequence)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(outboundKey, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(session + header)
        val encrypted = cipher.doFinal(plaintext)
        sendSequence++
        nonce.fill(0)
        return header + encrypted
    }

    @Synchronized
    fun decrypt(frame: ByteArray): DecryptedFrame {
        check(!closed)
        require(frame.size in (HEADER_BYTES + TAG_BYTES)..MAX_RELAY_FRAME)
        require((frame[0].toInt() and 0xff) == 1 && (frame[1].toInt() and 0xff) != 0)
        require(frame.copyOfRange(2, 18).contentEqualsConstantTime(session))
        val sequence = ByteBuffer.wrap(frame, 18, 8).order(ByteOrder.BIG_ENDIAN).long
        require(sequence == receiveSequence && receiveSequence != Long.MAX_VALUE) { "Unexpected or replayed frame." }
        val header = frame.copyOfRange(0, HEADER_BYTES)
        val nonce = nonce(inboundPrefix, sequence)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(inboundKey, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(session + header)
        val payload = cipher.doFinal(frame.copyOfRange(HEADER_BYTES, frame.size))
        receiveSequence++
        nonce.fill(0)
        return DecryptedFrame(frame[1].toInt() and 0xff, sequence, payload)
    }

    override fun close() {
        if (closed) return
        session.fill(0)
        outboundKey.fill(0)
        outboundPrefix.fill(0)
        inboundKey.fill(0)
        inboundPrefix.fill(0)
        closed = true
    }

    private fun nonce(prefix: ByteArray, sequence: Long): ByteArray =
        prefix + ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(sequence).array()

    companion object {
        private const val HEADER_BYTES = 26
        private const val TAG_BYTES = 16
        private const val MAX_RELAY_FRAME = 262144
        private const val MAX_PLAINTEXT = MAX_RELAY_FRAME - HEADER_BYTES - TAG_BYTES
    }
}

private fun ByteArray.contentEqualsConstantTime(other: ByteArray): Boolean {
    if (size != other.size) return false
    var difference = 0
    for (index in indices) difference = difference or (this[index].toInt() xor other[index].toInt())
    return difference == 0
}
