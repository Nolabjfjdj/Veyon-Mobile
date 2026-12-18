package site.veyon.mobile

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class SecureFrameCodecTest {
    private val sessionId = ByteArray(16) { (it + 1).toByte() }
    private val mobileToAgentKey = ByteArray(32) { (it + 11).toByte() }
    private val mobileNoncePrefix = byteArrayOf(1, 2, 3, 4)
    private val agentToMobileKey = ByteArray(32) { (it + 51).toByte() }
    private val agentNoncePrefix = byteArrayOf(5, 6, 7, 8)

    @Test
    fun encryptsAndDecryptsBidirectionally() {
        val mobile = SecureFrameCodec(
            sessionId, mobileToAgentKey, mobileNoncePrefix,
            agentToMobileKey, agentNoncePrefix
        )
        val agent = SecureFrameCodec(
            sessionId, agentToMobileKey, agentNoncePrefix,
            mobileToAgentKey, mobileNoncePrefix
        )
        val request = "mobile-to-agent".toByteArray()
        val requestFrame = mobile.encrypt(0x10, request)
        val decodedRequest = agent.decrypt(requestFrame)
        assertEquals(0x10, decodedRequest.type)
        assertArrayEquals(request, decodedRequest.payload)

        val response = "agent-to-mobile".toByteArray()
        val responseFrame = agent.encrypt(0x11, response)
        val decodedResponse = mobile.decrypt(responseFrame)
        assertEquals(0x11, decodedResponse.type)
        assertArrayEquals(response, decodedResponse.payload)

        mobile.close()
        agent.close()
    }

    @Test
    fun rejectsReplay() {
        val sender = SecureFrameCodec(
            sessionId, mobileToAgentKey, mobileNoncePrefix,
            agentToMobileKey, agentNoncePrefix
        )
        val receiver = SecureFrameCodec(
            sessionId, agentToMobileKey, agentNoncePrefix,
            mobileToAgentKey, mobileNoncePrefix
        )
        val frame = sender.encrypt(0x10, byteArrayOf(1, 2, 3))
        receiver.decrypt(frame)
        assertThrows(IllegalArgumentException::class.java) {
            receiver.decrypt(frame)
        }
        sender.close()
        receiver.close()
    }

    @Test
    fun rejectsFramesFromAnotherSession() {
        val sender = SecureFrameCodec(
            sessionId, mobileToAgentKey, mobileNoncePrefix,
            agentToMobileKey, agentNoncePrefix
        )
        val otherSession = sessionId.copyOf().also { it[0] = (it[0].toInt() xor 0x7f).toByte() }
        val receiver = SecureFrameCodec(
            otherSession, agentToMobileKey, agentNoncePrefix,
            mobileToAgentKey, mobileNoncePrefix
        )
        val frame = sender.encrypt(0x10, byteArrayOf(4, 5, 6))
        assertThrows(IllegalArgumentException::class.java) {
            receiver.decrypt(frame)
        }
        sender.close()
        receiver.close()
    }

    @Test
    fun rejectsTamperedAuthenticationTag() {
        val sender = SecureFrameCodec(
            sessionId, mobileToAgentKey, mobileNoncePrefix,
            agentToMobileKey, agentNoncePrefix
        )
        val receiver = SecureFrameCodec(
            sessionId, agentToMobileKey, agentNoncePrefix,
            mobileToAgentKey, mobileNoncePrefix
        )
        val frame = sender.encrypt(0x10, byteArrayOf(7, 8, 9))
        frame[frame.lastIndex] = (frame.last().toInt() xor 1).toByte()
        assertThrows(Exception::class.java) {
            receiver.decrypt(frame)
        }
        sender.close()
        receiver.close()
    }
}
