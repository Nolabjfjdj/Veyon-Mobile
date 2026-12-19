import XCTest
@testable import VeyonMobile

final class SecureRelayFrameCodecTests: XCTestCase {
    private let sessionID = Data((0..<16).map(UInt8.init))
    private let otherSessionID = Data((16..<32).map(UInt8.init))
    private let mobileToAgentKey = Data(repeating: 0x11, count: 32)
    private let agentToMobileKey = Data(repeating: 0x22, count: 32)
    private let mobileNoncePrefix = Data([0x01, 0x02, 0x03, 0x04])
    private let agentNoncePrefix = Data([0x05, 0x06, 0x07, 0x08])

    private func makeCodecs() -> (SecureRelayFrameCodec, SecureRelayFrameCodec) {
        let mobile = SecureRelayFrameCodec(
            sessionID: sessionID,
            sendKey: mobileToAgentKey,
            sendNoncePrefix: mobileNoncePrefix,
            receiveKey: agentToMobileKey,
            receiveNoncePrefix: agentNoncePrefix
        )
        let agent = SecureRelayFrameCodec(
            sessionID: sessionID,
            sendKey: agentToMobileKey,
            sendNoncePrefix: agentNoncePrefix,
            receiveKey: mobileToAgentKey,
            receiveNoncePrefix: mobileNoncePrefix
        )
        return (mobile, agent)
    }

    func testEncryptedFrameRoundTrip() throws {
        let (mobile, agent) = makeCodecs()
        let payload = Data("Veyon Mobile relay test".utf8)

        let frame = try mobile.encrypt(type: 0x10, plaintext: payload)
        let decoded = try agent.decrypt(frame)

        XCTAssertEqual(decoded.type, 0x10)
        XCTAssertEqual(decoded.sequence, 0)
        XCTAssertEqual(decoded.payload, payload)
    }

    func testReplayIsRejected() throws {
        let (mobile, agent) = makeCodecs()
        let frame = try mobile.encrypt(type: 0x10, plaintext: Data([1, 2, 3]))

        _ = try agent.decrypt(frame)
        XCTAssertThrowsError(try agent.decrypt(frame)) { error in
            guard let protocolError = error as? RelayProtocolError else {
                return XCTFail("Expected RelayProtocolError.replay, got \(error)")
            }
            if case .replay = protocolError { return }
            XCTFail("Expected RelayProtocolError.replay, got \(protocolError)")
        }
    }

    func testTamperingIsRejectedWithoutConsumingSequence() throws {
        let (mobile, agent) = makeCodecs()
        let original = try mobile.encrypt(type: 0x10, plaintext: Data([1, 2, 3]))
        var tampered = original
        tampered[tampered.count - 1] ^= 0x80

        XCTAssertThrowsError(try agent.decrypt(tampered))
        XCTAssertEqual(try agent.decrypt(original).payload, Data([1, 2, 3]))
    }

    func testDifferentSessionIsRejected() throws {
        let mobile = SecureRelayFrameCodec(
            sessionID: sessionID,
            sendKey: mobileToAgentKey,
            sendNoncePrefix: mobileNoncePrefix,
            receiveKey: agentToMobileKey,
            receiveNoncePrefix: agentNoncePrefix
        )
        let otherAgent = SecureRelayFrameCodec(
            sessionID: otherSessionID,
            sendKey: agentToMobileKey,
            sendNoncePrefix: agentNoncePrefix,
            receiveKey: mobileToAgentKey,
            receiveNoncePrefix: mobileNoncePrefix
        )

        let frame = try mobile.encrypt(type: 0x10, plaintext: Data([9]))
        XCTAssertThrowsError(try otherAgent.decrypt(frame))
    }

    func testClosedCodecRejectsNewFrames() throws {
        let (mobile, agent) = makeCodecs()
        mobile.close()
        XCTAssertThrowsError(try mobile.encrypt(type: 0x10, plaintext: Data([1])))

        let frame = try agent.encrypt(type: 0x10, plaintext: Data([2]))
        agent.close()
        XCTAssertThrowsError(try agent.decrypt(frame))
    }
}
