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

    func testWindowsCompatibleKnownFrameVector() throws {
        let codec = SecureRelayFrameCodec(
            sessionID: sessionID,
            sendKey: mobileToAgentKey,
            sendNoncePrefix: mobileNoncePrefix,
            receiveKey: agentToMobileKey,
            receiveNoncePrefix: agentNoncePrefix
        )
        let expected = try XCTUnwrap(Data(
            hexString: "0110000102030405060708090a0b0c0d0e0f00000000000000001ac8e63fadcdf8b72a63071dc7e8efd78a2bb4d61ff75ec574514eebad8619b96d7a7ef34555f5"
        ))
        let actual = try codec.encrypt(
            type: 0x10,
            plaintext: Data("Veyon Mobile relay test".utf8)
        )
        XCTAssertEqual(actual, expected)

        let receiver = SecureRelayFrameCodec(
            sessionID: sessionID,
            sendKey: agentToMobileKey,
            sendNoncePrefix: agentNoncePrefix,
            receiveKey: mobileToAgentKey,
            receiveNoncePrefix: mobileNoncePrefix
        )
        let decoded = try receiver.decrypt(expected)
        XCTAssertEqual(decoded.type, 0x10)
        XCTAssertEqual(decoded.sequence, 0)
        XCTAssertEqual(decoded.payload, Data("Veyon Mobile relay test".utf8))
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

private extension Data {
    init?(hexString: String) {
        guard hexString.count.isMultiple(of: 2) else { return nil }
        var result = Data()
        var index = hexString.startIndex
        while index < hexString.endIndex {
            let next = hexString.index(index, offsetBy: 2)
            guard let byte = UInt8(hexString[index..<next], radix: 16) else { return nil }
            result.append(byte)
            index = next
        }
        self = result
    }
}
