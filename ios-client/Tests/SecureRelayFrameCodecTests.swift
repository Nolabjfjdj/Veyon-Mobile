import CryptoKit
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

    func testSignedHandshakeAndMutualKeyConfirmation() throws {
        let accountID: Int64 = 42
        let deviceID = "a18d50ca-6b62-4d3e-9e3b-0c3f56a2f6d1"
        let accountIdentity = P256.Signing.PrivateKey()
        let agentIdentity = P256.Signing.PrivateKey()
        let mobile = try MobileRelayHandshake.create(
            accountID: accountID,
            deviceID: deviceID,
            identity: accountIdentity
        )

        let hello = mobile.hello
        XCTAssertEqual(hello[0], 0x01)
        XCTAssertEqual(hello[1], 0x01)
        XCTAssertEqual(readUInt64(hello, 2), UInt64(accountID))
        XCTAssertEqual(String(data: hello[10..<46], encoding: .ascii), deviceID)

        let mobileNonce = Data(hello[62..<94])
        let mobileSPKILength = Int(hello[94]) << 8 | Int(hello[95])
        let mobileSPKI = Data(hello[96..<(96 + mobileSPKILength)])
        let mobileSignatureLengthOffset = 96 + mobileSPKILength
        let mobileSignatureLength = Int(hello[mobileSignatureLengthOffset]) << 8 |
            Int(hello[mobileSignatureLengthOffset + 1])
        let mobileSignature = try P256.Signing.ECDSASignature(
            derRepresentation: Data(hello.suffix(mobileSignatureLength))
        )
        let mobileSigned = Data("Veyon-Mobile/relay/v1/mobile-hello".utf8) +
            hello.prefix(mobileSignatureLengthOffset)
        XCTAssertTrue(accountIdentity.publicKey.isValidSignature(mobileSignature, for: mobileSigned))

        let mobileEphemeral = try P256.KeyAgreement.PublicKey(derRepresentation: mobileSPKI)
        let agentEphemeral = P256.KeyAgreement.PrivateKey()
        let agentNonce = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
        let agentSPKI = p256SPKI(agentEphemeral.publicKey.x963Representation)
        let agentIdentitySPKI = p256SPKI(agentIdentity.publicKey.x963Representation)

        var responsePrefix = Data([0x02, 0x01])
        responsePrefix.append(uint64Bytes(UInt64(accountID)))
        responsePrefix.append(Data(deviceID.utf8))
        responsePrefix.append(mobile.sessionID)
        responsePrefix.append(mobileNonce)
        responsePrefix.append(agentNonce)
        responsePrefix.append(uint16Bytes(mobileSPKI.count))
        responsePrefix.append(mobileSPKI)
        responsePrefix.append(uint16Bytes(agentSPKI.count))
        responsePrefix.append(agentSPKI)

        let agentSigned = Data("Veyon-Mobile/relay/v1/agent-response".utf8) +
            hello + responsePrefix
        let agentSignature = try agentIdentity.signature(for: agentSigned).derRepresentation
        let response = responsePrefix + uint16Bytes(agentSignature.count) + agentSignature

        let established = try mobile.complete(
            agentResponse: response,
            agentIdentitySPKI: agentIdentitySPKI
        )
        let sharedSecret = try agentEphemeral.sharedSecretFromKeyAgreement(with: mobileEphemeral)
        let secretBytes = sharedSecret.withUnsafeBytes { Data($0) }
        let transcriptHash = Data(SHA256.hash(data: hello + response))
        let material = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: secretBytes),
            salt: transcriptHash,
            info: Data("Veyon-Mobile/relay/v1 key schedule".utf8),
            outputByteCount: 72
        )
        let agentMaterial = material.withUnsafeBytes { Data($0) }
        let agentCodec = SecureRelayFrameCodec(
            sessionID: mobile.sessionID,
            sendKey: agentMaterial.subdata(in: 36..<68),
            sendNoncePrefix: agentMaterial.subdata(in: 68..<72),
            receiveKey: agentMaterial.subdata(in: 0..<32),
            receiveNoncePrefix: agentMaterial.subdata(in: 32..<36)
        )

        let mobileConfirmation = try established.makeKeyConfirmation()
        let decodedMobileConfirmation = try agentCodec.decrypt(mobileConfirmation)
        XCTAssertEqual(decodedMobileConfirmation.type, 0x03)
        XCTAssertEqual(decodedMobileConfirmation.payload.first, 0x01)
        XCTAssertEqual(Data(decodedMobileConfirmation.payload.dropFirst()), transcriptHash)

        let agentConfirmation = try agentCodec.encrypt(
            type: 0x03,
            plaintext: Data([0x02]) + transcriptHash
        )
        try established.verifyAgentConfirmation(agentConfirmation)
        XCTAssertTrue(established.authenticated)

        established.close()
        agentCodec.close()
    }

    func testScreenFramePayloadIsValidated() throws {
        let jpeg = Data([0xff, 0xd8, 0x01, 0x02, 0xff, 0xd9])
        let payload = Data([0x07, 0x80, 0x04, 0x38]) + jpeg
        let frame = try RelayScreenFrame(payload: payload)
        XCTAssertEqual(frame.width, 1920)
        XCTAssertEqual(frame.height, 1080)
        XCTAssertEqual(frame.jpegData, jpeg)
    }

    func testScreenFrameRejectsInvalidDimensions() {
        let payload = Data([0xff, 0xff, 0xff, 0xff, 0xff, 0xd8, 0xff, 0xd9])
        XCTAssertThrowsError(try RelayScreenFrame(payload: payload))
    }

    func testScreenFrameRejectsInvalidJPEGMarkers() {
        let payload = Data([0x00, 0x10, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00])
        XCTAssertThrowsError(try RelayScreenFrame(payload: payload))
    }

    private func readUInt64(_ data: Data, _ offset: Int) -> UInt64 {
        data[offset..<(offset + 8)].reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
    }

    private func uint16Bytes(_ value: Int) -> Data {
        Data([UInt8((value >> 8) & 0xff), UInt8(value & 0xff)])
    }

    private func uint64Bytes(_ value: UInt64) -> Data {
        var big = value.bigEndian
        return Swift.withUnsafeBytes(of: &big) { Data($0) }
    }

    private func p256SPKI(_ point: Data) -> Data {
        Data([
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
            0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
            0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
            0x03, 0x42, 0x00
        ]) + point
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
