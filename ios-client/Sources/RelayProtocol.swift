import CryptoKit
import Foundation
import Security

enum RelayProtocolError: LocalizedError {
    case invalidHandshake
    case invalidSignature
    case invalidKey
    case invalidFrame
    case replay
    case keyConfirmation

    var errorDescription: String? {
        switch self {
        case .invalidHandshake: return "Message de handshake invalide."
        case .invalidSignature: return "La signature du PC est invalide."
        case .invalidKey: return "Clé cryptographique invalide."
        case .invalidFrame: return "Trame chiffrée invalide."
        case .replay: return "Trame répétée ou hors séquence."
        case .keyConfirmation: return "La confirmation des clés a échoué."
        }
    }
}

private enum RelayBytes {
    static func join(_ values: Data...) -> Data {
        values.reduce(into: Data()) { $0.append($1) }
    }

    static func u16(_ value: Int) -> Data {
        Data([UInt8((value >> 8) & 0xff), UInt8(value & 0xff)])
    }

    static func readU16(_ data: Data, _ offset: Int) throws -> Int {
        guard offset >= 0, offset + 2 <= data.count else { throw RelayProtocolError.invalidHandshake }
        return (Int(data[offset]) << 8) | Int(data[offset + 1])
    }

    static func u64(_ value: UInt64) -> Data {
        var big = value.bigEndian
        return withUnsafeBytes(of: &big) { Data($0) }
    }

    static func readU64(_ data: Data, _ offset: Int) throws -> UInt64 {
        guard offset >= 0, offset + 8 <= data.count else { throw RelayProtocolError.invalidHandshake }
        return data[offset..<(offset + 8)].reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
    }

    static func constantTimeEqual(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var difference: UInt8 = 0
        for index in lhs.indices {
            difference |= lhs[index] ^ rhs[index]
        }
        return difference == 0
    }

    static func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func decodeBase64URL(_ value: String) throws -> Data {
        var text = value.replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = text.count % 4
        if remainder != 0 { text += String(repeating: "=", count: 4 - remainder) }
        guard let data = Data(base64Encoded: text) else { throw RelayProtocolError.invalidKey }
        return data
    }

    static func p256SPKI(_ point: Data) -> Data {
        Data([
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
            0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
            0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
            0x03, 0x42, 0x00
        ]) + point
    }

    static func validateP256SPKI(_ data: Data) throws {
        let prefix = Data([
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
            0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
            0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
            0x03, 0x42, 0x00, 0x04
        ])
        guard data.count == 91, data.prefix(prefix.count) == prefix else {
            throw RelayProtocolError.invalidKey
        }
        _ = try P256.Signing.PublicKey(derRepresentation: data)
    }

    static func hkdf(_ secret: Data, salt: Data, info: Data, count: Int) -> Data {
        let key = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: secret),
            salt: salt,
            info: info,
            outputByteCount: count
        )
        return key.withUnsafeBytes { Data($0) }
    }
}

final class MobileRelayHandshake {
    let hello: Data
    let sessionID: Data
    private let accountID: UInt64
    private let deviceID: String
    private let ephemeralPrivateKey: P256.KeyAgreement.PrivateKey
    private var consumed = false

    private init(
        hello: Data,
        sessionID: Data,
        accountID: UInt64,
        deviceID: String,
        ephemeralPrivateKey: P256.KeyAgreement.PrivateKey
    ) {
        self.hello = hello
        self.sessionID = sessionID
        self.accountID = accountID
        self.deviceID = deviceID
        self.ephemeralPrivateKey = ephemeralPrivateKey
    }

    static func create(accountID: Int64, deviceID: String) throws -> MobileRelayHandshake {
        guard let identityData = try SecureStore.shared.read("account-identity-v1") else {
            throw RelayProtocolError.invalidKey
        }
        let identity = try P256.Signing.PrivateKey(rawRepresentation: identityData)
        return try create(accountID: accountID, deviceID: deviceID, identity: identity)
    }

    static func create(
        accountID: Int64,
        deviceID: String,
        identity: P256.Signing.PrivateKey
    ) throws -> MobileRelayHandshake {
        guard accountID > 0,
              UUID(uuidString: deviceID)?.uuidString.lowercased() == deviceID else {
            throw RelayProtocolError.invalidHandshake
        }

        let ephemeral = P256.KeyAgreement.PrivateKey()
        let ephemeralSPKI = RelayBytes.p256SPKI(ephemeral.publicKey.x963Representation)
        guard ephemeralSPKI.count <= 512 else { throw RelayProtocolError.invalidKey }

        var sessionID = Data(count: 16)
        var nonce = Data(count: 32)
        guard sessionID.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }) == errSecSuccess,
              nonce.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }) == errSecSuccess else {
            throw RelayProtocolError.invalidHandshake
        }

        let prefix = RelayBytes.join(
            Data([0x01, 0x01]),
            RelayBytes.u64(UInt64(accountID)),
            Data(deviceID.utf8),
            sessionID,
            nonce,
            RelayBytes.u16(ephemeralSPKI.count),
            ephemeralSPKI
        )
        let domain = Data("Veyon-Mobile/relay/v1/mobile-hello".utf8)
        let signature = try identity.signature(for: RelayBytes.join(domain, prefix))
        let signatureDER = signature.derRepresentation
        guard signatureDER.count >= 8, signatureDER.count <= 128 else {
            throw RelayProtocolError.invalidSignature
        }
        let hello = RelayBytes.join(prefix, RelayBytes.u16(signatureDER.count), signatureDER)
        nonce.resetBytes(in: 0..<nonce.count)
        return MobileRelayHandshake(
            hello: hello,
            sessionID: sessionID,
            accountID: UInt64(accountID),
            deviceID: deviceID,
            ephemeralPrivateKey: ephemeral
        )
    }

    func complete(agentResponse: Data, agentIdentitySPKI: Data) throws -> MobileRelaySession {
        guard !consumed else { throw RelayProtocolError.invalidHandshake }
        consumed = true
        try RelayBytes.validateP256SPKI(agentIdentitySPKI)

        guard agentResponse.count >= 2 + 8 + 36 + 16 + 64 + 2 + 1 + 2 + 1 + 2 + 8 else {
            throw RelayProtocolError.invalidHandshake
        }
        var offset = 0
        guard agentResponse[offset] == 0x02, agentResponse[offset + 1] == 0x01 else {
            throw RelayProtocolError.invalidHandshake
        }
        offset += 2
        let receivedAccountID = try RelayBytes.readU64(agentResponse, offset)
        offset += 8
        let receivedDeviceID = String(data: agentResponse[offset..<(offset + 36)], encoding: .ascii)
        offset += 36
        let receivedSessionID = agentResponse[offset..<(offset + 16)]
        offset += 16
        let receivedMobileNonce = agentResponse[offset..<(offset + 32)]
        offset += 32
        let agentNonce = agentResponse[offset..<(offset + 32)]
        offset += 32
        _ = agentNonce

        let mobileSPKILength = try RelayBytes.readU16(agentResponse, offset)
        offset += 2
        guard mobileSPKILength > 0, mobileSPKILength <= 512,
              offset + mobileSPKILength + 2 <= agentResponse.count else {
            throw RelayProtocolError.invalidHandshake
        }
        let echoedMobileSPKI = agentResponse[offset..<(offset + mobileSPKILength)]
        offset += mobileSPKILength
        let agentSPKILength = try RelayBytes.readU16(agentResponse, offset)
        offset += 2
        guard agentSPKILength > 0, agentSPKILength <= 512,
              offset + agentSPKILength + 2 <= agentResponse.count else {
            throw RelayProtocolError.invalidHandshake
        }
        let agentEphemeralSPKI = Data(agentResponse[offset..<(offset + agentSPKILength)])
        offset += agentSPKILength
        let signaturePrefixLength = offset
        let signatureLength = try RelayBytes.readU16(agentResponse, offset)
        offset += 2
        guard signatureLength >= 8, signatureLength <= 128,
              agentResponse.count == offset + signatureLength,
              receivedAccountID == accountID,
              receivedDeviceID == deviceID,
              RelayBytes.constantTimeEqual(Data(receivedSessionID), sessionID),
              RelayBytes.constantTimeEqual(Data(receivedMobileNonce), hello.subdata(in: 62..<94)) else {
            throw RelayProtocolError.invalidHandshake
        }

        let helloSPKILength = try RelayBytes.readU16(hello, 94)
        let helloSPKI = hello.subdata(in: 96..<(96 + helloSPKILength))
        guard RelayBytes.constantTimeEqual(Data(echoedMobileSPKI), helloSPKI) else {
            throw RelayProtocolError.invalidHandshake
        }
        try RelayBytes.validateP256SPKI(helloSPKI)
        try RelayBytes.validateP256SPKI(agentEphemeralSPKI)

        let agentIdentity = try P256.Signing.PublicKey(derRepresentation: agentIdentitySPKI)
        let signature = try P256.Signing.ECDSASignature(derRepresentation: agentResponse.subdata(in: offset..<agentResponse.count))
        let signed = RelayBytes.join(
            Data("Veyon-Mobile/relay/v1/agent-response".utf8),
            hello,
            Data(agentResponse.prefix(signaturePrefixLength))
        )
        guard agentIdentity.isValidSignature(signature, for: signed) else {
            throw RelayProtocolError.invalidSignature
        }

        let agentEphemeral = try P256.KeyAgreement.PublicKey(derRepresentation: agentEphemeralSPKI)
        let sharedSecret = try ephemeralPrivateKey.sharedSecretFromKeyAgreement(with: agentEphemeral)
        var secretBytes = sharedSecret.withUnsafeBytes { Data($0) }
        let transcript = RelayBytes.join(hello, agentResponse)
        let transcriptHash = Data(SHA256.hash(data: transcript))
        let material = RelayBytes.hkdf(
            secretBytes,
            salt: transcriptHash,
            info: Data("Veyon-Mobile/relay/v1 key schedule".utf8),
            count: 72
        )
        secretBytes.resetBytes(in: 0..<secretBytes.count)

        let codec = SecureRelayFrameCodec(
            sessionID: sessionID,
            sendKey: material.subdata(in: 0..<32),
            sendNoncePrefix: material.subdata(in: 32..<36),
            receiveKey: material.subdata(in: 36..<68),
            receiveNoncePrefix: material.subdata(in: 68..<72)
        )
        return MobileRelaySession(codec: codec, transcriptHash: transcriptHash, sessionID: sessionID)
    }
}

final class MobileRelaySession {
    let codec: SecureRelayFrameCodec
    let transcriptHash: Data
    let sessionID: Data
    private(set) var authenticated = false

    init(codec: SecureRelayFrameCodec, transcriptHash: Data, sessionID: Data) {
        self.codec = codec
        self.transcriptHash = transcriptHash
        self.sessionID = sessionID
    }

    func makeKeyConfirmation() throws -> Data {
        try codec.encrypt(type: 0x03, plaintext: Data([0x01]) + transcriptHash)
    }

    func verifyAgentConfirmation(_ frame: Data) throws {
        let decoded = try codec.decrypt(frame)
        guard decoded.type == 0x03, decoded.payload.count == 33,
              decoded.payload.first == 0x02,
              RelayBytes.constantTimeEqual(decoded.payload.dropFirst().data, transcriptHash) else {
            throw RelayProtocolError.keyConfirmation
        }
        authenticated = true
    }

    func close() {
        codec.close()
    }
}

private extension Data.SubSequence {
    var data: Data { Data(self) }
}

struct RelayDecryptedFrame {
    let type: UInt8
    let sequence: UInt64
    let payload: Data
}

final class SecureRelayFrameCodec {
    private let sessionID: Data
    private var sendKey: Data
    private var sendPrefix: Data
    private var receiveKey: Data
    private var receivePrefix: Data
    private var sendSequence: UInt64 = 0
    private var receiveSequence: UInt64 = 0
    private var closed = false

    init(sessionID: Data, sendKey: Data, sendNoncePrefix: Data, receiveKey: Data, receiveNoncePrefix: Data) {
        self.sessionID = sessionID
        self.sendKey = sendKey
        self.sendPrefix = sendNoncePrefix
        self.receiveKey = receiveKey
        self.receivePrefix = receiveNoncePrefix
        precondition(sessionID.count == 16 && sendKey.count == 32 && receiveKey.count == 32)
        precondition(sendNoncePrefix.count == 4 && receiveNoncePrefix.count == 4)
    }

    func encrypt(type: UInt8, plaintext: Data) throws -> Data {
        guard !closed, type != 0, plaintext.count <= 262102, sendSequence < UInt64.max else {
            throw RelayProtocolError.invalidFrame
        }
        let header = RelayBytes.join(Data([0x01, type]), sessionID, RelayBytes.u64(sendSequence))
        let nonceData = sendPrefix + RelayBytes.u64(sendSequence)
        let nonce = try AES.GCM.Nonce(data: nonceData)
        let sealed = try AES.GCM.seal(
            plaintext,
            using: SymmetricKey(data: sendKey),
            nonce: nonce,
            authenticating: sessionID + Data(header)
        )
        sendSequence += 1
        return header + sealed.ciphertext + sealed.tag
    }

    func decrypt(_ frame: Data) throws -> RelayDecryptedFrame {
        guard !closed, frame.count >= 42, frame.count <= 262144,
              frame[0] == 0x01, frame[1] != 0,
              RelayBytes.constantTimeEqual(frame.subdata(in: 2..<18), sessionID) else {
            throw RelayProtocolError.invalidFrame
        }
        let sequence = try RelayBytes.readU64(frame, 18)
        guard sequence == receiveSequence, receiveSequence < UInt64.max else {
            throw RelayProtocolError.replay
        }
        let header = frame.prefix(26)
        let nonceData = receivePrefix + RelayBytes.u64(sequence)
        let nonce = try AES.GCM.Nonce(data: nonceData)
        let sealed = try AES.GCM.SealedBox(
            nonce: nonce,
            ciphertext: frame.subdata(in: 26..<(frame.count - 16)),
            tag: Data(frame.suffix(16))
        )
        let plaintext = try AES.GCM.open(
            sealed,
            using: SymmetricKey(data: receiveKey),
            authenticating: sessionID + header
        )
        receiveSequence += 1
        return RelayDecryptedFrame(type: frame[1], sequence: sequence, payload: plaintext)
    }

    func close() {
        guard !closed else { return }
        sendKey.resetBytes(in: 0..<sendKey.count)
        sendPrefix.resetBytes(in: 0..<sendPrefix.count)
        receiveKey.resetBytes(in: 0..<receiveKey.count)
        receivePrefix.resetBytes(in: 0..<receivePrefix.count)
        closed = true
    }
}
