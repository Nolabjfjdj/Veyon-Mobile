import CommonCrypto
import CryptoKit
import Foundation
import Security

struct CloudSession: Codable {
    let token: String
    let accountId: Int64
    let username: String
    let expiresAt: Int64
}

struct CloudDevice: Decodable, Identifiable {
    let id: String
    let name: String
    let createdAt: Int64
    let lastSeenAt: Int64?

    enum CodingKeys: String, CodingKey {
        case id
        case name
        case createdAt = "created_at"
        case lastSeenAt = "last_seen_at"
    }
}

struct PairingCode {
    let code: String
    let expiresInSeconds: Int64
}

enum CloudAPIError: LocalizedError {
    case invalidServer
    case invalidResponse
    case server(status: Int, code: String)
    case invalidCredentials

    var errorDescription: String? {
        switch self {
        case .invalidServer:
            return "L'adresse du serveur doit être une URL HTTPS valide."
        case .invalidResponse:
            return "Réponse invalide du serveur."
        case let .server(status, code):
            return "Erreur serveur (HTTP \(status) : \(code))."
        case .invalidCredentials:
            return "Identifiants invalides."
        }
    }
}

final class CloudAPI {
    private let baseURL: URL
    private let session = URLSession(configuration: .ephemeral)

    init(server: String) throws {
        guard let url = URL(string: server.trimmingCharacters(in: .whitespacesAndNewlines)),
              url.scheme?.lowercased() == "https",
              url.host != nil,
              url.user == nil,
              url.password == nil else {
            throw CloudAPIError.invalidServer
        }
        baseURL = url
    }

    func register(username: String, password: String) async throws {
        try Self.validateUsername(username)
        var salt = Self.randomBytes(count: 16)
        var passwordBytes = Data(password.utf8)
        defer {
            salt.resetBytes(in: 0..<salt.count)
            passwordBytes.resetBytes(in: 0..<passwordBytes.count)
        }
        let verifier = try Self.pbkdf2(password: passwordBytes, salt: salt)
        let body: [String: Any] = [
            "username": username.lowercased(),
            "salt": Self.base64URL(salt),
            "verifier": Self.base64URL(verifier)
        ]
        _ = try await request(path: "/v1/accounts/register", method: "POST", body: body)
    }

    func login(username: String, password: String) async throws -> CloudSession {
        try Self.validateUsername(username)
        let challenge = try await request(
            path: "/v1/sessions/challenge",
            method: "POST",
            body: ["username": username.lowercased()]
        )
        guard let challengeId = challenge["challengeId"] as? String,
              let challengeText = challenge["challenge"] as? String,
              let saltText = challenge["salt"] as? String,
              let challengeBytes = Self.decodeBase64URL(challengeText),
              let salt = Self.decodeBase64URL(saltText),
              challengeBytes.count == 32,
              salt.count == 16 else {
            throw CloudAPIError.invalidResponse
        }

        var passwordBytes = Data(password.utf8)
        defer { passwordBytes.resetBytes(in: 0..<passwordBytes.count) }
        let verifier = try Self.pbkdf2(password: passwordBytes, salt: salt)
        let proof = HMAC<SHA256>.authenticationCode(for: challengeBytes, using: SymmetricKey(data: verifier))
        let response = try await request(
            path: "/v1/sessions",
            method: "POST",
            body: [
                "challengeId": challengeId,
                "proof": Self.base64URL(Data(proof))
            ]
        )

        guard let token = response["token"] as? String,
              let expiresAt = response["expiresAt"] as? Int64,
              let account = response["account"] as? [String: Any],
              let accountId = account["id"] as? Int64,
              let accountName = account["username"] as? String,
              !token.isEmpty,
              accountId > 0 else {
            throw CloudAPIError.invalidResponse
        }

        let cloudSession = CloudSession(token: token, accountId: accountId, username: accountName, expiresAt: expiresAt)
        do {
            try await registerIdentityKey(token: token)
        } catch {
            _ = try? await request(path: "/v1/sessions/current", method: "DELETE", token: token)
            throw error
        }
        return cloudSession
    }

    func listDevices(_ cloudSession: CloudSession) async throws -> [CloudDevice] {
        let response = try await request(path: "/v1/devices", method: "GET", token: cloudSession.token)
        guard let devices = response["devices"] as? [[String: Any]] else {
            throw CloudAPIError.invalidResponse
        }
        let data = try JSONSerialization.data(withJSONObject: devices)
        return try JSONDecoder().decode([CloudDevice].self, from: data)
    }

    func createPairingCode(_ cloudSession: CloudSession) async throws -> PairingCode {
        let response = try await request(path: "/v1/pairings", method: "POST", token: cloudSession.token)
        guard let code = response["code"] as? String,
              let expires = response["expiresInSeconds"] as? Int64 else {
            throw CloudAPIError.invalidResponse
        }
        return PairingCode(code: code, expiresInSeconds: expires)
    }

    func getDeviceIdentityKey(_ cloudSession: CloudSession, deviceId: String) async throws -> Data {
        guard UUID(uuidString: deviceId)?.uuidString.lowercased() == deviceId else {
            throw CloudAPIError.invalidResponse
        }
        let response = try await request(
            path: "/v1/devices/\(deviceId)/identity-key",
            method: "GET",
            token: cloudSession.token
        )
        guard response["algorithm"] as? String == "ECDSA-P256-SHA256",
              let encoded = response["publicKey"] as? String else {
            throw CloudAPIError.invalidResponse
        }
        guard let key = Self.decodeBase64URL(encoded), key.count == 91 else {
            throw CloudAPIError.invalidResponse
        }
        return key
    }

    func revokeDevice(_ cloudSession: CloudSession, deviceId: String) async throws {
        guard UUID(uuidString: deviceId)?.uuidString.lowercased() == deviceId else {
            throw CloudAPIError.invalidResponse
        }
        _ = try await request(path: "/v1/devices/\(deviceId)", method: "DELETE", token: cloudSession.token)
    }

    func logout(_ cloudSession: CloudSession) async throws {
        _ = try await request(path: "/v1/sessions/current", method: "DELETE", token: cloudSession.token)
    }

    private func registerIdentityKey(token: String) async throws {
        let key = try Self.accountIdentityKey()
        let publicKey = Self.spkiP256(key.publicKey.x963Representation)
        _ = try await request(
            path: "/v1/accounts/identity-key",
            method: "PUT",
            token: token,
            body: ["publicKey": Self.base64URL(publicKey)]
        )
    }

    private func request(
        path: String,
        method: String,
        token: String? = nil,
        body: [String: Any]? = nil
    ) async throws -> [String: Any] {
        guard let url = URL(string: path, relativeTo: baseURL)?.absoluteURL else {
            throw CloudAPIError.invalidServer
        }
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.timeoutInterval = 15
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let token {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        if let body {
            request.setValue("application/json; charset=utf-8", forHTTPHeaderField: "Content-Type")
            request.httpBody = try JSONSerialization.data(withJSONObject: body)
        }

        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw CloudAPIError.invalidResponse }
        let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        guard (200...299).contains(http.statusCode) else {
            throw CloudAPIError.server(status: http.statusCode, code: json["error"] as? String ?? "request_failed")
        }
        return json
    }

    private static func accountIdentityKey() throws -> P256.Signing.PrivateKey {
        if let stored = try SecureStore.shared.read("account-identity-v1") {
            return try P256.Signing.PrivateKey(rawRepresentation: stored)
        }
        let key = P256.Signing.PrivateKey()
        try SecureStore.shared.write(key.rawRepresentation, account: "account-identity-v1")
        return key
    }

    private static func spkiP256(_ x963: Data) -> Data {
        Data([
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
            0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
            0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
            0x03, 0x42, 0x00
        ]) + x963
    }

    private static func validateUsername(_ username: String) throws {
        guard username.range(of: "^[A-Za-z0-9_]{3,32}$", options: .regularExpression) != nil else {
            throw CloudAPIError.invalidCredentials
        }
    }

    private static func pbkdf2(password: Data, salt: Data) throws -> Data {
        var derived = Data(count: 32)
        let status = derived.withUnsafeMutableBytes { derivedBytes in
            password.withUnsafeBytes { passwordBytes in
                salt.withUnsafeBytes { saltBytes in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        passwordBytes.bindMemory(to: Int8.self).baseAddress,
                        password.count,
                        saltBytes.bindMemory(to: UInt8.self).baseAddress,
                        salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        600_000,
                        derivedBytes.bindMemory(to: UInt8.self).baseAddress,
                        32
                    )
                }
            }
        }
        guard status == kCCSuccess else { throw CloudAPIError.invalidResponse }
        return derived
    }

    private static func randomBytes(count: Int) -> Data {
        var bytes = Data(count: count)
        let status = bytes.withUnsafeMutableBytes {
            SecRandomCopyBytes(kSecRandomDefault, count, $0.baseAddress!)
        }
        guard status == errSecSuccess else { return Data(repeating: 0, count: count) }
        return bytes
    }

    private static func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private static func decodeBase64URL(_ value: String) -> Data? {
        var text = value.replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = text.count % 4
        if remainder != 0 { text += String(repeating: "=", count: 4 - remainder) }
        return Data(base64Encoded: text)
    }
}
