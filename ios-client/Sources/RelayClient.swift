import Foundation

final class IOSRelayClient: NSObject, URLSessionWebSocketDelegate {
    private let workerURL: URL
    private let cloudSession: CloudSession
    private let deviceID: String
    private var agentIdentitySPKI: Data
    private let onStatus: (String) -> Void
    private let onAuthenticated: () -> Void
    private let onScreenFrame: (RelayScreenFrame) -> Void
    private let onFailure: (String) -> Void
    private var urlSession: URLSession?
    private var socket: URLSessionWebSocketTask?
    private var handshake: MobileRelayHandshake?
    private var relaySession: MobileRelaySession?
    private var receiveTask: Task<Void, Never>?
    private var closed = false

    init(
        workerURL: URL,
        cloudSession: CloudSession,
        deviceID: String,
        agentIdentitySPKI: Data,
        onStatus: @escaping (String) -> Void,
        onAuthenticated: @escaping () -> Void,
        onScreenFrame: @escaping (RelayScreenFrame) -> Void,
        onFailure: @escaping (String) -> Void
    ) throws {
        guard workerURL.scheme?.lowercased() == "https",
              workerURL.host != nil,
              workerURL.user == nil,
              workerURL.password == nil,
              UUID(uuidString: deviceID)?.uuidString.lowercased() == deviceID else {
            throw CloudAPIError.invalidServer
        }
        self.workerURL = workerURL
        self.cloudSession = cloudSession
        self.deviceID = deviceID
        self.agentIdentitySPKI = agentIdentitySPKI
        self.onStatus = onStatus
        self.onAuthenticated = onAuthenticated
        self.onScreenFrame = onScreenFrame
        self.onFailure = onFailure
        super.init()
    }

    func connect() async throws {
        guard !closed, socket == nil else { throw RelayProtocolError.invalidHandshake }
        guard let host = workerURL.host else { throw CloudAPIError.invalidServer }
        var components = URLComponents()
        components.scheme = "wss"
        components.host = host
        components.port = workerURL.port
        components.path = "/v1/devices/\(deviceID)/relay"
        guard let relayURL = components.url else { throw CloudAPIError.invalidServer }

        let state = try MobileRelayHandshake.create(accountID: cloudSession.accountId, deviceID: deviceID)
        var request = URLRequest(
            url: relayURL,
            cachePolicy: .reloadIgnoringLocalCacheData,
            timeoutInterval: 30
        )
        request.setValue("Bearer \(cloudSession.token)", forHTTPHeaderField: "Authorization")

        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 30
        let session = URLSession(configuration: configuration, delegate: self, delegateQueue: nil)
        urlSession = session
        let task = session.webSocketTask(with: request)
        socket = task
        handshake = state
        onStatus("Ouverture du relais sécurisé...")
        task.resume()
        do {
            try await task.send(URLSessionWebSocketTask.Message.data(state.hello))
        } catch {
            fail(error)
            throw error
        }
        onStatus("Relais ouvert. Vérification cryptographique...")
        receiveTask = Task { [weak self] in
            await self?.receiveLoop(task)
        }
    }

    func close() {
        guard !closed else { return }
        cleanupTransport(cancelSocket: true)
    }

    func urlSession(
        _ session: URLSession,
        webSocketTask: URLSessionWebSocketTask,
        didOpenWithProtocol protocol: String?
    ) {
        if !closed { onStatus("WebSocket connecté. Handshake sécurisé en cours...") }
    }

    func urlSession(
        _ session: URLSession,
        webSocketTask: URLSessionWebSocketTask,
        didCloseWith closeCode: URLSessionWebSocketTask.CloseCode,
        reason: Data?
    ) {
        guard !closed else { return }
        cleanupTransport(cancelSocket: false)
        onStatus("Connexion relais fermée.")
    }

    private func receiveLoop(_ task: URLSessionWebSocketTask) async {
        do {
            while !Task.isCancelled && !closed {
                let message = try await task.receive()
                switch message {
                case .data(let data):
                    try await handleBinaryMessage(data, socket: task)
                case .string:
                    throw RelayProtocolError.invalidFrame
                @unknown default:
                    throw RelayProtocolError.invalidFrame
                }
            }
        } catch {
            if !closed { fail(error) }
        }
    }

    private func handleBinaryMessage(_ frame: Data, socket: URLSessionWebSocketTask) async throws {
        guard !closed, !frame.isEmpty else { return }
        switch frame[0] {
        case 0x02:
            guard frame.count >= 62,
                  let state = handshake,
                  RelayBytesForClient.equal(frame.subdata(in: 46..<62), state.sessionID) else {
                return
            }
            guard relaySession == nil else { throw RelayProtocolError.invalidHandshake }
            let established = try state.complete(
                agentResponse: frame,
                agentIdentitySPKI: agentIdentitySPKI
            )
            handshake = nil
            relaySession = established
            let confirmation = try established.makeKeyConfirmation()
            try await socket.send(.data(confirmation))
            onStatus("Clés dérivées. Confirmation mutuelle en cours...")
        case 0x01:
            guard frame.count >= 18,
                  let established = relaySession,
                  RelayBytesForClient.equal(frame.subdata(in: 2..<18), established.sessionID) else {
                return
            }
            if !established.authenticated {
                try established.verifyAgentConfirmation(frame)
                let startCapture = try established.codec.encrypt(type: 0x10, plaintext: Data([0x01]))
                try await socket.send(.data(startCapture))
                onAuthenticated()
                onStatus("Connexion sécurisée. Demande de capture envoyée au PC...")
            } else {
                let decoded = try established.codec.decrypt(frame)
                guard decoded.type == 0x12 else {
                    throw RelayProtocolError.invalidFrame
                }
                let screenFrame = try RelayScreenFrame(payload: decoded.payload)
                onScreenFrame(screenFrame)
            }
        default:
            return
        }
    }

    private func fail(_ error: Error) {
        guard !closed else { return }
        cleanupTransport(cancelSocket: true)
        onFailure(error.localizedDescription)
    }

    private func cleanupTransport(cancelSocket: Bool) {
        closed = true
        receiveTask?.cancel()
        receiveTask = nil
        if cancelSocket {
            socket?.cancel(
                with: .policyViolation,
                reason: "Relay connection closed".data(using: .utf8)
            )
        }
        socket = nil
        handshake = nil
        relaySession?.close()
        relaySession = nil
        agentIdentitySPKI.resetBytes(in: 0..<agentIdentitySPKI.count)
        urlSession?.invalidateAndCancel()
        urlSession = nil
    }
}

private enum RelayBytesForClient {
    static func equal(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var difference: UInt8 = 0
        for index in lhs.indices { difference |= lhs[index] ^ rhs[index] }
        return difference == 0
    }
}
