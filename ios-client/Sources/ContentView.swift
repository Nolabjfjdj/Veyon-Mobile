import SwiftUI
import UIKit

struct ContentView: View {
    @State private var server = ""
    @State private var username = ""
    @State private var password = ""
    @State private var cloudSession: CloudSession?
    @State private var devices: [CloudDevice] = []
    @State private var pairingCode: PairingCode?
    @State private var relayClient: IOSRelayClient?
    @State private var screenFrame: RelayScreenFrame?
    @State private var status = "Entre l'adresse HTTPS du Worker Cloudflare pour commencer."
    @State private var busy = false

    var body: some View {
        NavigationStack {
            Form {
                Section("Serveur") {
                    TextField("URL HTTPS du Worker Cloudflare", text: $server)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                        .autocorrectionDisabled()
                }

                Section("Compte") {
                    TextField("Nom de compte", text: $username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    SecureField("Mot de passe", text: $password)
                    HStack {
                        Button("Créer un compte") {
                            run { api in
                                try await api.register(username: username, password: password)
                                password = ""
                                status = "Compte créé. Connecte-toi maintenant."
                            }
                        }
                        .disabled(busy || cloudSession != nil)
                        Button("Se connecter") {
                            run { api in
                                let loggedIn = try await api.login(username: username, password: password)
                                password = ""
                                cloudSession = loggedIn
                                try saveSession(loggedIn)
                                devices = try await api.listDevices(loggedIn)
                                status = "Connecté en tant que \(loggedIn.username)."
                            }
                        }
                        .disabled(busy || cloudSession != nil)
                    }
                }

                if let cloudSession {
                    Section("Session") {
                        Text("Connecté : \(cloudSession.username)")
                        Button("Actualiser les PC") {
                            run { api in
                                devices = try await api.listDevices(cloudSession)
                                status = "Liste des PC actualisée."
                            }
                        }
                        Button("Créer un code d'association") {
                            run { api in
                                pairingCode = try await api.createPairingCode(cloudSession)
                                status = "Code d'association créé."
                            }
                        }
                        if let pairingCode {
                            Text(pairingCode.code)
                                .font(.system(size: 28, weight: .bold, design: .monospaced))
                            Text("Valable \(pairingCode.expiresInSeconds / 60) minute(s).")
                                .foregroundStyle(.secondary)
                        }
                        if relayClient != nil {
                            Button("Fermer la connexion au PC", role: .destructive) {
                                relayClient?.close()
                                relayClient = nil
                                screenFrame = nil
                                status = "Connexion relais fermée."
                            }
                        }
                        Button("Se déconnecter", role: .destructive) {
                            run { api in
                                relayClient?.close()
                                relayClient = nil
                                screenFrame = nil
                                try await api.logout(cloudSession)
                                self.cloudSession = nil
                                devices = []
                                pairingCode = nil
                                try SecureStore.shared.delete("cloud-session-v1")
                                status = "Déconnecté."
                            }
                        }
                    }

                    if relayClient != nil {
                        Section("Écran du PC") {
                            if let screenFrame, let image = UIImage(data: screenFrame.jpegData) {
                                Image(uiImage: image)
                                    .resizable()
                                    .scaledToFit()
                                    .frame(maxWidth: .infinity)
                                Text("\(screenFrame.width) × \(screenFrame.height)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            } else {
                                Text("En attente d'une image sécurisée envoyée par l'agent Windows.")
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }

                    Section("Ordinateurs associés") {
                        if devices.isEmpty {
                            Text("Aucun PC associé.").foregroundStyle(.secondary)
                        } else {
                            ForEach(devices) { device in
                                VStack(alignment: .leading, spacing: 6) {
                                    Text(device.name).font(.headline)
                                    Text(device.id)
                                        .font(.caption.monospaced())
                                        .foregroundStyle(.secondary)
                                    Text(device.lastSeenAt.map { "Dernière activité : \($0)" } ?? "Jamais connecté")
                                        .font(.caption)
                                    Button("Établir une connexion sécurisée") {
                                        run { api in
                                            guard let workerURL = URL(string: server) else {
                                                throw CloudAPIError.invalidServer
                                            }
                                            let identityKey = try await api.getDeviceIdentityKey(
                                                cloudSession,
                                                deviceId: device.id
                                            )
                                            let client = try IOSRelayClient(
                                                workerURL: workerURL,
                                                cloudSession: cloudSession,
                                                deviceID: device.id,
                                                agentIdentitySPKI: identityKey,
                                                onStatus: { message in
                                                    Task { @MainActor in status = message }
                                                },
                                                onAuthenticated: {
                                                    Task { @MainActor in
                                                        status = "Relais sécurisé authentifié."
                                                    }
                                                },
                                                onScreenFrame: { frame in
                                                    Task { @MainActor in screenFrame = frame }
                                                },
                                                onFailure: { message in
                                                    Task { @MainActor in
                                                        status = "Échec du relais : \(message)"
                                                        relayClient = nil
                                                        screenFrame = nil
                                                    }
                                                }
                                            )
                                            relayClient = client
                                            screenFrame = nil
                                            try await client.connect()
                                        }
                                    }
                                    .disabled(busy || relayClient != nil)
                                }
                                .padding(.vertical, 4)
                            }
                        }
                    }
                }

                Section("État") {
                    if busy { ProgressView() }
                    Text(status).font(.footnote).textSelection(.enabled)
                }
            }
            .navigationTitle("Veyon Mobile")
            .task { restoreSession() }
        }
    }

    private func run(_ operation: @escaping (CloudAPI) async throws -> Void) {
        guard !busy else { return }
        busy = true
        status = "Opération en cours..."
        Task {
            defer { busy = false }
            do {
                let api = try CloudAPI(server: server)
                try await operation(api)
            } catch {
                status = error.localizedDescription
            }
        }
    }

    private func saveSession(_ session: CloudSession) throws {
        try SecureStore.shared.write(JSONEncoder().encode(session), account: "cloud-session-v1")
    }

    private func restoreSession() {
        guard let data = try? SecureStore.shared.read("cloud-session-v1"),
              let saved = try? JSONDecoder().decode(CloudSession.self, from: data),
              saved.expiresAt > Int64(Date().timeIntervalSince1970) else { return }
        cloudSession = saved
        status = "Session enregistrée pour \(saved.username). Renseigne l'URL du Worker."
    }
}
