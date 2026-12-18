# Veyon-Mobile Windows Agent

This is a separate Windows service. It does not replace, patch, or reconfigure Veyon, Veyon Master, the Veyon Windows service, or the VNC server.

## Current scope

- Enrolls a Windows PC using a one-time eight-digit pairing code.
- Stores the device token and a persistent P-256 identity private key protected with Windows DPAPI using machine scope.
- Registers only the identity public key with the authenticated Cloudflare API, retrying safely if the network is unavailable.
- Retrieves and pins the owner's account public identity key when it becomes available; it refuses to silently accept a changed key.
- Restricts the configuration directory to SYSTEM and local Administrators with Windows ACLs.
- Runs as a Windows service.
- Sends an authenticated heartbeat every 15 minutes.
- Opens an outbound-only TLS WebSocket to the Cloudflare relay and reconnects with backoff.
- Does not listen on an inbound TCP port.
- Does not send Windows account credentials.

## Build

Build on Windows with .NET 10 SDK:

```powershell
dotnet publish .\windows-agent\VeyonMobileAgent.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true
```

GitHub Actions builds this project on Windows, runs the cryptographic self-test, and publishes a downloadable workflow artifact.

## Cryptographic protocol self-test

Run the built executable with:

```powershell
.\\VeyonMobileAgent.exe protocol-self-test
```

This test exercises DPAPI-protected persistent agent identity creation and reload, P-256 signing-key consistency, P-256 ECDH, HKDF-SHA-256, AES-256-GCM in both directions, tamper detection, and replay rejection. It does not test the not-yet-implemented authenticated handshake or mobile interoperability.

The frame codec and protocol design are documented in [PROTOCOL.md](PROTOCOL.md). The encrypted frame codec is not connected to the relay yet.

## Pairing and installation

Create a pairing code in the authenticated Veyon-Mobile client. On the Windows PC, open an elevated PowerShell terminal and run:

```powershell
.\VeyonMobileAgent.exe enroll --server https://YOUR-WORKER.workers.dev --code 12345678 --name "Salle 01"
.\VeyonMobileAgent.exe install
```

Replace the example server with the real HTTPS Worker origin. The backend has not been deployed yet, so there is currently no real Worker URL to use.

To remove the service:

```powershell
.\VeyonMobileAgent.exe uninstall
```

Enrollment must be performed from an elevated terminal so the configuration can be written under ProgramData with restricted ACLs. The service runs under LocalSystem by default.

## Security and limitations

The token is protected by DPAPI machine scope and the configuration file is ACL-restricted to SYSTEM and Administrators. A local administrator can still access machine-protected data; this is a Windows machine credential, not protection against a compromised administrator.

The repository now contains an AES-256-GCM encrypted-frame codec, a local cryptographic self-test, and DPAPI-protected persistent agent identity-key storage. The authenticated identity handshake, mobile implementation, and encrypted relay integration are not implemented. Public identity-key registration and lookup APIs are implemented, and the Windows agent now registers its own key and retrieves the owner's public key. Therefore this agent deliberately does not process remote-control commands or send screen, keyboard, mouse, or Windows account data. If a binary relay message arrives, it closes the connection with a policy-violation status. The cryptographic frame codec is not active in the relay connection.

Do not install this on the test PC yet. The Cloudflare Worker is not deployed, and the complete protocol and integration tests are not finished.
