# Veyon-Mobile Windows Agent

This is a separate Windows service. It does not replace, patch, or reconfigure Veyon, Veyon Master, the Veyon Windows service, or the VNC server.

## Current scope

- Enrolls a Windows PC using a one-time eight-digit pairing code.
- Stores the device token and a persistent P-256 identity private key protected with Windows DPAPI using machine scope.
- Registers the agent public identity key and retrieves and pins the owner's account public identity key.
- Restricts the configuration directory to SYSTEM and local Administrators with Windows ACLs.
- Runs as a Windows service, sends an authenticated heartbeat every 15 minutes, and opens an outbound-only TLS WebSocket to the Cloudflare relay.
- Performs the signed P-256 relay handshake and encrypted key confirmation with mobile clients.
- Maintains up to four independent encrypted relay sessions.
- Launches a separate capture process in the active interactive console session using the session user's Windows token.
- Connects the helper to the service through an inherited anonymous pipe, without opening a listening port.
- Starts and stops per-mobile screen streams through encrypted relay control messages and sends validated JPEG frames.
- Does not listen on an inbound TCP port.
- Does not send Windows account credentials.

## Build

Build on Windows with .NET 10 SDK:

```powershell
dotnet publish .\windows-agent\VeyonMobileAgent.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true
```

GitHub Actions builds this project on Windows, runs the cryptographic protocol self-test, and publishes a downloadable workflow artifact.

## Protocol self-test

Run:

```powershell
.\VeyonMobileAgent.exe protocol-self-test
```

The self-test covers persistent DPAPI identity storage, P-256 signatures and ECDH, transcript-bound HKDF-SHA-256, AES-256-GCM frame encryption, replay and tamper rejection, a shared iOS/Windows frame vector, and screen-frame payload validation. CI verifies compilation and these deterministic tests. It does not replace a real Windows desktop-session test.

## Interactive desktop capture prototype

The `desktop-host` command must be launched inside the logged-in interactive Windows user session:

```powershell
.\VeyonMobileAgent.exe desktop-host > screen-frames.bin
```

It writes a binary stream to standard output. Each record consists of a 4-byte unsigned big-endian payload length followed by a screen-frame payload. The payload contains 2-byte big-endian width, 2-byte big-endian height, and JPEG bytes. Capture is limited to 1280x720 before adaptive downscaling and JPEG quality reduction so each encrypted frame can fit the current relay frame limit. Press Ctrl+C to stop.

The service launches this helper automatically when an authenticated iOS client requests screen capture. It uses the active console session token and the interactive desktop "winsta0\\default"; it does not attempt to capture the secure logon desktop. The helper output is passed to the service through an inherited anonymous pipe and is encrypted per mobile session before being sent over the outbound WebSocket. The standalone command remains useful for local diagnostics only.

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

The Cloudflare relay forwards opaque encrypted frames. The mobile and Windows implementations perform a signed handshake and derive session keys before exchanging encrypted frames. Screen streaming is implemented as an initial prototype but has not yet been tested on a real Windows desktop with a deployed Worker and iPhone. Remote mouse and keyboard input, session management, app launching, file transfer, and power controls are not implemented.

Do not install this on the test PC yet. The Cloudflare Worker is not deployed, and live session behavior has not been verified on the target Windows PC.
