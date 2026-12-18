# Veyon Mobile Android client

This is the native Android client project. It targets Android 12 (API 31) and newer and uses Android Keystore for long-lived P-256 account identity keys and ephemeral ECDH keys.

## Implemented

- Native account screen for account registration and login.
- Cloudflare API client for challenge-based authentication, account identity-key registration, device listing, pairing-code creation, device identity-key retrieval, device revocation, and logout.
- Session tokens encrypted at rest with an Android Keystore AES-GCM key.
- Android Keystore-backed P-256 identity and ephemeral ECDH keys.
- Version 1 signed relay hello and agent-response verification.
- Transcript-bound HKDF-SHA-256 key derivation.
- Session-bound AES-256-GCM frame codec with sequence and replay checks.
- OkHttp WebSocket transport to the authenticated Cloudflare device relay.
- Mobile-side verification of the agent's encrypted key confirmation.
- Unit tests for encrypted frame round trips, tampering, replay, and session isolation.

## Not implemented yet

- Live interoperability test against a deployed Cloudflare Worker and a running Windows agent.
- Remote screen viewing, mouse and keyboard input, session management, app launching, file transfer, and power controls.
- iOS client.

The app currently establishes the authenticated encrypted relay session only. It deliberately sends no remote-control commands because the application-level command protocol is not implemented and cross-platform interoperability has not yet been verified.

The Android client must match `windows-agent/PROTOCOL.md` byte-for-byte. The existing Veyon Master desktop and Windows Veyon service are not modified by this project.

## Build

Build from this directory with Gradle 8.13 and JDK 17:

```sh
gradle assembleDebug
gradle testDebugUnitTest
```
