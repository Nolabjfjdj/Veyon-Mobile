# Veyon Mobile iOS client

Native SwiftUI iOS application. Minimum supported version: iOS 16.

## Implemented

- Native SwiftUI account screen.
- Account registration using client-side PBKDF2-HMAC-SHA-256 (600,000 iterations).
- Challenge-based login and HMAC-SHA-256 proof.
- P-256 account identity key stored in the iOS Keychain.
- Account public identity key registration using the same P-256 SPKI format as the Android and Windows implementations.
- Cloud session token stored in the iOS Keychain.
- Device listing, pairing-code creation, device identity-key retrieval, and logout.
- Signed P-256 relay handshake matching the Windows and Android wire format.
- Transcript-bound HKDF-SHA-256 and mutual encrypted key confirmation.
- Session-bound AES-256-GCM frame codec with sequence and replay checks.
- Authenticated URLSession WebSocket relay client.
- Validated receiver for encrypted JPEG screen frames and SwiftUI display.

## Not implemented yet

- Windows desktop capture and screen-frame transmission (not implemented yet).
- Live end-to-end testing against a deployed Cloudflare Worker and a running Windows agent.
- Screen viewing, remote input, session management, app launching, file transfer, and power controls.
- Live integration testing against a deployed Cloudflare Worker and Windows agent.

The iOS client follows the versioned protocol in windows-agent/PROTOCOL.md. A relay connection can currently authenticate cryptographically. The iOS app can parse and display encrypted JPEG screen frames using the documented 0x12 format, but the Windows agent does not yet capture or send those frames. No remote-control application commands are implemented. The existing Veyon Master desktop and Windows Veyon service remain unchanged. The existing Veyon Master desktop and Windows Veyon service remain unchanged.

## Build

The project is generated with XcodeGen:

    brew install xcodegen
    cd ios-client
    xcodegen generate
    xcodebuild -project VeyonMobile.xcodeproj -scheme VeyonMobile -sdk iphonesimulator -configuration Debug CODE_SIGNING_ALLOWED=NO build
