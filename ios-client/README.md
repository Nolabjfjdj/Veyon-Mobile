# Veyon Mobile iOS client

Native SwiftUI iOS application. Minimum supported version: iOS 16.

## Implemented

- Native SwiftUI account screen.
- Account registration using client-side PBKDF2-HMAC-SHA-256 (600,000 iterations).
- Challenge-based login and HMAC-SHA-256 proof.
- P-256 account identity key stored in the iOS Keychain.
- Account public identity key registration using the same P-256 SPKI format as the Android and Windows implementations.
- Cloud session token stored in the iOS Keychain.
- Device listing, pairing-code creation, and logout.

## Not implemented yet

- Signed relay handshake and encrypted frame codec.
- Live relay connection.
- Device identity-key retrieval and verification.
- Screen viewing, remote input, session management, app launching, file transfer, and power controls.
- Live integration testing against a deployed Cloudflare Worker and Windows agent.

The iOS client must follow the versioned protocol in windows-agent/PROTOCOL.md byte-for-byte. The existing Veyon Master desktop and Windows Veyon service remain unchanged.

## Build

The project is generated with XcodeGen:

    brew install xcodegen
    cd ios-client
    xcodegen generate
    xcodebuild -project VeyonMobile.xcodeproj -scheme VeyonMobile -sdk iphonesimulator -configuration Debug CODE_SIGNING_ALLOWED=NO build
