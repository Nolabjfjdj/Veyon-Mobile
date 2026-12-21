# Veyon Mobile iOS client

Native SwiftUI iOS application. Minimum supported version: iOS 16.

## Implemented

- Native SwiftUI account registration and login.
- Client-side PBKDF2-HMAC-SHA-256 and challenge-based HMAC-SHA-256 login proof.
- P-256 account identity key stored in the iOS Keychain.
- Cloud session token stored in the iOS Keychain.
- Device listing, pairing-code creation, device identity-key retrieval, and logout.
- Signed P-256 relay handshake matching the Windows wire format.
- Transcript-bound HKDF-SHA-256 and mutual encrypted key confirmation.
- Session-bound AES-256-GCM frame codec with sequence and replay checks.
- Authenticated URLSession WebSocket relay client.
- Requests screen capture after secure key confirmation.
- Validates and displays encrypted JPEG screen frames received from the Windows agent.

## Not implemented or not yet verified

- Live end-to-end testing against a deployed Cloudflare Worker and a real Windows PC.
- Remote mouse and keyboard input.
- Windows session management, app launching, file transfer, and power controls.
- Fragmentation for large screen frames.

The Windows agent launches its capture helper in the active interactive console session and forwards frames over the encrypted relay. CI verifies compilation and protocol unit tests, but it does not prove that a real Windows desktop can be captured and viewed on an iPhone. The existing Veyon Master desktop and Windows Veyon service remain unchanged.

## Build

The project is generated with XcodeGen:

    brew install xcodegen
    cd ios-client
    xcodegen generate
    xcodebuild -project VeyonMobile.xcodeproj -scheme VeyonMobile -sdk iphonesimulator -configuration Debug CODE_SIGNING_ALLOWED=NO build

