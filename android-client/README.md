# Veyon Mobile Android client

This is the native Android client project. It targets Android 12 (API 31) and newer so the cryptographic implementation can use Android Keystore P-256 ECDSA and ECDH keys.

Current scope:
- Native Android application scaffold.
- Android Keystore-backed account identity key storage.
- Version 1 relay handshake and encrypted frame codec are being implemented as a separate protocol layer.
- No account registration/login UI, Cloudflare API client, device list, pairing UI, live relay connection, screen viewing, or remote-control commands are enabled yet.

The Android client must match `windows-agent/PROTOCOL.md` byte-for-byte. The existing Veyon Master desktop and Windows Veyon service are not modified by this project.

Build from this directory with Gradle 8.13 and JDK 17:

```sh
gradle assembleDebug
gradle testDebugUnitTest
```
