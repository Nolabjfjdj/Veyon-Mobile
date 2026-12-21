# Veyon-Mobile encrypted relay protocol

Status: the Windows agent, Android client, and iOS client contain the version-1 signed handshake and session-bound encrypted frame codec. Both mobile clients include authenticated WebSocket relay clients that send the mobile hello, verify the agent response, derive session keys, and complete encrypted key confirmation. Windows self-tests and Android/iOS CI cover the protocol components. A live end-to-end session between a deployed Cloudflare Worker, a mobile app, and a running Windows agent has not yet been tested. Application-level remote control is not implemented.

## Security goals and boundaries

- Cloudflare relays opaque binary frames and must not possess session encryption keys.
- Only an authenticated account member and the paired Windows agent may establish a session.
- A frame must be confidential, authenticated, bound to one session, ordered, and protected against replay.
- A fresh ephemeral key agreement is required for every relay session.
- The existing Veyon service and Veyon Master are not modified by this protocol.

The authenticated HTTPS API is currently the trust anchor for identity public-key distribution. TLS protects those lookups. A compromised Cloudflare account or control plane could replace public keys and impersonate a peer unless a future key-transparency or out-of-band fingerprint verification mechanism is added. The relay process alone does not receive plaintext session keys.

## Cryptographic suite

Protocol version: 1.

- Key agreement: ephemeral ECDH over NIST P-256.
- Identity signatures: ECDSA over NIST P-256 with SHA-256, DER-encoded signatures.
- Key derivation: HKDF-SHA-256 (RFC 5869).
- Authenticated encryption: AES-256-GCM with a 128-bit tag.
- Random values: cryptographically secure random generator supplied by each platform.

The mobile implementation must use the same curves, encodings, byte order, HKDF inputs, and frame format. Public EC keys are exchanged as SubjectPublicKeyInfo DER. Private identity keys must remain in Android Keystore or Apple Keychain/Secure Enclave where supported. The Windows agent identity private key must be protected at rest with Windows DPAPI and restrictive file ACLs.

## Authenticated handshake (implemented in Windows, Android, and iOS clients; live test pending)

1. The account registers a long-term P-256 ECDSA public identity key through an authenticated HTTPS API. The mobile private key remains on the mobile device.
2. On enrollment, the agent creates a separate long-term P-256 ECDSA identity key. Its public key is registered against the device through the device-token-authenticated API. The private key remains on Windows, protected by DPAPI.
3. Before opening a relay session, the mobile app retrieves the agent public identity key over authenticated HTTPS. The agent retrieves the account public identity key over authenticated HTTPS using its device token.
4. The mobile and agent each generate a fresh ephemeral P-256 ECDH key pair, a 32-byte random nonce, and a 16-byte random session ID.
5. The mobile sends a signed hello containing protocol version, account ID, device ID, session ID, mobile ephemeral SPKI, mobile nonce, and a signature over the canonical handshake transcript prefix.
6. The agent validates the account signature against the account public key fetched from the authenticated API, checks account and device identifiers, and responds with its ephemeral SPKI, agent nonce, and a signature covering both ephemeral keys, both nonces, session ID, account ID, device ID, and protocol version.
7. The mobile validates the agent signature against the device public key fetched from the authenticated API. Both sides calculate the raw ECDH secret and hash the exact canonical transcript.
8. Both sides derive 72 bytes with HKDF-SHA-256:
   - IKM: raw P-256 ECDH secret.
   - Salt: SHA-256 hash of the complete, byte-for-byte canonical handshake transcript.
   - Info: UTF-8 bytes of Veyon-Mobile/relay/v1 key schedule.
   - Output: 72 bytes.
9. Key schedule:
   - bytes 0..31: mobile-to-agent AES-256 key.
   - bytes 32..35: mobile-to-agent 4-byte nonce prefix.
   - bytes 36..67: agent-to-mobile AES-256 key.
   - bytes 68..71: agent-to-mobile 4-byte nonce prefix.
10. Each side creates a fresh session frame codec and erases the ephemeral private key and raw shared secret as soon as key derivation is complete.

The Windows agent accepts signed mobile hello messages on its outbound WebSocket, validates the account identity and device binding, sends the signed response, and verifies the mobile's encrypted key confirmation before returning its own confirmation. It keeps a separate codec for each session, caps concurrent sessions at four, and expires stale sessions after 30 minutes when a new handshake arrives. The Android RelayClient and iOS IOSRelayClient open the authenticated WebSocket, send their signed hello, filter broadcast messages by session ID, verify the agent response against the pinned device identity key, derive the session keys, and complete the encrypted key confirmation. Both mobile UIs can initiate and close this encrypted relay connection. The live client-to-agent transport has not yet been tested against a deployed relay and running Windows agent. Do not accept control messages until live interoperability and cross-platform test vectors pass.

### Canonical handshake wire encoding

All handshake messages are binary and use network byte order (big-endian) for integer lengths and IDs. No JSON, optional fields, padding, or trailing bytes are permitted. Device IDs are exactly 36 lowercase ASCII characters in canonical UUID format.

The mobile hello (message type `0x01`) has this exact layout:

| Field | Bytes | Encoding |
|---|---:|---|
| Message type | 1 | `0x01` |
| Protocol version | 1 | `0x01` |
| Account ID | 8 | Unsigned big-endian integer; must be non-zero |
| Device ID | 36 | Canonical lowercase UUID ASCII |
| Session ID | 16 | Random bytes |
| Mobile nonce | 32 | Random bytes |
| Mobile ephemeral SPKI length | 2 | Unsigned big-endian |
| Mobile ephemeral SPKI | variable | P-256 SubjectPublicKeyInfo DER |
| Signature length | 2 | Unsigned big-endian |
| Mobile signature | variable | ECDSA P-256 / SHA-256, DER |

The mobile signature covers the UTF-8 domain separator `Veyon-Mobile/relay/v1/mobile-hello` immediately followed by every hello byte from message type through the end of the mobile ephemeral SPKI. The signature-length field and signature itself are excluded.

The agent response (message type `0x02`) has this exact layout:

| Field | Bytes | Encoding |
|---|---:|---|
| Message type | 1 | `0x02` |
| Protocol version | 1 | `0x01` |
| Account ID | 8 | Same account ID as the hello |
| Device ID | 36 | Same device ID as the hello |
| Session ID | 16 | Same session ID as the hello |
| Mobile nonce | 32 | Exact nonce from the hello |
| Agent nonce | 32 | Fresh random bytes |
| Mobile ephemeral SPKI length | 2 | Unsigned big-endian |
| Mobile ephemeral SPKI | variable | Exact SPKI from the hello |
| Agent ephemeral SPKI length | 2 | Unsigned big-endian |
| Agent ephemeral SPKI | variable | Fresh P-256 SubjectPublicKeyInfo DER |
| Signature length | 2 | Unsigned big-endian |
| Agent signature | variable | ECDSA P-256 / SHA-256, DER |

The agent signature covers the UTF-8 domain separator `Veyon-Mobile/relay/v1/agent-response`, the complete mobile hello including its signature, and the agent response bytes from message type through the end of the agent ephemeral SPKI. The response signature-length field and signature itself are excluded.

Each SPKI length must be between 1 and 512 bytes. Each DER signature length must be between 8 and 128 bytes. Implementations must reject unknown versions, wrong message types, invalid UUIDs, zero account IDs, invalid P-256 keys, invalid signatures, mismatched echoed fields, truncated messages, oversized lengths, and trailing bytes.

The canonical transcript used by HKDF is the complete mobile hello bytes concatenated with the complete agent response bytes, including both signatures and their length fields. Its SHA-256 digest is the HKDF salt. The info string and 72-byte key schedule are exactly as specified above.

### Key confirmation

After deriving the session keys, the mobile sends an encrypted frame of type `0x03`. Its 33-byte plaintext is the role byte `0x01` followed by the 32-byte transcript hash. The agent must decrypt it and compare the hash in constant time before considering the session authenticated. The agent then responds with an encrypted frame of type `0x03`, containing role byte `0x02` followed by the same transcript hash. The mobile must validate this response before sending any application message. A role mismatch, hash mismatch, decryption failure, or unexpected frame type aborts the session.

No application message type from `0x10` upward may be processed before both key-confirmation steps complete.

## Encrypted binary frame

The relay accepts binary frames up to 262,144 bytes. Version 1 encrypted frames use this exact layout:

| Field | Bytes | Description |
|---|---:|---|
| Version | 1 | 0x01 |
| Type | 1 | Non-zero message type |
| Session ID | 16 | Exact session ID established by the handshake |
| Sequence | 8 | Unsigned 64-bit big-endian counter |
| Ciphertext | variable | AES-256-GCM ciphertext |
| Tag | 16 | AES-GCM authentication tag |

The nonce is the 4-byte directional nonce prefix followed by the 8-byte sequence counter in big-endian order. The session ID is carried in cleartext in every frame so a multiplexed agent can select the correct per-mobile session codec. Receivers must compare it in constant time against the session's ID. The additional authenticated data (AAD) is the 16-byte session ID followed by the complete 26-byte frame header. The sequence counter starts at zero independently in each direction and must increase by exactly one. A receiver rejects an unexpected counter, duplicate, replay, invalid version, zero message type, oversized frame, or invalid GCM tag. A new session and fresh keys are mandatory before a counter could wrap.

Maximum plaintext payload is 262,102 bytes, accounting for the 26-byte header and 16-byte tag under the relay's 256 KiB frame limit. Larger screen or file data must be split into independently authenticated application chunks with explicit size and ordering limits.

## Multi-mobile behavior

The relay currently broadcasts an agent frame to all authenticated mobile sockets for the same account/device. Each mobile connection therefore needs its own independent handshake, session ID, ephemeral keys, and directional keys. The agent must maintain a separate codec per mobile session. A mobile client must ignore handshake and encrypted frames that do not belong to its own session. Authorization and session limits remain enforced by the relay.

## Message types reserved for the application layer

- 0x01: handshake hello.
- 0x02: handshake response.
- 0x03: handshake finish / confirmation.
- 0x10: encrypted control request. Payload 0x01 starts a screen stream; payload 0x00 stops it. Other payloads are rejected.
- 0x11: encrypted control response.
- 0x12: encrypted screen chunk.
- 0x13: encrypted file chunk.
- 0x14: encrypted heartbeat / session keepalive.
- 0x15: encrypted error.

Handshake frames are signed but not yet encrypted. All application data types from 0x10 upward must be encrypted after the handshake. The handshake finish message must prove that both peers derived the same session keys before any control request is accepted.

The iOS client requests screen capture by sending an encrypted 0x10 frame with a one-byte payload: 0x01 starts capture and 0x00 stops capture. The Windows agent launches its capture helper in the active interactive console session using the logged-in user's Windows token, not in the service's session 0. The helper captures the visible desktop and emits length-prefixed frame payloads to the service over an inherited anonymous pipe. The service validates each payload and sends it as an encrypted 0x12 frame on that mobile session. Closing the relay connection stops the associated capture process. The iOS receiver accepts one complete JPEG screen image in each encrypted 0x12 frame. Its plaintext payload is: 2-byte unsigned big-endian width, 2-byte unsigned big-endian height, then JPEG bytes. Width and height must each be between 1 and 8192, the pixel count must not exceed 16,777,216, and the JPEG must have SOI (FF D8) and EOI (FF D9) markers. The complete payload must fit within the 262,102-byte encrypted-frame plaintext limit. Larger images are downscaled and recompressed by the capture helper; fragmentation is not implemented.

## Implemented code

SecureFrameCodec.cs implements the version-1 encrypted frame format, AES-256-GCM authentication, explicit session IDs for multiplexing, per-direction sequence counters, session-bound AAD, replay rejection, and key-buffer cleanup. RelayHandshake.cs implements the canonical signed handshake primitives and mutual encrypted key confirmation. CloudClient.cs wires the handshake into the Windows agent's outbound WebSocket relay and maintains per-mobile session codecs. Android RelayProtocol.kt contains Android Keystore-backed account identity and ephemeral ECDH key handling, mobile hello creation, agent-response verification, HKDF-SHA-256 derivation, key confirmation, and the matching encrypted frame codec. Android RelayClient.kt wires this protocol to an authenticated OkHttp WebSocket. The iOS RelayProtocol.swift implements the same signed handshake, HKDF key schedule, key confirmation, and AES-GCM frame codec using CryptoKit. iOS RelayClient.swift wires it to an authenticated URLSession WebSocket, requests screen capture after key confirmation, and validates incoming screen frames. The Windows agent starts a capture helper in the active console session and streams encrypted screen frames over the relay. The implementation has passed compile-time CI checks, but a live Cloudflare relay and real Windows/iPhone session have not yet been tested.

ProtocolSelfTest.cs checks P-256 ECDH agreement, HKDF output agreement, bidirectional AES-GCM frames, tamper detection, and replay rejection. This self-test does not replace a cross-platform mobile test or a complete authenticated handshake.
