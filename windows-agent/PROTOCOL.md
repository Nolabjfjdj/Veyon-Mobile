# Veyon-Mobile encrypted relay protocol

Status: cryptographic frame layer implemented in the Windows agent; authenticated handshake and mobile implementations are not implemented. Remote control must remain disabled until every phase below is implemented and independently tested.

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

## Authenticated handshake (not implemented)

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

The handshake is not active merely because the frame codec exists. Do not accept control messages until identity-key registration, authenticated key lookup, canonical transcript encoding, signature verification, and cross-platform test vectors are implemented.

## Encrypted binary frame

The relay accepts binary frames up to 262,144 bytes. Version 1 encrypted frames use this exact layout:

| Field | Bytes | Description |
|---|---:|---|
| Version | 1 | 0x01 |
| Type | 1 | Non-zero message type |
| Sequence | 8 | Unsigned 64-bit big-endian counter |
| Ciphertext | variable | AES-256-GCM ciphertext |
| Tag | 16 | AES-GCM authentication tag |

The nonce is the 4-byte directional nonce prefix followed by the 8-byte sequence counter in big-endian order. The additional authenticated data (AAD) is the 16-byte session ID followed by the first 10 frame bytes. The sequence counter starts at zero independently in each direction and must increase by exactly one. A receiver rejects an unexpected counter, duplicate, replay, invalid version, zero message type, oversized frame, or invalid GCM tag. A new session and fresh keys are mandatory before a counter could wrap.

Maximum plaintext payload is 262,118 bytes, accounting for the 10-byte header and 16-byte tag under the relay's 256 KiB frame limit. Larger screen or file data must be split into independently authenticated application chunks with explicit size and ordering limits.

## Multi-mobile behavior

The relay currently broadcasts an agent frame to all authenticated mobile sockets for the same account/device. Each mobile connection therefore needs its own independent handshake, session ID, ephemeral keys, and directional keys. The agent must maintain a separate codec per mobile session. A mobile client must ignore handshake and encrypted frames that do not belong to its own session. Authorization and session limits remain enforced by the relay.

## Message types reserved for the application layer

- 0x01: handshake hello.
- 0x02: handshake response.
- 0x03: handshake finish / confirmation.
- 0x10: encrypted control request.
- 0x11: encrypted control response.
- 0x12: encrypted screen chunk.
- 0x13: encrypted file chunk.
- 0x14: encrypted heartbeat / session keepalive.
- 0x15: encrypted error.

Handshake frames are signed but not yet encrypted. All application data types from 0x10 upward must be encrypted after the handshake. The handshake finish message must prove that both peers derived the same session keys before any control request is accepted.

## Implemented code

SecureFrameCodec.cs implements the version-1 encrypted frame format, AES-256-GCM authentication, per-direction sequence counters, session-bound AAD, replay rejection, and key-buffer cleanup.

ProtocolSelfTest.cs checks P-256 ECDH agreement, HKDF output agreement, bidirectional AES-GCM frames, tamper detection, and replay rejection. This self-test does not replace a cross-platform mobile test or a complete authenticated handshake.
