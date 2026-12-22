# Veyon-Mobile local LAN mode

## Goal

Allow the iOS client to connect directly to a Windows agent on the same trusted local network without a Cloudflare Worker, cloud account, or Internet connection. The existing cloud relay remains available and unchanged.

## Network model

- The Windows agent listens on a dedicated configurable TCP port, initially 47821, bound to LAN interfaces.
- The iOS app connects to the PC's IPv4 address and port.
- Discovery is optional. The first implementation uses manual address entry so multicast permissions and router behavior do not block testing.
- The Windows Firewall rule must be limited to Private networks. The agent must not create a Public-network allow rule.
- LAN mode is local-network access only. No port forwarding or Internet exposure is supported.

## Pairing and authentication

- The Windows agent creates a cryptographically random, short-lived, one-time pairing code locally.
- The code is displayed by the agent's interactive setup command and is never written to logs.
- The iOS client submits the code over the local connection.
- Both peers derive session keys from an ephemeral P-256 ECDH exchange. The pairing code authenticates the exchange using HMAC-SHA-256 and a transcript-bound HKDF-SHA-256 key schedule.
- After pairing, the agent stores the iOS device public identity and requires a fresh challenge-response for later connections. The one-time pairing code is invalidated after successful pairing or expiry.
- Application frames use AES-256-GCM, per-direction sequence numbers, a session identifier, and replay rejection.
- No plaintext screen or control payload is accepted before mutual key confirmation.

## Application protocol

- 0x01: client hello and pairing proof.
- 0x02: agent hello and pairing proof.
- 0x03: mutual encrypted key confirmation.
- 0x10: encrypted control request. Payload 0x01 starts screen capture; payload 0x00 stops it.
- 0x11: encrypted control response.
- 0x12: encrypted screen frame using the existing screen payload format.
- Unknown message types, oversized frames, invalid proofs, replayed frames, and malformed payloads terminate the session.

The existing screen payload format is retained: two-byte big-endian width, two-byte big-endian height, then JPEG bytes. The current frame-size and image-dimension limits remain in force.

## Windows implementation boundaries

- LAN listener and pairing state belong to the Windows agent.
- Screen capture continues to use the existing interactive desktop capture helper. The service must not attempt to capture Session 0.
- A disconnected client must cancel its capture process and release session keys.
- LAN mode must not require agent.json, a cloud token, an enrolled device, or a Cloudflare URL.
- Existing cloud enrollment, cloud relay, and service commands must keep their current behavior.

## iOS implementation boundaries

- Add a separate Local LAN connection path. Do not route LAN connections through CloudAPI or IOSRelayClient.
- Store paired PC identity material in Keychain.
- Ask for local-network permission through the normal iOS local-network access flow when required.
- Show the connection status and received screen frames using the existing UI.
- Keep cloud login and cloud device management unchanged.

## Validation

1. Unit-test pairing-code expiry, one-time use, transcript authentication, key derivation, encryption, tamper rejection, and replay rejection.
2. Run the Windows protocol self-test and compile the Windows agent.
3. Build the iOS app and run its protocol tests.
4. Verify a real iPhone and Windows PC on the same Wi-Fi.
5. Verify the LAN listener is unreachable from a Public Windows network profile and that no Cloudflare endpoint is contacted in LAN mode.

## Security note

A LAN connection is not automatically trusted just because it comes from the same Wi-Fi. Pairing, authenticated key exchange, encryption, replay protection, strict frame limits, and Private-network firewall scoping are mandatory. The initial LAN mode is intended for a trusted home or lab network, not an untrusted public hotspot.
