# LAN mode protocol

## Goal

Allow the iOS client to connect directly to the Windows agent over a trusted local network, without Cloudflare, a cloud account, or an internet connection. The existing cloud relay remains available and unchanged.

## Network

- The Windows agent listens on a configurable TCP port. The initial default is 47821.
- The listener is reachable only through the local network.
- The iOS client lets the user enter the Windows PC IPv4 address and port.
- Automatic discovery is deferred.
- Windows firewall configuration must allow the port on Private networks only. Never create a Public network rule or a router port-forwarding rule.

## Pairing and identity

- The Windows agent generates a cryptographically random, short-lived, one-time pairing code.
- The code is shown only in an interactive setup flow and must never be written to logs.
- The iOS client submits the code to pair.
- Pairing uses ephemeral P-256 ECDH, HMAC-SHA-256 authentication, and transcript-bound HKDF-SHA-256.
- The resulting session uses AES-256-GCM, sequence counters, a unique session ID, replay rejection, and mutual key confirmation.
- After pairing, the agent stores the iOS device public identity and requires a fresh challenge-response for later connections.

## Frame types

- `0x01`: client hello
- `0x02`: agent hello
- `0x03`: mutual encrypted key confirmation
- `0x10`: encrypted control message
- `0x11`: encrypted response
- `0x12`: encrypted screen frame

The screen-frame payload contains a two-byte big-endian width, a two-byte big-endian height, and JPEG bytes. Existing screen-frame size limits apply.

## Windows implementation

- Keep the LAN listener and pairing independent from cloud configuration.
- Reuse the existing interactive desktop capture helper.
- Never capture Session 0.
- Stop capture and release session keys on disconnect.
- Do not weaken or bypass the existing cloud relay authentication.

## iOS implementation

- Add a separate Local LAN connection path. Do not route LAN connections through CloudAPI or the Cloudflare RelayClient.
- Store paired PC identity information in Keychain.
- Include the required iOS local-network privacy permission and usage description.

## Validation

- Unit-test pairing expiry, one-time use, authentication, and key derivation.
- Run the Windows protocol self-test and compile the Windows agent.
- Build the iOS app.
- Test on a real iPhone and Windows PC on the same Wi-Fi network.
- Verify that LAN mode makes no Cloudflare requests and that firewall access is limited to Private networks.

## Security note

A local network is not automatically trusted. Pairing authentication, cryptographic session protection, replay rejection, and strict firewall scope are mandatory.
