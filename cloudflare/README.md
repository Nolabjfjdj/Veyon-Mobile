# Veyon-Mobile Cloud Backend

This directory contains the isolated backend for Veyon-Mobile. It does not modify the existing Veyon Master, Windows service, VNC server, or desktop build.

## Hosting policy

- Cloudflare Workers Free only.
- No paid plan, paid add-on, custom domain purchase, or billing upgrade is part of this setup.
- Do not deploy until the account owner has reviewed the required resources and confirmed that the account is still on the Free plan.
- Free quotas are finite. The application must fail safely rather than silently requiring a paid plan.
- Current documented Workers Free limits include 100,000 requests per day and 10 ms CPU time per invocation.
- Current documented D1 and SQLite-backed Durable Object Free allowances include 5 million rows read per day, 100,000 rows written per day, and 5 GB of total stored data.
- Exceeding free daily D1 limits causes queries to fail until the daily reset; it does not automatically upgrade the account.

## Architecture

- Workers: HTTPS API entry point.
- D1: account, session, pairing-code, and device metadata.
- Durable Objects: per-PC coordination point for authenticated live connections.
- Windows agent: separate .NET 10 Windows service, outbound-only. No public inbound Windows port and no public Veyon port 11100.
- Mobile clients: Android and iOS, authenticated separately from local Windows accounts.

The relay protocol must forward end-to-end encrypted control payloads. Cloudflare should not receive Windows passwords, desktop screenshots in plaintext, or raw keyboard/mouse events that are not protected by the client protocol.

## Implemented API

- `GET /health`
- `POST /v1/accounts/register`
- `POST /v1/sessions/challenge`
- `POST /v1/sessions`
- `POST /v1/pairings`
- `POST /v1/agents/enroll`
- `POST /v1/agents/heartbeat`
- `PUT /v1/accounts/identity-key` (one-time account public-key registration)
- `PUT /v1/agents/identity-key` (one-time device public-key registration)
- `GET /v1/agents/account-identity-key` (agent retrieves its owner's public key)
- `GET /v1/devices/{deviceId}/identity-key` (owner retrieves a device public key)
- `GET /v1/devices`
- `DELETE /v1/sessions/current`
- `DELETE /v1/devices/{deviceId}`
- `GET /v1/devices/{deviceId}/relay` (WebSocket upgrade, bearer token required)

Account names are unique usernames (3 to 32 lowercase letters, digits, or underscores). Windows local accounts are not used for Veyon-Mobile authentication.

### Account registration and login protocol

The client derives the password verifier locally so the Worker does not spend its Free-plan CPU budget on password stretching.

1. Generate a cryptographically random 16-byte salt on the client.
2. Derive a 32-byte verifier with PBKDF2-HMAC-SHA-256, 600,000 iterations, using the password and salt.
3. Send `POST /v1/accounts/register` with JSON fields `username`, `salt`, and `verifier`. The two binary fields use unpadded base64url encoding.
4. For login, send `POST /v1/sessions/challenge` with `username`.
5. Decode the returned `challenge` from base64url. Derive the verifier from the returned `salt` and password. Compute HMAC-SHA-256 using the verifier as the HMAC key and the decoded challenge bytes as the message.
6. Send `POST /v1/sessions` with `challengeId` and the base64url-encoded HMAC `proof`.

The Worker encrypts the verifier at rest using the `AUTH_PEPPER` secret and verifies one-time challenge proofs. The plaintext password is never sent to the Worker. Unknown usernames receive deterministic fake salts so the challenge endpoint does not reveal account existence through repeated salt requests.

Sessions last 30 days. The Worker stores only a SHA-256 hash of each session token. Login challenge creation is limited to 10 attempts per IP per 15 minutes, and login proof verification is limited to 20 attempts per IP per 15 minutes.

### Pairing and device enrollment

1. An authenticated mobile client calls `POST /v1/pairings` with its session bearer token.
2. The API returns an eight-digit code valid for five minutes. Each account can create at most 20 codes per hour.
3. The Windows agent sends `POST /v1/agents/enroll` with JSON fields `code` and `name`.
4. The API consumes the code once, creates a device record, and returns a per-device bearer token.
5. The Windows agent stores that token protected by Windows DPAPI machine scope, restricts its configuration directory to SYSTEM and Administrators, and calls `POST /v1/agents/heartbeat` with it.
6. The mobile client calls `GET /v1/devices` with its account session token.
7. Either client opens a WebSocket to `GET /v1/devices/{deviceId}/relay` with its bearer token. The API determines the role from the credential: a device token is the agent; an account session is the mobile client.
8. The relay forwards binary frames between authenticated connections belonging to the same device owner. Text frames are rejected. Revoking a device deletes its credentials and closes all active relay sockets.

Pairing codes are stored as keyed HMACs, not as plaintext or ordinary unsalted hashes. Device tokens are high-entropy random values; only their SHA-256 hashes are stored.

## Public identity key registry

The API accepts only ECDSA P-256 SubjectPublicKeyInfo (SPKI) public keys encoded as unpadded base64url. Private keys must remain on their respective clients. Account keys are registered with an authenticated account session; device keys are registered with the device bearer token. An agent can retrieve its owner's account public key, and an authenticated owner can retrieve a device public key.

Registration is deliberately one-time: an existing key cannot be silently replaced. To rotate or recover a compromised identity key, revoke and re-enroll the affected device or use a future explicit account-key recovery process. The API does not yet verify handshake signatures, and these endpoints alone do not enable end-to-end encryption.

The schema now includes `users.identity_public_key` and `devices.identity_public_key`. For an already-created D1 database, apply the following migration once before deploying the Worker:

```sql
ALTER TABLE users ADD COLUMN identity_public_key TEXT;
ALTER TABLE devices ADD COLUMN identity_public_key TEXT;
```

## Required secret

Before deployment, create a 32-byte random secret encoded as base64url and bind it as `AUTH_PEPPER`. Never commit this secret or send it in chat. The Worker refuses to use an invalid secret.

## Database

`schema.sql` defines the D1 tables. Apply it to a local D1 database for testing before creating or modifying any remote database.

## Automated checks

The GitHub Actions workflow `.github/workflows/cloudflare-check.yml` runs on changes to this backend. It checks TypeScript syntax with esbuild and executes the D1 schema against an in-memory SQLite database. These checks do not replace a Cloudflare runtime test or a full end-to-end security test.

## Current limitations

- Password recovery, account deletion, and email verification are not implemented.
- The relay forwards binary frames only, up to 256 KiB each, and allows one agent plus up to four mobile connections per PC.
- The relay transports opaque bytes and does not itself encrypt them. The Windows agent and Android client now contain the version-1 handshake and encrypted-frame implementations, but cross-platform interoperability and a live relay session have not yet been verified. Do not send sensitive screen or input data.
- The Windows agent implements enrollment, DPAPI-protected token storage, Windows service hosting, heartbeats, outbound WebSocket relay connectivity, signed handshakes, and encrypted key confirmation. Application-level commands are still rejected.
- The Android project has a native account screen and Cloudflare API client for registration, challenge login, account identity-key registration, device listing, pairing-code creation, device revocation, and logout. Session tokens are encrypted with an Android Keystore AES-GCM key. The encrypted-frame unit tests passed in CI before these API/UI additions; CI for the latest API/UI changes is still running. The live WebSocket client and remote-control interface are not implemented yet. iOS is not implemented.
- The API has not yet been built or tested against Cloudflare's runtime.
- The backend and clients are not production-ready and must not be used to connect a real Windows PC yet.

## Next implementation steps

1. Add automated tests for registration, challenge login, expiry, pairing, token handling, and rate limits.
2. Create cross-platform test vectors and verify that Android and Windows derive identical handshake keys and encrypted frames.
3. Implement Android account authentication, identity-key registration, device pairing/listing, and the authenticated WebSocket client.
4. Implement the iOS client with the same version-1 wire format and platform-secure key storage.
5. Define and implement the encrypted application protocol for screen streaming and remote-control commands.
6. Add automated integration tests for relay authorization, ownership isolation, connection limits, revocation, and frame limits before enabling remote control.

## Local development

This is a new Cloudflare project and uses the Cloudflare CLI `cf`, not Wrangler. From this directory, initialize the local project dependencies with the current Cloudflare CLI instructions, then use `cf dev`. Do not add a Wrangler configuration file to this project.
