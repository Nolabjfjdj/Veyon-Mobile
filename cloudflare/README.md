# Veyon-Mobile Cloud Backend

This directory contains the isolated backend for Veyon-Mobile. It does not modify the existing Veyon Master, Windows service, VNC server, or desktop build.

## Hosting policy

- Cloudflare Workers Free only.
- No paid plan, paid add-on, custom domain purchase, or billing upgrade is part of this setup.
- Do not deploy until the account owner has reviewed the required resources and confirmed that the account is still on the Free plan.
- Free quotas are finite. The application must fail safely rather than silently requiring a paid plan.

## Architecture

- Workers: HTTPS API entry point.
- D1: account, session, pairing-code, and device metadata.
- Durable Objects: planned coordination point for each PC's authenticated live connection.
- Windows agent: will make outbound connections only. No public inbound Windows port and no public Veyon port 11100.
- Mobile clients: Android and iOS, authenticated separately from local Windows accounts.

The relay protocol must forward end-to-end encrypted control payloads. Cloudflare should not receive Windows passwords, desktop screenshots in plaintext, or raw keyboard/mouse events that are not protected by the client protocol.

## Current implementation

Implemented API routes:

- `GET /health`
- `POST /v1/accounts/register`
- `POST /v1/sessions/challenge`
- `POST /v1/sessions`
- `POST /v1/pairings`
- `POST /v1/agents/enroll`
- `POST /v1/agents/heartbeat`
- `GET /v1/devices`

Account names are unique usernames (3 to 32 lowercase letters, digits, or underscores). Windows local accounts are not used for Veyon-Mobile authentication.

Password derivation is intended to happen on the client so the Worker can stay within the Free plan's 10 ms CPU limit. The mobile client must generate a 16-byte random salt and derive a 32-byte verifier using PBKDF2-HMAC-SHA-256 with 600,000 iterations. It sends the salt and verifier to account registration. The Worker encrypts the verifier at rest using the `AUTH_PEPPER` secret. For login, the client derives the verifier again and returns an HMAC-SHA-256 proof over the server's one-time challenge.

The Worker never receives the user's plaintext password. A session token or device token is returned only once; only its SHA-256 hash is stored.

## Required secret

Before deployment, create a 32-byte random secret encoded as base64url and bind it as `AUTH_PEPPER`. Never commit this secret or send it in chat. The Worker refuses to use an invalid secret.

## Database

`schema.sql` defines the D1 tables. Apply it to a local D1 database for testing before creating or modifying any remote database.

## Current limitations

- The authenticated WebSocket relay is not implemented.
- Device revocation, session logout, password recovery, account deletion, and email verification are not implemented.
- The API has not yet been built or tested against Cloudflare's runtime.
- The backend is not production-ready and must not be used to connect a real Windows PC yet.

## Next implementation steps

1. Add automated tests for registration, challenge login, expiry, pairing, token handling, and rate limits.
2. Add device revocation and session logout.
3. Implement authenticated WebSocket relay with strict device ownership checks and end-to-end encrypted frames.
4. Implement the Windows agent and mobile client protocol.
5. Test the complete flow before enabling remote control.

## Local development

This is a new Cloudflare project and uses the Cloudflare CLI `cf`, not Wrangler. From this directory, initialize the local project dependencies with the current Cloudflare CLI instructions, then use `cf dev`. Do not add a Wrangler configuration file to this project.
