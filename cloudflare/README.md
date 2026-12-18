# Veyon-Mobile Cloud Backend

This directory contains the first isolated backend scaffold for Veyon-Mobile. It does not modify the existing Veyon Master, Windows service, VNC server, or desktop build.

## Hosting policy

- Cloudflare Workers Free only.
- No paid plan, paid add-on, custom domain purchase, or billing upgrade is part of this setup.
- Do not deploy until the account owner has reviewed the required resources and confirmed that the account is still on the Free plan.
- Free quotas are finite. The application must fail safely rather than silently requiring a paid plan.

## Architecture

- Workers: HTTPS API entry point.
- Durable Objects: later coordination point for one PC's authenticated live connection.
- D1: planned storage for Veyon-Mobile accounts, sessions, pairing codes, and device metadata.
- Windows agent: will make outbound connections only. No public inbound Windows port and no public Veyon port 11100.
- Mobile clients: Android and iOS, authenticated separately from local Windows accounts.

The relay protocol must forward end-to-end encrypted control payloads. Cloudflare should not receive Windows passwords, desktop screenshots in plaintext, or raw keyboard/mouse events that are not protected by the client protocol.

## Current implementation status

The first commit only adds the Worker entry point, typed Cloudflare configuration, and a health endpoint. The Durable Object is intentionally not exposed yet. Account registration, login, one-time pairing, device-token rotation/revocation, authenticated WebSocket relay, and rate limiting are not implemented in this scaffold.

Do not treat this backend as production-ready or connect a real Windows PC to it yet.

## Next implementation steps

1. Add account registration and login with password hashing, session expiry, and abuse protection.
2. Add short-lived, single-use pairing codes created by an authenticated mobile account.
3. Enroll Windows agents using a one-time pairing code and issue revocable per-device credentials.
4. Add account-authorized mobile and device-authorized agent WebSocket connections.
5. Add an encrypted relay protocol, connection ownership checks, limits, and automated tests.
6. Build and test the Windows agent and mobile clients before enabling remote control.

## Local development

This is a new Cloudflare project and uses the Cloudflare CLI `cf`, not Wrangler. From this directory, initialize the local project dependencies with the current Cloudflare CLI instructions, then use `cf dev`. Do not add a Wrangler configuration file to this project.
