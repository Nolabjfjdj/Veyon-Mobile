import { DurableObject } from "cloudflare:workers";

interface UserRow {
  id: number;
  username: string;
  password_salt: string;
  verifier_ciphertext: string;
  verifier_iv: string;
}

interface SessionRow {
  user_id: number;
}

interface PairingRow {
  user_id: number;
}

interface DeviceRow {
  id: string;
  user_id: number;
  name: string;
  created_at: number;
  last_seen_at: number | null;
}

interface DeviceAuthRow {
  id: string;
  user_id: number;
}

interface LoginChallengeRow {
  id: string;
  user_id: number | null;
  challenge: string;
  expires_at: number;
  used_at: number | null;
}

export interface Env {
  AUTH_PEPPER: string;
  DB: D1Database;
  DEVICE_RELAY: DurableObjectNamespace<DeviceRelay>;
}

const SESSION_LIFETIME = 30 * 24 * 60 * 60 * 1000;
const PAIRING_LIFETIME = 5 * 60 * 1000;
const LOGIN_CHALLENGE_LIFETIME = 60 * 1000;

function response(data: unknown, status = 200): Response {
  return Response.json(data, {
    status,
    headers: {
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff"
    }
  });
}

async function readJson(request: Request): Promise<Record<string, unknown> | null> {
  const contentType = request.headers.get("Content-Type")?.split(";")[0].trim().toLowerCase();
  const declaredLength = Number(request.headers.get("Content-Length") || 0);

  if (contentType !== "application/json" || declaredLength > 8192 || !request.body) {
    return null;
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const part = await reader.read();
      if (part.done) {
        break;
      }
      total += part.value.byteLength;
      if (total > 8192) {
        await reader.cancel();
        return null;
      }
      chunks.push(part.value);
    }

    const bytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }

    const value: unknown = JSON.parse(new TextDecoder().decode(bytes));
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      return null;
    }
    return value as Record<string, unknown>;
  } catch {
    return null;
  }
}

function randomBytes(length: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(length));
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(value: string): Uint8Array {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
  return Uint8Array.from(binary, character => character.charCodeAt(0));
}

async function sha256(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return toBase64Url(new Uint8Array(digest));
}

function constantTimeEqual(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) {
    return false;
  }
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= left[index] ^ right[index];
  }
  return difference === 0;
}

function createToken(): string {
  return toBase64Url(randomBytes(32));
}

function getPepperBytes(env: Env): Uint8Array {
  const raw = fromBase64Url(env.AUTH_PEPPER);
  if (raw.length !== 32) {
    throw new Error("AUTH_PEPPER must be a base64url-encoded 32-byte secret.");
  }
  return raw;
}

async function getPepperKey(env: Env): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", getPepperBytes(env), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

async function keyedHash(value: string, env: Env): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    getPepperBytes(env),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const digest = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value));
  return toBase64Url(new Uint8Array(digest));
}

async function fakeLoginSalt(username: string, env: Env): Promise<string> {
  const digest = fromBase64Url(await keyedHash("login-salt:" + username, env));
  return toBase64Url(digest.slice(0, 16));
}

async function encryptVerifier(verifier: Uint8Array, env: Env): Promise<{ ciphertext: string; iv: string }> {
  const iv = randomBytes(12);
  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    await getPepperKey(env),
    verifier
  );
  return {
    ciphertext: toBase64Url(new Uint8Array(encrypted)),
    iv: toBase64Url(iv)
  };
}

async function decryptVerifier(user: UserRow, env: Env): Promise<Uint8Array> {
  const decrypted = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: fromBase64Url(user.verifier_iv)
    },
    await getPepperKey(env),
    fromBase64Url(user.verifier_ciphertext)
  );
  return new Uint8Array(decrypted);
}

async function authenticateSession(request: Request, env: Env): Promise<number | null> {
  const authorization = request.headers.get("Authorization") || "";
  const match = /^Bearer ([A-Za-z0-9_-]{40,64})$/.exec(authorization);
  if (!match) {
    return null;
  }

  const tokenHash = await sha256(match[1]);
  const session = await env.DB.prepare(
    "SELECT user_id FROM sessions WHERE token_hash = ? AND expires_at > ?"
  ).bind(tokenHash, Date.now()).first<SessionRow>();

  return session?.user_id ?? null;
}

async function authenticateDevice(request: Request, env: Env): Promise<DeviceAuthRow | null> {
  const authorization = request.headers.get("Authorization") || "";
  const match = /^Bearer ([A-Za-z0-9_-]{40,64})$/.exec(authorization);
  if (!match) {
    return null;
  }

  const tokenHash = await sha256(match[1]);
  return env.DB.prepare(
    "SELECT id, user_id FROM devices WHERE token_hash = ?"
  ).bind(tokenHash).first<DeviceAuthRow>();
}

async function allowAttempt(
  request: Request,
  env: Env,
  action: string,
  maximum: number,
  windowMs: number
): Promise<boolean> {
  const ip = request.headers.get("CF-Connecting-IP");
  if (!ip) {
    return false;
  }

  const ipHash = await sha256(ip);
  const now = Date.now();
  const recent = await env.DB.prepare(
    "SELECT COUNT(*) AS count FROM auth_attempts WHERE ip_hash = ? AND action = ? AND created_at > ?"
  ).bind(ipHash, action, now - windowMs).first<{ count: number }>();

  if ((recent?.count ?? 0) >= maximum) {
    return false;
  }

  await env.DB.prepare(
    "INSERT INTO auth_attempts (ip_hash, action, created_at) VALUES (?, ?, ?)"
  ).bind(ipHash, action, now).run();

  await env.DB.prepare(
    "DELETE FROM auth_attempts WHERE created_at < ?"
  ).bind(now - 24 * 60 * 60 * 1000).run();

  return true;
}

async function registerAccount(request: Request, env: Env): Promise<Response> {
  if (!await allowAttempt(request, env, "register", 5, 60 * 60 * 1000)) {
    return response({ error: "rate_limited" }, 429);
  }

  const body = await readJson(request);
  const username = typeof body?.username === "string" ? body.username.trim().toLowerCase() : "";
  const saltValue = typeof body?.salt === "string" ? body.salt : "";
  const verifierValue = typeof body?.verifier === "string" ? body.verifier : "";

  if (!/^[a-z0-9_]{3,32}$/.test(username)) {
    return response({ error: "invalid_input", message: "Invalid username." }, 400);
  }

  let salt: Uint8Array;
  let verifier: Uint8Array;
  try {
    salt = fromBase64Url(saltValue);
    verifier = fromBase64Url(verifierValue);
  } catch {
    return response({ error: "invalid_input" }, 400);
  }

  if (salt.length !== 16 || verifier.length !== 32) {
    return response({ error: "invalid_input" }, 400);
  }

  const encrypted = await encryptVerifier(verifier, env);

  try {
    await env.DB.prepare(
      "INSERT INTO users (username, password_salt, verifier_ciphertext, verifier_iv, created_at) VALUES (?, ?, ?, ?, ?)"
    ).bind(
      username,
      toBase64Url(salt),
      encrypted.ciphertext,
      encrypted.iv,
      Date.now()
    ).run();
  } catch {
    return response({ error: "username_unavailable" }, 409);
  }

  return response({ created: true }, 201);
}

async function createLoginChallenge(request: Request, env: Env): Promise<Response> {
  if (!await allowAttempt(request, env, "login_challenge", 10, 15 * 60 * 1000)) {
    return response({ error: "rate_limited" }, 429);
  }

  const body = await readJson(request);
  const username = typeof body?.username === "string" ? body.username.trim().toLowerCase() : "";

  if (!/^[a-z0-9_]{3,32}$/.test(username)) {
    return response({ error: "invalid_input" }, 400);
  }

  const user = await env.DB.prepare(
    "SELECT id, username, password_salt, verifier_ciphertext, verifier_iv FROM users WHERE username = ?"
  ).bind(username).first<UserRow>();

  const id = crypto.randomUUID();
  const challenge = toBase64Url(randomBytes(32));
  const salt = user?.password_salt ?? await fakeLoginSalt(username, env);
  const now = Date.now();

  await env.DB.prepare(
    "DELETE FROM login_challenges WHERE expires_at < ? OR used_at IS NOT NULL"
  ).bind(now).run();

  await env.DB.prepare(
    "INSERT INTO login_challenges (id, user_id, challenge, created_at, expires_at) VALUES (?, ?, ?, ?, ?)"
  ).bind(id, user?.id ?? null, challenge, now, now + LOGIN_CHALLENGE_LIFETIME).run();

  return response({
    challengeId: id,
    challenge,
    salt,
    expiresAt: now + LOGIN_CHALLENGE_LIFETIME
  });
}

async function createSession(request: Request, env: Env): Promise<Response> {
  if (!await allowAttempt(request, env, "login_proof", 20, 15 * 60 * 1000)) {
    return response({ error: "rate_limited" }, 429);
  }

  const body = await readJson(request);
  const challengeId = typeof body?.challengeId === "string" ? body.challengeId : "";
  const proofValue = typeof body?.proof === "string" ? body.proof : "";

  let proof: Uint8Array;
  try {
    proof = fromBase64Url(proofValue);
  } catch {
    return response({ error: "invalid_credentials" }, 401);
  }

  if (!challengeId || proof.length !== 32) {
    return response({ error: "invalid_credentials" }, 401);
  }

  const now = Date.now();
  const challenge = await env.DB.prepare(
    "SELECT id, user_id, challenge, expires_at, used_at FROM login_challenges WHERE id = ? AND expires_at > ? AND used_at IS NULL"
  ).bind(challengeId, now).first<LoginChallengeRow>();

  if (!challenge || challenge.user_id === null) {
    return response({ error: "invalid_credentials" }, 401);
  }

  const user = await env.DB.prepare(
    "SELECT id, username, password_salt, verifier_ciphertext, verifier_iv FROM users WHERE id = ?"
  ).bind(challenge.user_id).first<UserRow>();

  if (!user) {
    return response({ error: "invalid_credentials" }, 401);
  }

  const verifier = await decryptVerifier(user, env);
  const hmacKey = await crypto.subtle.importKey(
    "raw",
    verifier,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const expected = new Uint8Array(await crypto.subtle.sign(
    "HMAC",
    hmacKey,
    fromBase64Url(challenge.challenge)
  ));

  const consumed = await env.DB.prepare(
    "UPDATE login_challenges SET used_at = ? WHERE id = ? AND used_at IS NULL AND expires_at > ?"
  ).bind(now, challengeId, now).run();

  if ((consumed.meta.changes ?? 0) !== 1 || !constantTimeEqual(expected, proof)) {
    return response({ error: "invalid_credentials" }, 401);
  }

  const token = createToken();
  await env.DB.prepare(
    "INSERT INTO sessions (user_id, token_hash, created_at, expires_at) VALUES (?, ?, ?, ?)"
  ).bind(user.id, await sha256(token), now, now + SESSION_LIFETIME).run();

  await env.DB.prepare(
    "DELETE FROM sessions WHERE expires_at < ?"
  ).bind(now).run();

  return response({
    token,
    tokenType: "Bearer",
    expiresAt: now + SESSION_LIFETIME,
    account: {
      id: user.id,
      username: user.username
    }
  });
}

async function createPairing(env: Env, userId: number): Promise<Response> {
  const now = Date.now();
  const recent = await env.DB.prepare(
    "SELECT COUNT(*) AS count FROM pairing_codes WHERE user_id = ? AND created_at > ?"
  ).bind(userId, now - 60 * 60 * 1000).first<{ count: number }>();

  if ((recent?.count ?? 0) >= 20) {
    return response({ error: "rate_limited" }, 429);
  }

  await env.DB.prepare(
    "DELETE FROM pairing_codes WHERE expires_at < ? OR used_at IS NOT NULL"
  ).bind(now).run();

  const random = new DataView(randomBytes(4).buffer).getUint32(0);
  const code = String(random % 100000000).padStart(8, "0");

  await env.DB.prepare(
    "INSERT INTO pairing_codes (code_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)"
  ).bind(await keyedHash("pairing:" + code, env), userId, now, now + PAIRING_LIFETIME).run();

  return response({
    code,
    expiresAt: now + PAIRING_LIFETIME,
    expiresInSeconds: PAIRING_LIFETIME / 1000
  }, 201);
}

async function enrollAgent(request: Request, env: Env): Promise<Response> {
  if (!await allowAttempt(request, env, "enroll", 10, 10 * 60 * 1000)) {
    return response({ error: "rate_limited" }, 429);
  }

  const body = await readJson(request);
  const code = typeof body?.code === "string" ? body.code : "";
  const name = typeof body?.name === "string" ? body.name.trim() : "";

  if (!/^\d{8}$/.test(code) || name.length < 1 || name.length > 80) {
    return response({ error: "invalid_input" }, 400);
  }

  const codeHash = await keyedHash("pairing:" + code, env);
  const now = Date.now();
  const pairing = await env.DB.prepare(
    "SELECT user_id FROM pairing_codes WHERE code_hash = ? AND used_at IS NULL AND expires_at > ?"
  ).bind(codeHash, now).first<PairingRow>();

  if (!pairing) {
    return response({ error: "invalid_or_expired_code" }, 401);
  }

  const claimed = await env.DB.prepare(
    "UPDATE pairing_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL AND expires_at > ?"
  ).bind(now, codeHash, now).run();

  if ((claimed.meta.changes ?? 0) !== 1) {
    return response({ error: "invalid_or_expired_code" }, 401);
  }

  const deviceId = crypto.randomUUID();
  const deviceToken = createToken();
  await env.DB.prepare(
    "INSERT INTO devices (id, user_id, name, token_hash, created_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?)"
  ).bind(deviceId, pairing.user_id, name, await sha256(deviceToken), now, now).run();

  return response({
    device: {
      id: deviceId,
      name
    },
    token: deviceToken,
    tokenType: "Bearer"
  }, 201);
}

async function listDevices(env: Env, userId: number): Promise<Response> {
  const result = await env.DB.prepare(
    "SELECT id, name, created_at, last_seen_at FROM devices WHERE user_id = ? ORDER BY created_at DESC"
  ).bind(userId).all<DeviceRow>();

  return response({ devices: result.results });
}

async function heartbeat(request: Request, env: Env): Promise<Response> {
  const device = await authenticateDevice(request, env);
  if (!device) {
    return response({ error: "unauthorized" }, 401);
  }

  const now = Date.now();
  await env.DB.prepare(
    "UPDATE devices SET last_seen_at = ? WHERE id = ? AND (last_seen_at IS NULL OR last_seen_at < ?)"
  ).bind(now, device.id, now - 15 * 60 * 1000).run();

  return response({ ok: true });
}


async function validateIdentityPublicKey(value: unknown): Promise<string | null> {
  if (typeof value !== "string" || value.length < 80 || value.length > 512 ||
      !/^[A-Za-z0-9_-]+$/.test(value)) return null;
  try {
    const encoded = fromBase64Url(value);
    if (encoded.length < 64 || encoded.length > 384) return null;
    await crypto.subtle.importKey("spki", encoded, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return toBase64Url(encoded);
  } catch {
    return null;
  }
}

async function registerAccountIdentityKey(request: Request, env: Env, userId: number): Promise<Response> {
  const body = await readJson(request);
  const publicKey = await validateIdentityPublicKey(body?.publicKey);
  if (!publicKey) return response({ error: "invalid_public_key" }, 400);
  const existing = await env.DB.prepare(
    "SELECT identity_public_key FROM users WHERE id = ?"
  ).bind(userId).first<{ identity_public_key: string | null }>();
  if (!existing) return response({ error: "account_not_found" }, 404);
  if (existing.identity_public_key) {
    if (existing.identity_public_key !== publicKey) return response({ error: "identity_key_already_registered" }, 409);
    return response({ registered: true, alreadyRegistered: true });
  }
  await env.DB.prepare(
    "UPDATE users SET identity_public_key = ? WHERE id = ? AND identity_public_key IS NULL"
  ).bind(publicKey, userId).run();
  const saved = await env.DB.prepare(
    "SELECT identity_public_key FROM users WHERE id = ?"
  ).bind(userId).first<{ identity_public_key: string | null }>();
  if (saved?.identity_public_key !== publicKey)
    return response({ error: "identity_key_already_registered" }, 409);
  return response({ registered: true }, 201);
}

async function registerDeviceIdentityKey(request: Request, env: Env): Promise<Response> {
  const device = await authenticateDevice(request, env);
  if (!device) return response({ error: "unauthorized" }, 401);
  const body = await readJson(request);
  const publicKey = await validateIdentityPublicKey(body?.publicKey);
  if (!publicKey) return response({ error: "invalid_public_key" }, 400);
  const existing = await env.DB.prepare(
    "SELECT identity_public_key FROM devices WHERE id = ?"
  ).bind(device.id).first<{ identity_public_key: string | null }>();
  if (!existing) return response({ error: "device_not_found" }, 404);
  if (existing.identity_public_key) {
    if (existing.identity_public_key !== publicKey) return response({ error: "identity_key_already_registered" }, 409);
    return response({ registered: true, alreadyRegistered: true });
  }
  await env.DB.prepare(
    "UPDATE devices SET identity_public_key = ? WHERE id = ? AND identity_public_key IS NULL"
  ).bind(publicKey, device.id).run();
  const saved = await env.DB.prepare(
    "SELECT identity_public_key FROM devices WHERE id = ?"
  ).bind(device.id).first<{ identity_public_key: string | null }>();
  if (saved?.identity_public_key !== publicKey)
    return response({ error: "identity_key_already_registered" }, 409);
  return response({ registered: true }, 201);
}

async function getAccountIdentityKey(request: Request, env: Env): Promise<Response> {
  const device = await authenticateDevice(request, env);
  if (!device) return response({ error: "unauthorized" }, 401);
  const account = await env.DB.prepare(
    "SELECT id, identity_public_key FROM users WHERE id = ?"
  ).bind(device.user_id).first<{ id: number; identity_public_key: string | null }>();
  if (!account?.identity_public_key) return response({ error: "identity_key_not_registered" }, 404);
  return response({
    accountId: account.id,
    publicKey: account.identity_public_key,
    algorithm: "ECDSA-P256-SHA256"
  });
}

async function getDeviceIdentityKey(env: Env, userId: number, deviceId: string): Promise<Response> {
  const device = await env.DB.prepare(
    "SELECT identity_public_key FROM devices WHERE id = ? AND user_id = ?"
  ).bind(deviceId, userId).first<{ identity_public_key: string | null }>();
  if (!device) return response({ error: "device_not_found" }, 404);
  if (!device.identity_public_key) return response({ error: "identity_key_not_registered" }, 404);
  return response({ publicKey: device.identity_public_key, algorithm: "ECDSA-P256-SHA256" });
}

async function connectRelay(
  request: Request,
  env: Env,
  deviceId: string
): Promise<Response> {
  if (request.method !== "GET" || request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
    return response({ error: "websocket_upgrade_required" }, 426);
  }

  const device = await authenticateDevice(request, env);
  let role: "agent" | "mobile";
  let userId: number;

  if (device && device.id === deviceId) {
    role = "agent";
    userId = device.user_id;
  } else {
    const sessionUserId = await authenticateSession(request, env);
    if (!sessionUserId) {
      return response({ error: "unauthorized" }, 401);
    }

    const ownedDevice = await env.DB.prepare(
      "SELECT id FROM devices WHERE id = ? AND user_id = ?"
    ).bind(deviceId, sessionUserId).first<{ id: string }>();

    if (!ownedDevice) {
      return response({ error: "device_not_found" }, 404);
    }

    role = "mobile";
    userId = sessionUserId;
  }

  const stub = env.DEVICE_RELAY.get(env.DEVICE_RELAY.idFromName(deviceId));
  const relayHeaders = new Headers(request.headers);
  relayHeaders.delete("Authorization");
  relayHeaders.set("X-Veyon-Internal-Role", role);
  relayHeaders.set("X-Veyon-Internal-User", String(userId));

  return stub.fetch(new Request(request, {
    headers: relayHeaders
  }));
}

async function revokeDevice(
  env: Env,
  userId: number,
  deviceId: string
): Promise<Response> {
  const device = await env.DB.prepare(
    "SELECT id FROM devices WHERE id = ? AND user_id = ?"
  ).bind(deviceId, userId).first<{ id: string }>();

  if (!device) {
    return response({ error: "device_not_found" }, 404);
  }

  await env.DB.prepare(
    "DELETE FROM devices WHERE id = ? AND user_id = ?"
  ).bind(deviceId, userId).run();

  const stub = env.DEVICE_RELAY.get(env.DEVICE_RELAY.idFromName(deviceId));
  await stub.fetch(new Request("https://relay.internal/revoke", {
    method: "POST",
    headers: {
      "X-Veyon-Internal-Action": "revoke"
    }
  }));

  return response({ revoked: true, deviceId });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/health") {
      return response({
        status: "ok",
        service: "Veyon-Mobile Cloud",
        stage: "account-and-enrollment",
        remoteControlEnabled: false
      });
    }

    if (request.method === "POST" && url.pathname === "/v1/accounts/register") {
      return registerAccount(request, env);
    }

    if (request.method === "POST" && url.pathname === "/v1/sessions/challenge") {
      return createLoginChallenge(request, env);
    }

    if (request.method === "POST" && url.pathname === "/v1/sessions") {
      return createSession(request, env);
    }

    if (request.method === "POST" && url.pathname === "/v1/agents/enroll") {
      return enrollAgent(request, env);
    }

    if (request.method === "POST" && url.pathname === "/v1/agents/heartbeat") {
      return heartbeat(request, env);
    }

    if (request.method === "PUT" && url.pathname === "/v1/agents/identity-key") {
      return registerDeviceIdentityKey(request, env);
    }

    if (request.method === "GET" && url.pathname === "/v1/agents/account-identity-key") {
      return getAccountIdentityKey(request, env);
    }

    const relayMatch = /^\/v1\/devices\/([0-9a-f-]{36})\/relay$/i.exec(url.pathname);
    if (relayMatch) {
      return connectRelay(request, env, relayMatch[1]);
    }

    const userId = await authenticateSession(request, env);
    if (!userId) {
      return response({ error: "unauthorized" }, 401);
    }

    if (request.method === "PUT" && url.pathname === "/v1/accounts/identity-key") {
      return registerAccountIdentityKey(request, env, userId);
    }

    const identityDeviceMatch = /^\/v1\/devices\/([0-9a-f-]{36})\/identity-key$/i.exec(url.pathname);
    if (request.method === "GET" && identityDeviceMatch) {
      return getDeviceIdentityKey(env, userId, identityDeviceMatch[1]);
    }

    if (request.method === "POST" && url.pathname === "/v1/pairings") {
      return createPairing(env, userId);
    }

    if (request.method === "GET" && url.pathname === "/v1/devices") {
      return listDevices(env, userId);
    }

    if (request.method === "DELETE" && url.pathname === "/v1/sessions/current") {
      const authorization = request.headers.get("Authorization") || "";
      const match = /^Bearer ([A-Za-z0-9_-]{40,64})$/.exec(authorization);
      if (!match) {
        return response({ error: "unauthorized" }, 401);
      }

      await env.DB.prepare(
        "DELETE FROM sessions WHERE token_hash = ? AND user_id = ?"
      ).bind(await sha256(match[1]), userId).run();

      return response({ loggedOut: true });
    }

    const deviceMatch = /^\/v1\/devices\/([0-9a-f-]{36})$/i.exec(url.pathname);
    if (request.method === "DELETE" && deviceMatch) {
      return revokeDevice(env, userId, deviceMatch[1]);
    }

    return response({ error: "not_found" }, 404);
  }
};

const MAX_RELAY_FRAME_BYTES = 256 * 1024;
const MAX_MOBILE_CONNECTIONS = 4;

interface RelayAttachment {
  role: "agent" | "mobile";
  userId: number;
  connectedAt: number;
}

export class DeviceRelay extends DurableObject<Env> {
  async fetch(request: Request): Promise<Response> {
    const action = request.headers.get("X-Veyon-Internal-Action");

    if (request.method === "POST" && action === "revoke") {
      for (const socket of this.ctx.getWebSockets()) {
        try {
          socket.close(4003, "Device revoked");
        } catch {
          socket.close();
        }
      }
      return response({ revoked: true });
    }

    if (request.method !== "GET") {
      return response({ error: "not_found" }, 404);
    }

    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return response({ error: "websocket_upgrade_required" }, 426);
    }

    const role = request.headers.get("X-Veyon-Internal-Role");
    const userIdValue = request.headers.get("X-Veyon-Internal-User") || "";
    const userId = Number(userIdValue);

    if ((role !== "agent" && role !== "mobile") || !Number.isSafeInteger(userId) || userId < 1) {
      return response({ error: "unauthorized" }, 401);
    }

    if (role === "mobile" && this.ctx.getWebSockets("mobile").length >= MAX_MOBILE_CONNECTIONS) {
      return response({ error: "too_many_mobile_connections" }, 429);
    }

    if (role === "agent") {
      for (const existing of this.ctx.getWebSockets("agent")) {
        try {
          existing.close(4001, "Agent connection replaced");
        } catch {
          existing.close();
        }
      }
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);

    this.ctx.acceptWebSocket(server, [role]);
    const attachment: RelayAttachment = {
      role,
      userId,
      connectedAt: Date.now()
    };
    server.serializeAttachment(attachment);

    return new Response(null, {
      status: 101,
      webSocket: client
    });
  }

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    const attachment = ws.deserializeAttachment() as RelayAttachment | null;

    if (!attachment || (attachment.role !== "agent" && attachment.role !== "mobile")) {
      ws.close(1008, "Invalid connection state");
      return;
    }

    if (typeof message === "string") {
      ws.close(1003, "Binary relay frames only");
      return;
    }

    if (message.byteLength > MAX_RELAY_FRAME_BYTES) {
      ws.close(1009, "Relay frame too large");
      return;
    }

    const targetRole = attachment.role === "agent" ? "mobile" : "agent";
    const recipients = this.ctx.getWebSockets(targetRole);

    for (const recipient of recipients) {
      const recipientState = recipient.deserializeAttachment() as RelayAttachment | null;
      if (!recipientState || recipientState.userId !== attachment.userId) {
        continue;
      }

      if (recipient.readyState === WebSocket.OPEN) {
        try {
          recipient.send(message);
        } catch {
          try {
            recipient.close(1011, "Relay delivery failed");
          } catch {
            recipient.close();
          }
        }
      }
    }
  }

  async webSocketClose(
    ws: WebSocket,
    code: number,
    reason: string,
    wasClean: boolean
  ): Promise<void> {
    if (code >= 1000 && code < 5000 && ![1004, 1005, 1006, 1015].includes(code)) {
      ws.close(code, reason);
    } else {
      ws.close();
    }
  }

  async webSocketError(ws: WebSocket): Promise<void> {
    ws.close(1011, "WebSocket error");
  }
}
