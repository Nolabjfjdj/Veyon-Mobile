import { DurableObject } from "cloudflare:workers";

interface UserRow {
  id: number;
  username: string;
  password_salt: string;
  password_hash: string;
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

export interface Env {
  DB: D1Database;
  DEVICE_RELAY: DurableObjectNamespace<DeviceRelay>;
}

const SESSION_LIFETIME = 30 * 24 * 60 * 60 * 1000;
const PAIRING_LIFETIME = 5 * 60 * 1000;
const PASSWORD_ITERATIONS = 210000;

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
  const declaredLength = Number(request.headers.get("Content-Length") || 0);
  if (declaredLength > 8192) {
    return null;
  }

  try {
    const raw = await request.text();
    if (raw.length > 8192) {
      return null;
    }
    const value: unknown = JSON.parse(raw);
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

async function derivePassword(password: string, salt: Uint8Array): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: PASSWORD_ITERATIONS,
      hash: "SHA-256"
    },
    key,
    256
  );
  return new Uint8Array(bits);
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

  return true;
}

async function registerAccount(request: Request, env: Env): Promise<Response> {
  if (!await allowAttempt(request, env, "register", 5, 60 * 60 * 1000)) {
    return response({ error: "rate_limited" }, 429);
  }

  const body = await readJson(request);
  const username = typeof body?.username === "string" ? body.username.trim().toLowerCase() : "";
  const password = typeof body?.password === "string" ? body.password : "";

  if (!/^[a-z0-9_]{3,32}$/.test(username) || password.length < 12 || password.length > 128) {
    return response({
      error: "invalid_input",
      message: "Username must contain 3 to 32 lowercase letters, numbers or underscores. Password must contain 12 to 128 characters."
    }, 400);
  }

  const salt = randomBytes(16);
  const passwordHash = await derivePassword(password, salt);

  try {
    await env.DB.prepare(
      "INSERT INTO users (username, password_salt, password_hash, created_at) VALUES (?, ?, ?, ?)"
    ).bind(username, toBase64Url(salt), toBase64Url(passwordHash), Date.now()).run();
  } catch {
    return response({ error: "username_unavailable" }, 409);
  }

  return response({ created: true }, 201);
}

async function createSession(request: Request, env: Env): Promise<Response> {
  if (!await allowAttempt(request, env, "login", 10, 15 * 60 * 1000)) {
    return response({ error: "rate_limited" }, 429);
  }

  const body = await readJson(request);
  const username = typeof body?.username === "string" ? body.username.trim().toLowerCase() : "";
  const password = typeof body?.password === "string" ? body.password : "";

  if (!username || !password || password.length > 128) {
    return response({ error: "invalid_credentials" }, 401);
  }

  const user = await env.DB.prepare(
    "SELECT id, username, password_salt, password_hash FROM users WHERE username = ?"
  ).bind(username).first<UserRow>();

  if (!user) {
    return response({ error: "invalid_credentials" }, 401);
  }

  const salt = fromBase64Url(user.password_salt);
  const expected = fromBase64Url(user.password_hash);
  const actual = await derivePassword(password, salt);

  if (!constantTimeEqual(actual, expected)) {
    return response({ error: "invalid_credentials" }, 401);
  }

  const token = createToken();
  const now = Date.now();
  await env.DB.prepare(
    "INSERT INTO sessions (user_id, token_hash, created_at, expires_at) VALUES (?, ?, ?, ?)"
  ).bind(user.id, await sha256(token), now, now + SESSION_LIFETIME).run();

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

async function createPairing(request: Request, env: Env, userId: number): Promise<Response> {
  const code = String(Math.floor(Math.random() * 100000000)).padStart(8, "0");
  const now = Date.now();

  await env.DB.prepare(
    "INSERT INTO pairing_codes (code_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)"
  ).bind(await sha256(code), userId, now, now + PAIRING_LIFETIME).run();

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

  const codeHash = await sha256(code);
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

  await env.DB.prepare(
    "UPDATE devices SET last_seen_at = ? WHERE id = ?"
  ).bind(Date.now(), device.id).run();

  return response({ ok: true });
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

    if (request.method === "POST" && url.pathname === "/v1/sessions") {
      return createSession(request, env);
    }

    if (request.method === "POST" && url.pathname === "/v1/agents/enroll") {
      return enrollAgent(request, env);
    }

    if (request.method === "POST" && url.pathname === "/v1/agents/heartbeat") {
      return heartbeat(request, env);
    }

    const userId = await authenticateSession(request, env);
    if (!userId) {
      return response({ error: "unauthorized" }, 401);
    }

    if (request.method === "POST" && url.pathname === "/v1/pairings") {
      return createPairing(request, env, userId);
    }

    if (request.method === "GET" && url.pathname === "/v1/devices") {
      return listDevices(env, userId);
    }

    return response({ error: "not_found" }, 404);
  }
};

export class DeviceRelay extends DurableObject<Env> {
  async fetch(): Promise<Response> {
    return response(
      {
        error: "relay_not_enabled",
        message: "The authenticated encrypted relay will be added after the agent protocol is implemented."
      },
      503
    );
  }
}
