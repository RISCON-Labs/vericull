// SPDX-License-Identifier: MIT OR Apache-2.0

const RECORD_KEY = "token";
const RL_KEY = "ratelimit";
const TOKEN_ID_RE = /^tkn_[0-9a-f]{16}$/;
const RL_KEY_RE = /^rl:[a-z0-9_.:-]{1,96}$/i;

function protocolError(status, error) {
  return Response.json({ ok: false, status, error }, { status });
}

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

// Each token ID (or rate-limit bucket) has one Durable Object. State reads and writes share its storage transaction.
export class VericullTokenStore {
  constructor(state, env) {
    this.storage = state.storage;
    this.legacyStore = env.VERICULL_STORE;
  }

  async initialize(record) {
    const expiresAt = Date.parse(record.expires_at);
    if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) return false;
    return this.storage.transaction(async (txn) => {
      if (await txn.get(RECORD_KEY)) return false;
      await txn.put(RECORD_KEY, record);
      await this.storage.setAlarm(expiresAt);
      return true;
    });
  }

  // Explicit protocol: POST /issue, POST /lookup, POST /revoke, POST /ratelimit.
  // Unknown routes, other methods and ill-typed fields are refused without side effects.
  async fetch(request) {
    const path = new URL(request.url).pathname;
    if (path !== "/issue" && path !== "/lookup" && path !== "/revoke" && path !== "/ratelimit") {
      return protocolError(404, "unknown_operation");
    }
    if (request.method !== "POST") return protocolError(405, "method_not_allowed");
    let body;
    try {
      body = await request.json();
    } catch {
      return protocolError(400, "invalid_json");
    }
    if (!isPlainObject(body)) return protocolError(400, "invalid_body");

    if (path === "/ratelimit") {
      if (Object.keys(body).some((k) => k !== "key" && k !== "limit" && k !== "windowSec")) {
        return protocolError(400, "unexpected_fields");
      }
      const { key, limit, windowSec } = body;
      if (typeof key !== "string" || !RL_KEY_RE.test(key)) return protocolError(400, "invalid_ratelimit_key");
      if (!Number.isInteger(limit) || limit < 1 || limit > 100000) return protocolError(400, "invalid_limit");
      if (!Number.isInteger(windowSec) || windowSec < 1 || windowSec > 86400) {
        return protocolError(400, "invalid_window_sec");
      }
      const nowMs = Date.now();
      const windowMs = windowSec * 1000;
      const result = await this.storage.transaction(async (txn) => {
        const cur = await txn.get(RL_KEY);
        let state = cur && Number.isFinite(cur.resetAtMs) && cur.resetAtMs > nowMs
          ? cur
          : { count: 0, resetAtMs: nowMs + windowMs };
        if (state.count >= limit) {
          const retryAfterSec = Math.max(1, Math.ceil((state.resetAtMs - nowMs) / 1000));
          return {
            ok: false,
            status: 429,
            error: "rate_limit_exceeded",
            limit,
            remaining: 0,
            retry_after_sec: retryAfterSec,
          };
        }
        state = { count: state.count + 1, resetAtMs: state.resetAtMs };
        await txn.put(RL_KEY, state);
        await this.storage.setAlarm(state.resetAtMs + 5000);
        return {
          ok: true,
          status: 200,
          limit,
          remaining: Math.max(0, limit - state.count),
          reset_at_ms: state.resetAtMs,
        };
      });
      return Response.json(result, { status: result.status });
    }

    const { tokenId, record, consume } = body;
    if (typeof tokenId !== "string" || !TOKEN_ID_RE.test(tokenId)) return protocolError(400, "invalid_token_id");

    if (path === "/issue") {
      if (Object.keys(body).some((k) => k !== "tokenId" && k !== "record")) {
        return protocolError(400, "unexpected_fields");
      }
      if (
        !isPlainObject(record) ||
        record.token_id !== tokenId ||
        typeof record.expires_at !== "string" ||
        !Number.isInteger(record.quota_total) ||
        !Number.isInteger(record.calls_used)
      ) {
        return protocolError(400, "invalid_record");
      }
      const created = await this.initialize(record);
      return Response.json({ ok: created }, { status: created ? 201 : 409 });
    }

    if (path === "/revoke") {
      if (Object.keys(body).some((k) => k !== "tokenId")) {
        return protocolError(400, "unexpected_fields");
      }
      if (!(await this.storage.get(RECORD_KEY)) && this.legacyStore) {
        const legacy = await this.legacyStore.get(`token:${tokenId}`);
        if (legacy) await this.initialize(JSON.parse(legacy));
      }
      const result = await this.storage.transaction(async (txn) => {
        const token = await txn.get(RECORD_KEY);
        if (!token) return { ok: false, status: 401, error: "token_not_found" };
        if (Date.parse(token.expires_at) <= Date.now()) {
          return { ok: false, status: 401, error: "token_expired" };
        }
        if (!token.revoked) {
          token.revoked = true;
          token.revoked_at = new Date().toISOString();
          await txn.put(RECORD_KEY, token);
        }
        return { ok: true, status: 200, token_id: token.token_id, revoked: true, revoked_at: token.revoked_at };
      });
      return Response.json(result, { status: result.status });
    }

    if (Object.keys(body).some((k) => k !== "tokenId" && k !== "consume")) {
      return protocolError(400, "unexpected_fields");
    }
    if (consume !== undefined && typeof consume !== "boolean") return protocolError(400, "invalid_consume");

    // Import pre-existing v4 token records once. All subsequent writes go to the object.
    if (!(await this.storage.get(RECORD_KEY)) && this.legacyStore) {
      const legacy = await this.legacyStore.get(`token:${tokenId}`);
      if (legacy) await this.initialize(JSON.parse(legacy));
    }

    const result = await this.storage.transaction(async (txn) => {
      const token = await txn.get(RECORD_KEY);
      if (!token) return { ok: false, status: 401, error: "token_not_found" };
      if (Date.parse(token.expires_at) <= Date.now()) {
        return { ok: false, status: 401, error: "token_expired" };
      }
      if (token.revoked) return { ok: false, status: 401, error: "token_revoked" };
      if (consume === true) {
        if (token.calls_used >= token.quota_total) {
          return { ok: false, status: 429, error: "token_quota_exhausted", record: token };
        }
        token.calls_used += 1;
        token.last_used_at = new Date().toISOString();
        await txn.put(RECORD_KEY, token);
      }
      return { ok: true, record: token, quota_remaining: token.quota_total - token.calls_used };
    });
    return Response.json(result, { status: result.status ?? 200 });
  }

  async alarm() {
    await this.storage.deleteAll();
  }
}
