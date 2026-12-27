"use strict";

// Pubkey cache for [RELAY-E2E Phase 2].
//
// The relay calls core's user.lookupPubkeyByApiKey to resolve an
// agent's X-Clawsed-Api-Key → owning user's X25519 pubkey before
// HPKE-encrypting the body. Without a cache every tools/call would
// roundtrip to core for the pubkey lookup, adding ~RTT to every
// agent write. Cache size + TTL are tight: pubkeys rotate rarely,
// API keys revoke independently, and a stale pubkey just produces
// a downstream "PUBKEY_VERSION_MISMATCH" tag-verify failure that
// the relay can recover from with a single bust+refresh.
//
// Public API:
//   getUserPubkey(cfg, apiKey) -> Promise<{ pubkeyX25519, pubkeyVersion, userId }>
//
// Errors propagate from the core HTTP call verbatim (the relay
// surfaces them to the agent as CLAWSED_PUBKEY_LOOKUP_FAILED).

const http = require("http");
const https = require("https");
const { URL } = require("url");

// Per-process LRU. 1024 keys × ~80 bytes per entry ≈ 80 KB upper bound.
// More than enough — even a fleet of agents typically uses one or two
// API keys per user. Evictions only happen on size pressure or TTL.
const MAX_ENTRIES = 1024;
const TTL_MS = 5 * 60 * 1000; // 5 min — see file-level comment.

const cache = new Map(); // apiKey -> { value, expiresAt }

function _touch(key, entry) {
  cache.delete(key);
  cache.set(key, entry);
}

function _trim() {
  while (cache.size > MAX_ENTRIES) {
    const first = cache.keys().next();
    if (first.done) break;
    cache.delete(first.value);
  }
}

function _coreEndpointUrl(cfg) {
  // user.lookupPubkeyByApiKey is a Serverpod method-call RPC, which
  // lives at `cfg.coreRpcUrl` (port 8080) — NOT the MCP /sse+/message
  // transport at `cfg.coreUrl` (port 8082). This mirrors how
  // resolveRelayApiKey targets coreRpcUrl in core_client.js.
  if (!cfg || typeof cfg.coreRpcUrl !== "string" || !cfg.coreRpcUrl) {
    throw new Error("pubkey_cache: cfg.coreRpcUrl missing");
  }
  return new URL(cfg.coreRpcUrl);
}

function _post(coreUrlObj, path, body, timeoutMs) {
  return new Promise((resolve, reject) => {
    const isHttps = coreUrlObj.protocol === "https:";
    const lib = isHttps ? https : http;
    const opts = {
      method: "POST",
      hostname: coreUrlObj.hostname,
      port: coreUrlObj.port || (isHttps ? 443 : 80),
      path: path,
      headers: {
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(body),
        // Serverpod requires its `auth` cookie even for "open" endpoints
        // on some deployments — we don't have one. The endpoint runs as
        // requireLogin=false so this is a no-op header that keeps the
        // request looking conventional in logs.
        "User-Agent": "clawsed-relay/0.1.0",
      },
      timeout: timeoutMs,
    };
    const req = lib.request(opts, (res) => {
      let data = "";
      res.setEncoding("utf8");
      res.on("data", (c) => (data += c));
      res.on("end", () => {
        if (res.statusCode === 200) {
          try {
            return resolve(JSON.parse(data));
          } catch (e) {
            return reject(
              new Error("pubkey_cache: invalid JSON from core: " + e.message)
            );
          }
        }
        return reject(
          new Error(
            "pubkey_cache: core returned HTTP " + res.statusCode + " — " + data
          )
        );
      });
    });
    req.on("timeout", () => {
      req.destroy(new Error("pubkey_cache: lookup timed out after " + timeoutMs + "ms"));
    });
    req.on("error", (e) => reject(e));
    req.write(body);
    req.end();
  });
}

async function getUserPubkey(cfg, apiKey) {
  if (typeof apiKey !== "string" || apiKey.length < 16) {
    throw new Error("pubkey_cache: api key missing or malformed");
  }
  const now = Date.now();
  const existing = cache.get(apiKey);
  if (existing && existing.expiresAt > now) {
    _touch(apiKey, existing);
    return existing.value;
  }

  const coreUrlObj = _coreEndpointUrl(cfg);
  // Serverpod endpoint path: /<endpoint>/<method>.
  const body = JSON.stringify({ apiKey: apiKey });
  const result = await _post(
    coreUrlObj,
    "/user/lookupPubkeyByApiKey",
    body,
    cfg.pubkeyLookupTimeoutMs || 5000
  );

  // Serverpod wraps endpoint responses as the raw return value at root.
  if (
    !result ||
    typeof result.pubkeyX25519 !== "string" ||
    !result.pubkeyX25519 ||
    !Number.isInteger(result.pubkeyVersion)
  ) {
    throw new Error(
      "pubkey_cache: core response missing pubkeyX25519/pubkeyVersion"
    );
  }
  const value = {
    pubkeyX25519: result.pubkeyX25519,
    pubkeyVersion: result.pubkeyVersion,
    userId: result.userId,
  };
  cache.set(apiKey, { value, expiresAt: now + TTL_MS });
  _trim();
  return value;
}

// Manual cache bust — the relay calls this when a downstream
// "PUBKEY_VERSION_MISMATCH" surfaces (the core could not decrypt an
// envelope because it was sealed against a now-stale pubkey: the owner
// rotated their X25519 key after we cached it). We clear EVERY entry
// rather than a single key — the mismatch arrives on the correlated
// upstream result, which no longer carries the originating apiKey, and
// a rotation invalidates every cached pubkey for that user anyway.
// Synchronous: Map.clear() returns before the next seal re-fetches a
// fresh pubkey, so the bust+refresh recovery is race-free.
function bust() {
  cache.clear();
}

module.exports = { getUserPubkey, bust };
