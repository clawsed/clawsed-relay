"use strict";

// Config — secrets ONLY from env. Nothing here is ever logged; the
// summary() helper deliberately reports presence, never values.

const crypto = require("crypto");

function reqHex(name, bytes) {
  const v = process.env[name];
  if (!v) throw new Error(`missing required env ${name}`);
  const buf = Buffer.from(v.trim(), "hex");
  if (buf.length !== bytes) {
    throw new Error(
      `env ${name} must be ${bytes} bytes hex (got ${buf.length})`
    );
  }
  return buf;
}

// Derive the Serverpod API/RPC base URL from the MCP transport URL.
// The MCP `/sse`+`/message` transport lives on the WEB server
// (CLAWSED_CORE_URL, internally :8082). The Serverpod HTTP method-call
// RPC (`mcp.resolveRelayEntity`) targets the API server, which is a
// DIFFERENT port (:8080). Default: same host/scheme as CORE_URL but
// port 8080. Fully overridable via CLAWSED_CORE_RPC_URL.
function deriveRpcUrl(coreUrl) {
  try {
    const u = new URL(coreUrl);
    u.port = "8080";
    u.pathname = "";
    u.search = "";
    u.hash = "";
    return u.toString().replace(/\/+$/, "");
  } catch (_) {
    return coreUrl;
  }
}

function loadConfig(env = process.env) {
  const coreUrl = (env.CLAWSED_CORE_URL || "https://mcp.clawsed.ai").replace(
    /\/+$/,
    ""
  );
  // RPC base for Serverpod method calls (resolveRelayEntity). Separate
  // knob so the /sse+/message proxy path (coreUrl, :8082) is untouched.
  const coreRpcUrl = (env.CLAWSED_CORE_RPC_URL || deriveRpcUrl(coreUrl)).replace(
    /\/+$/,
    ""
  );
  const coreApiKey = env.CLAWSED_CORE_API_KEY;
  if (!coreApiKey) throw new Error("missing required env CLAWSED_CORE_API_KEY");

  const relaySeed = reqHex("CLAWSED_RELAY_SEED_HEX", 32);
  const relaySalt = reqHex("CLAWSED_RELAY_SALT_HEX", 16);

  const port = parseInt(env.CLAWSED_RELAY_PORT || "8787", 10);
  const bind = env.CLAWSED_RELAY_BIND || "0.0.0.0";

  // Number of trusted reverse-proxy hops directly in front of the relay.
  // The real client IP is read from X-Forwarded-For counting THIS many
  // entries from the right (the rightmost = the address our own trusted
  // proxy observed). The leftmost XFF entries are attacker-prependable
  // and must NEVER be trusted. Prod is a single Caddy hop → 1. Override
  // for stacked proxies (e.g. Cloudflare → Caddy → relay = 2). Floored
  // at 1 so a bad/zero env value can never re-expose the spoofable left.
  const xffTrustedHops = Math.max(
    1,
    parseInt(env.CLAWSED_RELAY_XFF_HOPS || "1", 10) || 1
  );

  // Public base URL the relay is reachable at (behind Caddy). The
  // downstream `event: endpoint` MUST be ABSOLUTE: the core emits an
  // absolute URL and some MCP clients (notably Claude Code's native
  // SSE client) never POST back to a relative endpoint, so a relative
  // value silently breaks tool calls (SSE connects, no traffic). The
  // default matches the deployed Caddy vhost; override per deployment.
  const publicUrl = (env.CLAWSED_RELAY_PUBLIC_URL || "https://relay.clawsed.ai")
    .replace(/\/+$/, "");

  // Bounded retry / reconnect tuning (sane defaults; env-overridable).
  const maxUpstreamRetries = parseInt(
    env.CLAWSED_RELAY_MAX_RETRIES || "5",
    10
  );
  const retryBaseMs = parseInt(env.CLAWSED_RELAY_RETRY_BASE_MS || "500", 10);
  const retryMaxMs = parseInt(env.CLAWSED_RELAY_RETRY_MAX_MS || "10000", 10);
  const upstreamTimeoutMs = parseInt(
    env.CLAWSED_RELAY_UPSTREAM_TIMEOUT_MS || "30000",
    10
  );

  // Phase 1 admission and fairness controls. They are deliberately
  // generous by default, but operators can lower them before a relay
  // instance becomes resource-bound.
  const maxConnections = parseInt(
    env.CLAWSED_RELAY_MAX_CONNECTIONS || "10000",
    10
  );
  const ratePerMinute = parseInt(
    env.CLAWSED_RELAY_RATE_PER_MIN || "600",
    10
  );
  const rateBurst = parseInt(
    env.CLAWSED_RELAY_RATE_BURST || "60",
    10
  );
  if (!Number.isSafeInteger(maxConnections) || maxConnections < 1) {
    throw new Error("CLAWSED_RELAY_MAX_CONNECTIONS must be a positive integer");
  }
  if (!Number.isSafeInteger(ratePerMinute) || ratePerMinute < 1) {
    throw new Error("CLAWSED_RELAY_RATE_PER_MIN must be a positive integer");
  }
  if (!Number.isSafeInteger(rateBurst) || rateBurst < 1) {
    throw new Error("CLAWSED_RELAY_RATE_BURST must be a positive integer");
  }

  // Stateful Streamable-HTTP idle cleanup.
  // streamIdleMs: idle duration after which un-DELETEd sessions are swept (default 30m).
  // streamSweepIntervalMs: periodic sweep timer interval (default 1m).
  const streamIdleMs = parseInt(
    env.CLAWSED_RELAY_STREAM_IDLE_MS || "1800000",
    10
  );
  const streamSweepIntervalMs = parseInt(
    env.CLAWSED_RELAY_STREAM_SWEEP_INTERVAL_MS || "60000",
    10
  );
  if (!Number.isSafeInteger(streamIdleMs) || streamIdleMs < 1) {
    throw new Error("CLAWSED_RELAY_STREAM_IDLE_MS must be a positive integer");
  }
  if (!Number.isSafeInteger(streamSweepIntervalMs) || streamSweepIntervalMs < 1) {
    throw new Error("CLAWSED_RELAY_STREAM_SWEEP_INTERVAL_MS must be a positive integer");
  }

  // Legacy downstream SSE heartbeat. Node clamps delays above its timer
  // limit to 1 ms, so reject those values along with invalid intervals.
  const downstreamPingMs = Number(env.CLAWSED_RELAY_DOWNSTREAM_PING_MS ?? "25000");
  if (!Number.isSafeInteger(downstreamPingMs) || downstreamPingMs < 1 || downstreamPingMs > 0x7fffffff) {
    throw new Error("CLAWSED_RELAY_DOWNSTREAM_PING_MS must be an integer between 1 and 2147483647");
  }

  // [RELAY-E2E Phase 2] HPKE write-tool body sealing master switch.
  // Default OFF so prod is byte-identical to pre-Phase-2 behaviour
  // until Phase 3 (core server tolerance) ships. Flip to "1" via
  // CLAWSED_RELAY_E2E_ENABLED once the dashboard + core handle the
  // {_hpke: ...} arguments shape.
  const e2eEnabled = env.CLAWSED_RELAY_E2E_ENABLED === "1";
  // Pubkey lookup HTTP timeout — cache is 5 min so first-lookup is
  // the only place this fires per agent connection. Short by design.
  const pubkeyLookupTimeoutMs = parseInt(
    env.CLAWSED_RELAY_PUBKEY_LOOKUP_TIMEOUT_MS || "5000",
    10
  );

  return {
    coreUrl, // /sse+/message MCP transport (e.g. http://core.internal:8082)
    coreRpcUrl, // Serverpod method-call RPC (e.g. http://core.internal:8080)
    coreApiKey, // upstream bearer (NEVER logged)
    relaySeed, // Buffer(32) — relay idv1 ikm (NEVER logged)
    relaySalt, // Buffer(16) — relay idv1 salt (NEVER logged)
    port,
    bind,
    xffTrustedHops, // trusted proxy hops; client IP = Nth XFF entry from right
    publicUrl, // ABSOLUTE downstream endpoint base (Caddy vhost)
    maxUpstreamRetries,
    retryBaseMs,
    retryMaxMs,
    upstreamTimeoutMs,
    maxConnections,
    ratePerMinute,
    rateBurst,
    streamIdleMs,
    streamSweepIntervalMs,
    downstreamPingMs,
    // [RELAY-E2E Phase 2]
    e2eEnabled,
    pubkeyLookupTimeoutMs,
  };
}

// sha256 of the bearer presented by an external agent — this hash is
// what we send to the core's resolveRelayEntity (NEVER the raw bearer).
function relayKeyHash(bearer) {
  return crypto.createHash("sha256").update(bearer, "utf8").digest("hex");
}

// Safe-to-log presence summary (no secret values, ever).
function summary(cfg) {
  return {
    coreUrl: cfg.coreUrl,
    coreRpcUrl: cfg.coreRpcUrl,
    publicUrl: cfg.publicUrl,
    port: cfg.port,
    bind: cfg.bind,
    coreApiKey: cfg.coreApiKey ? "set" : "MISSING",
    relaySeed: cfg.relaySeed ? "set(32B)" : "MISSING",
    relaySalt: cfg.relaySalt ? "set(16B)" : "MISSING",
    maxUpstreamRetries: cfg.maxUpstreamRetries,
    maxConnections: cfg.maxConnections,
    ratePerMinute: cfg.ratePerMinute,
    rateBurst: cfg.rateBurst,
  };
}

module.exports = { loadConfig, relayKeyHash, summary };
