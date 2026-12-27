"use strict";

// Clawsed hosted-relay — thin HTTP/SSE signing proxy.
//
// External agent  --HTTPS (X-Clawsed-Relay-Key: <per-entity bearer>)-->
//   relay  --(resolve entity by sha256(bearer))-->  core
//   relay  --SSE/POST with the core API key + idv1 signature-->  core
//
// Per downstream JSON-RPC initialize / tools/call the relay stamps:
//   params._meta.clawsedRelayEntity = "<entityId>"   (a string)
//   params._meta.clawsedIdentity    = <§4 envelope>   (relay keypair)
//
// PER-CLIENT-UPSTREAM MODEL (contract-critical — see
// project_hosted_relay_deployed). The core scopes the idv1 §5 nonce
// per (coreKeyId, sessionId) — each SSE channel has its OWN single-use
// rolling chain. So every downstream client gets its OWN upstream
// connection → its OWN core sessionId → its OWN independent nonce
// chain. (A single shared upstream collapsed every client onto one
// sessionId+nonce, so any second stream / reconnect / health probe
// desynced it → nonce_replayed.) Within ONE client the §5 nonce is
// still single-use+rolling, so that client's id-bearing requests are
// SERIALIZED: sign → post → await the correlated result (upstream.js
// rolls the nonce off result._meta.identityNonce) → release → next.
//
// Legacy-SSE: a JSON-RPC response fans over the upstream SSE stream;
// the upstream POST is only an ack. We correlate by request `id`.
//
// Node stdlib only. Secrets only via env; never logged.

const http = require("http");
const crypto = require("crypto");
const { URL } = require("url");

const { loadConfig, relayKeyHash, summary } = require("./config.js");
const log = require("./log.js");
const { Upstream } = require("./upstream.js");
const {
  resolveRelayEntity,
  resolveRelayApiKey,
} = require("./core_client.js");
const signer = require("./idv1_signer.js");
const hpke = require("./hpke_seal.js");
const pubkeyCache = require("./pubkey_cache.js");
const { clientIp } = require("./clientIp.js");

// [RELAY-E2E Phase 2] Tools/call names whose `arguments.text` field
// carries plaintext memo content the dashboard ultimately encrypts.
// HPKE-sealing the body field here means the core server never sees
// the cleartext — it only routes an opaque envelope back to the
// dashboard via WS. Other args (thread, kind, contextId) stay plain
// because the core needs them for routing/queueing.
//
// Tools NOT in this set forward byte-identical to before (status
// queries, recall, list_contexts, etc.). Recall responses are
// dashboard-→-server-→-relay-→-agent and would need a symmetric
// seal step at the dashboard end; that ships in a follow-on.
const E2E_WRITE_TOOLS = new Set([
  "clawsed_agent_remember",
  "clawsed_agent_belief_upsert",
  "clawsed_agent_journal_mistake",
  "clawsed_agent_topic_upsert",
  "clawsed_store_memory",
  "clawsed_update_memory",
]);

const E2E_RESPONSE_TOOLS = new Set([
  ...E2E_WRITE_TOOLS,
  "clawsed_agent_ask",
  "clawsed_agent_ask_result",
  "clawsed_recall_chat",
]);

function _wipeEntryReplyKey(entry) {
  if (entry && entry.replyKey && typeof entry.replyKey.wipe === "function") {
    try {
      entry.replyKey.wipe();
    } catch (_) {}
    entry.replyKey = null;
  }
}

function _respFailClosedError(id, code) {
  return {
    jsonrpc: "2.0",
    id: id !== undefined ? id : null,
    error: {
      code: -32020,
      message: code,
    },
  };
}

function _unwrapSealedResponse(obj, replyKey) {
  if (obj && obj.error != null && obj.result === undefined) {
    return obj;
  }
  const id = obj && obj.id;
  const r = obj && obj.result;
  if (!r || typeof r !== "object" || Array.isArray(r)) {
    return _respFailClosedError(id, "CLAWSED_RELAY_RESP_PLAINTEXT_REJECTED");
  }
  if (
    !Array.isArray(r.content) ||
    r.content.length !== 1 ||
    !r.content[0] ||
    typeof r.content[0] !== "object" ||
    r.content[0].type !== "text" ||
    typeof r.content[0].text !== "string"
  ) {
    return _respFailClosedError(id, "CLAWSED_RELAY_RESP_PLAINTEXT_REJECTED");
  }
  const rawText = r.content[0].text;
  if (rawText.startsWith("RELAY_SEAL_FAILED")) {
    return _respFailClosedError(id, "CLAWSED_RELAY_RESP_SEAL_FAILED");
  }
  let wire;
  try {
    wire = JSON.parse(rawText);
  } catch (_) {
    return _respFailClosedError(id, "CLAWSED_RELAY_RESP_PLAINTEXT_REJECTED");
  }
  if (
    !wire ||
    typeof wire !== "object" ||
    Array.isArray(wire) ||
    !wire._hpke_resp ||
    typeof wire._hpke_resp !== "object" ||
    Array.isArray(wire._hpke_resp)
  ) {
    return _respFailClosedError(id, "CLAWSED_RELAY_RESP_PLAINTEXT_REJECTED");
  }
  let plaintext;
  try {
    plaintext = hpke.openResponse(wire, replyKey);
  } catch (_) {
    return _respFailClosedError(id, "CLAWSED_RELAY_RESP_UNSEAL_FAILED");
  }
  const nextResult = {
    content: [{ type: "text", text: plaintext }],
  };
  if (r._meta && typeof r._meta === "object" && !Array.isArray(r._meta)) {
    nextResult._meta = r._meta;
  }
  if (typeof r.isError === "boolean") {
    nextResult.isError = r.isError;
  }
  return {
    jsonrpc: "2.0",
    id,
    result: nextResult,
  };
}

// Namespace boundary: `tools/list` advertises UNPREFIXED public names, so
// clients call e.g. `store_memory` / `authenticate`; the relay's internal
// sets/branches key on the canonical `clawsed_` id. Normalize a name to
// its internal form for COMPARISON ONLY — the forwarded frame keeps the
// wire name unchanged (the core idv1 `rqh` is signed/verified over the
// wire name). A name already prefixed (or non-string) is returned as-is.
function canonToolName(n) {
  return typeof n === "string" && n && !n.startsWith("clawsed_")
    ? "clawsed_" + n
    : n;
}

const RELAY_KEY_HEADER = "x-clawsed-relay-key";
// F12 — the per-`McpApiKey` "relay-signed" credential. The SAME
// header agents already use for the DIRECT-core path
// (`X-Clawsed-Api-Key`); when an owner has opted a key into
// relay-signed in the Connect tab, that ONE credential also works at
// the relay (no separate per-entity bearer). When BOTH headers are
// present this one WINS (it is the new, one-credential model — the
// legacy entity bearer is the fallback).
const API_KEY_HEADER = "x-clawsed-api-key";
// Owner-issued named-session token. Optional: absent → calls land as
// CLAWSED_OWNER_SESSION_PENDING at the core until the owner approves
// + names the session and the agent re-registers with this header.
const OWNER_SESSION_HEADER = "x-clawsed-session-id";
const SIGNED_METHODS = new Set(["initialize", "tools/call"]);

// Extract the genuine client IP from an X-Forwarded-For header value by
// reading the Nth entry FROM THE RIGHT — the last (trusted-proxy) hop —
// never the leftmost entry. XFF is appended-to by each proxy in the
// path, so the LEFT entries are wholly attacker-controllable: a client
// can send `X-Forwarded-For: 1.2.3.4` and a naive `split(",")[0]` would
// hand back that forged value. The rightmost entries are the addresses
// our OWN trusted infrastructure observed and appended, so we count
// `depth` hops in from the right.
//
//   depth=1  → entries[len-1] (the address the immediately-trusted
//              proxy, e.g. Caddy, saw the connection come from)
//   depth=N  → entries[len-N]
//
// Returns null when the header is absent/empty OR when `depth` exceeds
// the number of entries present. An out-of-range hop MUST return null
// rather than fall through to a lower (spoofable) index — otherwise an
// attacker could shrink the entry count to expose a forged left entry.
function clientIpFromXff(xffHeaderValue, depth = 1) {
  if (typeof xffHeaderValue !== "string") return null;
  const hops = depth | 0;
  if (hops < 1) return null;
  const entries = xffHeaderValue
    .split(",")
    .map((e) => e.trim())
    .filter((e) => e.length > 0);
  const idx = entries.length - hops;
  if (idx < 0) return null;
  return entries[idx];
}

// F13 — capture the MAX non-secret context obtainable about the
// downstream agent's connection to THIS relay, ONCE at SSE-open. The
// relay sits behind Caddy, so the core can NEVER measure the real
// client itself; this snapshot is the only place that identity exists.
// Stamped INSIDE the rqh-signed body by ClientSession._stamp (so it is
// tamper-evident — same trust model as clawsedRelayEntity). Every field
// is best-effort + may be empty (the popup degrades gracefully) and is
// strictly NON-secret: the relay / api-key / owner-session bearer
// headers are explicitly EXCLUDED so a credential can never ride this.
function snapshotObservedCtx(req, cfg) {
  try {
    const h = (n) => {
      const v = req.headers[n];
      if (Array.isArray(v)) return v.join(", ").trim();
      return typeof v === "string" ? v.trim() : "";
    };
    // Real client IP. The relay is behind a trusted reverse proxy
    // (Caddy in prod), so resolve the genuine client address through the
    // single hardened resolver (./clientIp.js): it reads X-Forwarded-For
    // from the RIGHT (TRUSTED_PROXY_HOPS) — never the attacker-prependable
    // left — and fails safe to the raw socket peer when XFF is absent,
    // too short, or proxy-trust is disabled.
    const ip = clientIp(req, cfg) || "";
    // Notable, NON-secret request headers (never the relay/api-key/
    // owner-session credential headers — those are deliberately omitted).
    const NOTABLE = [
      "user-agent",
      "x-forwarded-for",
      "x-real-ip",
      "x-forwarded-proto",
      "x-forwarded-host",
      "host",
      "origin",
      "referer",
      "accept",
      "accept-language",
      "accept-encoding",
      "x-clawsed-instance-label",
      "x-clawsed-tls-fingerprint",
      "x-clawsed-agent",
      "cf-connecting-ip",
      "cf-ipcountry",
      "cf-ray",
    ];
    const headers = {};
    for (const n of NOTABLE) {
      const v = h(n);
      if (v) headers[n] = v;
    }
    // TLS / SNI / ALPN if the socket terminated TLS at the relay (it
    // usually does NOT — Caddy terminates — but capture it when present
    // so a direct-TLS deploy still surfaces it). Best-effort, guarded.
    const s = req.socket || {};
    let tls = {};
    try {
      if (typeof s.getCipher === "function") {
        const c = s.getCipher();
        if (c && c.name) tls.cipher = String(c.name);
        if (c && c.version) tls.tlsVersion = String(c.version);
      }
      if (typeof s.getProtocol === "function") {
        const p = s.getProtocol();
        if (p) tls.protocol = String(p);
      }
      if (s.servername) tls.sni = String(s.servername);
      if (s.alpnProtocol) tls.alpn = String(s.alpnProtocol);
    } catch (_) {}
    if (Object.keys(tls).length === 0) tls = undefined;
    // F13 max-fidelity identity (additive, NON-secret, SPOOFABLE by
    // nature — the owner explicitly wants every available descriptor
    // forwarded regardless). Every inbound `x-clawsed-agent-<field>`
    // header the downstream listener chose to send is mirrored
    // verbatim into ctx.agent. Generic by design: the listener can add
    // descriptors with ZERO relay change. The credential headers live
    // under DIFFERENT prefixes (x-clawsed-api-key / x-clawsed-relay-key
    // / the owner-session header) so they can never land here; we also
    // hard-skip any agent sub-key that smells like a secret. Absent ⇒
    // ctx.agent omitted ⇒ frame byte-identical (identical contract to
    // `tls` above), so the armed / idv1-signed path is untouched.
    const AGENT_PREFIX = "x-clawsed-agent-";
    const agent = {};
    for (const rawName of Object.keys(req.headers)) {
      const name = String(rawName).toLowerCase();
      if (!name.startsWith(AGENT_PREFIX)) continue;
      const sub = name.slice(AGENT_PREFIX.length);
      if (!sub) continue;
      if (/key|secret|token|bearer|auth|pass|cred/.test(sub)) continue;
      const val = h(name);
      if (!val) continue;
      const key = sub.replace(/-([a-z0-9])/g, (_m, c) => c.toUpperCase());
      agent[key] = val.length > 512 ? val.slice(0, 512) : val;
    }
    const ctx = {
      // Mirrors the core's _idv1ObservedCtx shape (ip / clientInfoName /
      // firstSeenAt) so the existing access-dialog observed-context
      // renderer can show it with no new pipeline, PLUS the richer
      // relay-only fields under their own keys.
      ip: ip,
      userAgent: h("user-agent"),
      clientInfoName: h("x-clawsed-instance-label"),
      tlsFp: h("x-clawsed-tls-fingerprint"),
      headers: headers,
      connectedAt: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
      firstSeenAt: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
      // Authoritative relay node = the configured publicUrl (not the
      // spoofable Host header); fall back to Host only if unset.
      relayNode:
        (cfg && typeof cfg.publicUrl === "string" && cfg.publicUrl) ||
        (req.headers.host ? String(req.headers.host) : ""),
      via: "clawsed-relay",
    };
    if (tls) ctx.tls = tls;
    if (Object.keys(agent).length) ctx.agent = agent;
    return ctx;
  } catch (_) {
    // Never let context capture break the connection.
    return null;
  }
}

// [RELAY-E2E Phase 2] Detect a downstream "PUBKEY_VERSION_MISMATCH" —
// the core could not decrypt an HPKE envelope because it was sealed
// against a pubkey that has since rotated. The core can surface it
// either as a JSON-RPC error or embedded inside a result payload, so
// scan both defensively. Used to trigger a single pubkeyCache.bust()
// so the next write re-fetches the fresh pubkey and re-seals.
function _isPubkeyVersionMismatch(obj) {
  if (!obj || typeof obj !== "object") return false;
  try {
    if (obj.error && /PUBKEY_VERSION_MISMATCH/.test(JSON.stringify(obj.error)))
      return true;
    if (obj.result && /PUBKEY_VERSION_MISMATCH/.test(JSON.stringify(obj.result)))
      return true;
  } catch (_) {}
  return false;
}

function jsonError(res, status, code, message, data) {
  const body = JSON.stringify({
    error: { code, message, data: data || null },
  });
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(body),
  });
  res.end(body);
}

// Send a JSON error envelope and cleanly close the exchange. [body] is the
// already-shaped payload (e.g. { error, code }), serialized verbatim with
// the same application/json + Content-Length framing as [jsonError]. Any
// still-streaming inbound request body is drained (resumed → discarded) so
// the client reliably receives this response instead of a TCP reset.
function sendError(res, statusCode, body) {
  const payload = JSON.stringify(body);
  const req = res.req;
  if (req && !req.readableEnded && !req.destroyed) {
    try {
      if (typeof req.unpipe === "function") req.unpipe();
      req.resume(); // discard the remainder of the inbound body
    } catch (_) {}
  }
  res.writeHead(statusCode, {
    "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(payload),
  });
  res.end(payload);
}

// Phase 1 token buckets are intentionally process-local. Phase 2's
// consistent-hash affinity keeps one entity on one relay instance, so this
// becomes effectively per-entity-global without a shared store or dependency.
const MILLISECONDS_PER_MINUTE = 60 * 1000;
class TokenBucketLimiter {
  constructor(cfg) {
    this.ratePerMinute = cfg.ratePerMinute;
    this.burst = cfg.rateBurst;
    // An entity may hold at most one active SSE connection after affinity;
    // cap retained idle identities by the independently-configurable
    // connection ceiling so this Map cannot grow without bound.
    this.maxBuckets = cfg.maxConnections;
    // Once a bucket could have refilled its entire burst, deleting it is
    // semantically identical to creating a new full bucket on its next use.
    this.idleMs = Math.ceil(
      (this.burst * MILLISECONDS_PER_MINUTE) / this.ratePerMinute
    );
    this.buckets = new Map(); // hash-or-id -> { tokens, updatedAt, seenAt }
  }

  _sweep(now) {
    for (const [key, bucket] of this.buckets) {
      if (now - bucket.seenAt >= this.idleMs) this.buckets.delete(key);
    }
  }

  take(key, now = Date.now()) {
    this._sweep(now);
    let bucket = this.buckets.get(key);
    if (!bucket) {
      while (this.buckets.size >= this.maxBuckets) {
        const oldest = this.buckets.keys().next();
        if (oldest.done) break;
        this.buckets.delete(oldest.value);
      }
      bucket = { tokens: this.burst, updatedAt: now, seenAt: now };
    } else {
      this.buckets.delete(key); // Map order is the bounded LRU order.
      const elapsedMs = Math.max(0, now - bucket.updatedAt);
      bucket.tokens = Math.min(
        this.burst,
        bucket.tokens + (elapsedMs * this.ratePerMinute) / MILLISECONDS_PER_MINUTE
      );
      bucket.updatedAt = now;
      bucket.seenAt = now;
    }
    this.buckets.set(key, bucket);

    if (bucket.tokens < 1) {
      return {
        allowed: false,
        retryAfterMs: Math.max(
          1,
          Math.ceil(((1 - bucket.tokens) * MILLISECONDS_PER_MINUTE) / this.ratePerMinute)
        ),
      };
    }
    bucket.tokens -= 1;
    return { allowed: true, retryAfterMs: 0 };
  }
}

// One external client: its OWN upstream connection (own core
// sessionId → own §5 nonce chain), its own downstream SSE, its own
// serialized forward queue. Fully isolated from every other client.
class ClientSession {
  // [entity] is the legacy per-entity scope label
  // ({ entityId, ... }) for the X-Clawsed-Relay-Key path; null in the
  // F12 api-key path. [apiKeyId] is the resolved mcp_api_keys.id for
  // the F12 X-Clawsed-Api-Key path; null in the legacy entity path.
  // EXACTLY ONE of the two is non-null. The shared signing keyObjs
  // and owner-session handling are IDENTICAL in both modes.
  constructor(
    cfg,
    keyObjs,
    entity,
    downstreamRes,
    ownerSessionToken,
    apiKeyId,
    observedCtx,
    rawApiKey,
    rateLimiter,
    rateKey
  ) {
    this.cfg = cfg;
    this.keyObjs = keyObjs;
    // The key is a SHA-256 bearer hash on the legacy path, never the
    // bearer itself. API-key sessions use only the resolved numeric id.
    this._rateLimiter = rateLimiter || null;
    this._rateKey = typeof rateKey === "string" && rateKey ? rateKey : null;
    this.entity = entity; // { entityId, scopesJson, enabled } | null
    // F13 — max-fidelity, NON-secret snapshot of the downstream agent's
    // connection to THIS relay, captured ONCE at SSE-open from the
    // inbound HTTP request (see [snapshotObservedCtx]). It is stamped
    // INSIDE the rqh-signed body by [_stamp] (tamper-evident — covered
    // by the idv1 signature, identical trust model to clawsedRelayEntity
    // / clawsedOwnerSession) so the core can surface the REAL client
    // identity (the relay is behind Caddy, so the core never sees it
    // directly) onto the F13 access-request popup. Never contains a
    // credential (the relay/api-key/owner-session bearers are explicitly
    // excluded by the snapshot helper). Plain object | null.
    this.observedCtx =
      observedCtx && typeof observedCtx === "object" ? observedCtx : null;
    // F12 — resolved mcp_api_keys.id (number) | null. When set, _stamp
    // sets params._meta.clawsedRelayApiKey = this value INSTEAD of
    // clawsedRelayEntity (never both).
    this.apiKeyId =
      typeof apiKeyId === "number" && apiKeyId > 0 ? apiKeyId : null;
    // Raw X-Clawsed-Api-Key from this client's SSE open. Used to fetch the
    // owning user's X25519 pubkey and as this session's upstream transport
    // credential; never logged. The numeric apiKeyId still rides INSIDE the
    // rqh-signed body via clawsedRelayApiKey. Null on the legacy path.
    this._rawApiKey =
      typeof rawApiKey === "string" && rawApiKey.trim()
        ? rawApiKey.trim()
        : null;
    // Raw owner-issued session token (or null). Stamped into the
    // SIGNED body so the core can resolve the named session by hash;
    // never logged (it is a credential).
    this.ownerSessionToken =
      typeof ownerSessionToken === "string" && ownerSessionToken.trim()
        ? ownerSessionToken.trim()
        : null;
    this.res = downstreamRes;
    // The raw agent key is admitted only after resolveRelayApiKey verified
    // found + enabled + relaySigned at the SSE boundary below. Each session
    // owns this one upstream, so it cannot cross into another agent session.
    this.up = new Upstream(cfg, log, this._rawApiKey);
    this._closed = false;
    this._queue = []; // [{ frame, id }]
    this._busy = false; // single in-flight gate (nonce discipline)
    this._pending = new Map(); // jsonrpc id -> { timer, epoch, frame, pristine }
    // Streamable-HTTP callers wait for their matching JSON-RPC result on the
    // originating POST. Legacy SSE callers leave this map empty.
    this._inlineReplies = new Map(); // jsonrpc id -> (result) => void
    // [RELAY-E2E Phase 2 — stale-pubkey retry] Per-originating-request
    // retry budget for PUBKEY_VERSION_MISMATCH recovery. Map<jsonrpc id,
    // attemptsSoFar>; the cap is 1 — exactly one bust+re-seal retry per
    // originating request, then a terminal error.
    this._pubkeyRetries = new Map();
    // [ID-004 result gating] ids whose terminal frame (per-call timeout
    // error) already went downstream. A result that fans in later for one
    // of these ids is dropped WITH a structured log instead of
    // double-firing. FIFO-capped at 256 so a misbehaving upstream can
    // never grow it unbounded.
    this._deadCalls = new Map(); // jsonrpc id -> { epoch, at }
    this._lastInitialize = null;
    // Connection generation for this WS-client wrapper. Bumped on every
    // onclose→onopen reconnect cycle (see [_onReconnect]). Each outgoing
    // call captures the epoch LIVE at send time into its _pending entry;
    // [_onUp] drops any result whose captured epoch no longer matches the
    // live one (the socket it was issued on has been superseded), so a
    // replayed in-flight call can never double-fire its response
    // downstream. Stays 0 for a single connection lifetime → the happy
    // path (no reconnect) is byte-identical to pre-patch: no epoch ever
    // diverges, no drop fires, no epoch-drop log line appears.
    this._epoch = 0;

    this.up.onJsonRpc = (obj) => this._onUp(obj);
    this.up.onReconnect = () => this._onReconnect();
    this.up.onFatal = () => this.closeDownstream(503, "upstream unavailable");
  }

  _sse(event, data) {
    if (this._closed || !this.res.writable) return;
    try {
      this.res.write(`event: ${event}\n`);
      this.res.write(`data: ${data}\n\n`);
    } catch (_) {}
  }

  _fanDown(obj) {
    try {
      this._sse("message", JSON.stringify(obj));
    } catch (_) {}
  }

  async start() {
    this.up.connect();
    await this.up.ready();
    await this._awaitNonce();
  }

  async _awaitNonce(maxMs = 8000) {
    const t0 = Date.now();
    while (!this.up.nonce && Date.now() - t0 < maxMs) {
      await new Promise((r) => setTimeout(r, 100));
    }
  }

  _stamp(frame) {
    const method = frame && frame.method;
    if (!SIGNED_METHODS.has(method)) return frame;
    frame.params = frame.params || {};
    frame.params._meta = frame.params._meta || {};
    delete frame.params._meta.clawsedIdentity;
    // F12 — stamp EXACTLY ONE relay assertion. api-key mode →
    // clawsedRelayApiKey (the resolved mcp_api_keys.id); legacy entity
    // mode → clawsedRelayEntity (byte-identical to before). Never
    // both; clear the other so a reused frame can't carry a stale one.
    if (this.apiKeyId != null) {
      delete frame.params._meta.clawsedRelayEntity;
      frame.params._meta.clawsedRelayApiKey = this.apiKeyId;
    } else {
      delete frame.params._meta.clawsedRelayApiKey;
      frame.params._meta.clawsedRelayEntity = String(this.entity.entityId);
    }
    // Stamp the owner-issued session token INSIDE the signed body
    // (covered by rqh, tamper-proof — same trust model as
    // clawsedRelayEntity). Omitted when the agent presented none →
    // core returns CLAWSED_OWNER_SESSION_PENDING.
    if (this.ownerSessionToken) {
      frame.params._meta.clawsedOwnerSession = this.ownerSessionToken;
    } else {
      delete frame.params._meta.clawsedOwnerSession;
    }
    // F13 — additively stamp the NON-secret observed connection context
    // (client IP / UA / notable headers / TLS hints / connect ts / relay
    // node) so the core can echo it onto the F13 access-request popup —
    // the relay is behind Caddy, so the core can never measure the real
    // downstream client itself. Set BEFORE buildEnvelope so it rides
    // INSIDE the rqh-signed body (tamper-evident — exactly the trust
    // model clawsedRelayEntity / clawsedOwnerSession already use). This
    // is purely additive: it never reads, mutates, or gates on the
    // relay-entity / api-key / owner-session assertions above, and a
    // null snapshot leaves the frame byte-identical to before.
    if (this.observedCtx) {
      frame.params._meta.clawsedObservedCtx = this.observedCtx;
    } else {
      delete frame.params._meta.clawsedObservedCtx;
    }
    const nonce = this.up.nonce;
    if (!nonce) throw new Error("no idv1 nonce yet (clawsed-auth not seen)");
    const env = signer.buildEnvelope(
      this.keyObjs,
      this._rawApiKey, // akf binds to the forwarded agent transport key
      this.up.sessionId,
      nonce,
      method,
      frame.params
    );
    frame.params._meta.clawsedIdentity = env;
    if (method === "initialize") {
      this._lastInitialize = JSON.parse(JSON.stringify(frame));
    }
    return frame;
  }

  // F13 — explicit-tool connection binding. When the agent calls
  // `clawsed_authenticate({ agentInstanceId, entityKey })` the relay
  // captures the entityKey and pins it onto THIS ClientSession for the
  // connection lifetime. Every subsequent signed frame then gets
  // `clawsedOwnerSession` stamped INSIDE the rqh-signed body (the SAME
  // tamper-proof mechanism the legacy X-Clawsed-Session-Id header path
  // used — _stamp() is byte-identical), so the core's EXISTING
  // owner-session sub-gate resolves the bound identity for every other
  // tool. Connection-scoped: a new SSE connection / reconnect starts
  // with no bound token (→ core sentinel CLAWSED_REGISTER_REQUIRED /
  // CLAWSED_REAUTH_REQUIRED), exactly the intended re-auth posture.
  //
  // The legacy header path is UNCHANGED: if the agent presented
  // X-Clawsed-Session-Id at connect, `this.ownerSessionToken` was
  // already set by the constructor and this only ever REPLACES it with
  // a freshly-authenticated one (the new explicit protocol is primary;
  // the static header remains a working fallback).
  _maybeBindFromAuthenticate(frame) {
    try {
      if (!frame || frame.method !== "tools/call") return;
      const p = frame.params;
      // Match the wire (unprefixed) OR internal name — see canonToolName.
      if (!p || canonToolName(p.name) !== "clawsed_authenticate") return;
      const a = p.arguments;
      if (!a || typeof a !== "object") return;
      const ek =
        typeof a.entityKey === "string" ? a.entityKey.trim() : "";
      if (ek) {
        // Bind for the connection lifetime. Never logged (credential).
        this.ownerSessionToken = ek;
      }
    } catch (_) {
      // Never let binding inspection break forwarding.
    }
  }

  // [RELAY-E2E Phase 2] HPKE-seal arguments.text for write tools so
  // the core server only ever sees opaque ciphertext for memo bodies.
  // Falls back to plaintext forwarding if e2e is disabled (cfg flag)
  // or the user has no published pubkey — see config.e2eEnabled +
  // pubkey_cache. The function MUTATES `frame.params.arguments` in
  // place; callers may re-read the frame after this resolves.
  async _maybeSealWriteBody(frame) {
    if (!this.cfg.e2eEnabled) return;
    if (!frame || frame.method !== "tools/call") return;
    const p = frame.params;
    if (!p || typeof p.name !== "string") return;
    if (!E2E_WRITE_TOOLS.has(canonToolName(p.name))) return;
    const args = p.arguments;
    if (!args || typeof args !== "object") return;
    const text = args.text;
    if (typeof text !== "string" || !text) return;
    // Already sealed? (idempotent — a second-pass relay shouldn't
    // double-encrypt.)
    if (args._hpke) return;

    // The api-key path (F12) is the only one that resolves to a
    // user — legacy entity bearers cannot publish a user pubkey.
    // [Audit F3 closure 2026-06-03] When E2E is on, refusing the
    // write is the only honest behaviour: silently shipping
    // plaintext under a "memo bodies are sealed" flag is exactly
    // the contradiction the audit flagged. Per-entity bearers
    // should migrate to the api-key path or accept that they're
    // outside the E2E posture and the operator must turn the flag
    // off for them.
    if (this.apiKeyId == null || !this._rawApiKey) {
      log.warn("hpke refused — legacy bearer cannot seal", {
        method: p.name,
      });
      throw new Error(
        "CLAWSED_RELAY_HPKE_LEGACY_BEARER_REFUSED: " +
          "E2E is enabled but this connection authenticates via a " +
          "per-entity bearer that cannot publish a recipient pubkey. " +
          "Migrate the agent to an api-key + clawsed_authenticate flow, " +
          "or set CLAWSED_RELAY_E2E_ENABLED=0 to permit legacy bearers " +
          "to ship plaintext bodies."
      );
    }

    let pubkeyInfo;
    try {
      pubkeyInfo = await pubkeyCache.getUserPubkey(this.cfg, this._rawApiKey);
    } catch (e) {
      // Lookup failure is logged + surfaced as a normal forward error
      // upstream so the agent gets an explicit "core unreachable for
      // pubkey lookup" message instead of silently shipping plaintext.
      log.warn("hpke pubkey lookup failed", { err: String(e.message) });
      throw new Error("CLAWSED_RELAY_HPKE_LOOKUP_FAILED: " + e.message);
    }

    let envelope;
    try {
      envelope = hpke.seal(
        Buffer.from(text, "utf8"),
        pubkeyInfo.pubkeyX25519,
        pubkeyInfo.pubkeyVersion
      );
    } catch (e) {
      log.warn("hpke seal failed", { err: String(e.message) });
      throw new Error("CLAWSED_RELAY_HPKE_SEAL_FAILED: " + e.message);
    }

    args._hpke = envelope;
    delete args.text;
  }

  // Downstream → upstream. id-bearing requests are serialized (the §5
  // single-use rolling nonce demands one in-flight at a time per
  // channel); id-less notifications pass straight through.
  forward(frame, inlineReply) {
    // Admission happens before binding, queuing, signing or any upstream
    // work, so a rejected caller cannot consume nonce-chain capacity.
    if (this._rateLimiter && this._rateKey) {
      const admission = this._rateLimiter.take(this._rateKey);
      if (!admission.allowed) return admission;
    }
    // F13 — capture the entityKey from clawsed_authenticate BEFORE the
    // frame is stamped/forwarded so it (and every later signed frame)
    // carries the bound owner-session token.
    this._maybeBindFromAuthenticate(frame);
    const hasId =
      frame && frame.id !== undefined && frame.id !== null;
    if (!hasId) {
      this.up
        .postMessage(frame)
        .catch((e) =>
          log.warn("notif forward failed", { err: String(e.message) })
        );
      return { allowed: true, retryAfterMs: 0 };
    }
    if (typeof inlineReply === "function") this._inlineReplies.set(frame.id, inlineReply);
    this._queue.push(frame);
    this._drain();
    return { allowed: true, retryAfterMs: 0 };
  }

  async _drain() {
    if (this._busy || this._closed || this._queue.length === 0) return;
    this._busy = true;
    const frame = this._queue.shift();
    const id = frame.id;
    // [RELAY-E2E Phase 2 — stale-pubkey retry] Only HPKE-sealed write
    // frames can come back from core as PUBKEY_VERSION_MISMATCH, so
    // retain a pristine PRE-seal clone for ONLY those — it is what a
    // bust+retry re-seals against the freshly-fetched pubkey (the in-place
    // seal is idempotent: once `text` → `_hpke`, a retry would re-ship the
    // same stale envelope, so we need the original plaintext). Every other
    // frame keeps the byte-identical pre-patch path: pristine stays null,
    // no retry bookkeeping.
    const pristine = this._isSealableWriteFrame(frame)
      ? JSON.parse(JSON.stringify(frame))
      : null;
    let replyKey = null;
    try {
      await this.up.ready();
      if (SIGNED_METHODS.has(frame && frame.method)) await this._awaitNonce();
      if (this._isResponseSealedCall(frame)) {
        _wipeEntryReplyKey(this._pending.get(id));
        replyKey = hpke.generateReplyKeyPair();
        frame.params = frame.params || {};
        frame.params._meta = frame.params._meta || {};
        frame.params._meta.clawsedReplyPubkey = replyKey.pubB64u;
      }
      // [RELAY-E2E Phase 2] HPKE-seal write tool bodies BEFORE the idv1
      // signature is stamped. The signature covers params, so we have
      // to mutate params._hpke first, then stamp — otherwise the core
      // sees the cleartext text in the signed body. Fire-and-forget
      // failures bubble up as a normal forward error so the agent gets
      // an explicit CLAWSED_RELAY_HPKE_* sentinel.
      await this._maybeSealWriteBody(frame);
      const stamped = this._stamp(frame);
      const timer = setTimeout(() => {
        if (this._pending.has(id)) {
          const pending = this._pending.get(id);
          _wipeEntryReplyKey(pending);
          this._pending.delete(id);
          this._inlineReplies.delete(id);
          this._recordDeadCall(id);
          const timeoutResult = {
            jsonrpc: "2.0",
            id,
            error: { code: -32000, message: "relay upstream timeout" },
          };
          if (pending && pending.inlineReply) pending.inlineReply(timeoutResult);
          else this._fanDown(timeoutResult);
          this._release();
        }
      }, this.cfg.upstreamTimeoutMs || 30000);
      // Capture the LIVE epoch (and the frame, for transparent reconnect
      // replay) alongside the per-call tracking entry AT SEND TIME. The
      // epoch lets _onUp drop a result that fans in on a superseded
      // socket; the frame lets _onReconnect re-serialize this call on the
      // fresh socket through the _busy gate. `pristine` (only set for
      // sealable write frames) is the pre-seal clone the one-shot
      // PUBKEY_VERSION_MISMATCH retry re-seals against a fresh pubkey.
      this._pending.set(id, {
        timer,
        epoch: this._epoch,
        frame: stamped,
        pristine,
        replyKey,
        inlineReply: this._inlineReplies.get(id) || null,
      });
      await this.up.postMessage(stamped);
      // Release on the correlated result (the nonce rolls in
      // upstream.js the instant that frame is parsed, BEFORE onUp).
    } catch (e) {
      log.warn("forward failed", { err: String(e.message) });
      const pnd = this._pending.get(id);
      if (pnd) {
        clearTimeout(pnd.timer);
        _wipeEntryReplyKey(pnd);
        this._pending.delete(id);
      }
      if (replyKey && !replyKey.wiped) {
        try {
          replyKey.wipe();
        } catch (_) {}
      }
      this._inlineReplies.delete(id);
      const errorResult = {
        jsonrpc: "2.0",
        id,
        error: { code: -32001, message: "relay forward failed" },
      };
      if (pnd && pnd.inlineReply) pnd.inlineReply(errorResult);
      else this._fanDown(errorResult);
      this._release();
    }
  }

  _release() {
    if (this._busy) {
      this._busy = false;
      setImmediate(() => this._drain());
    }
  }

  _isResponseSealedCall(frame) {
    if (!frame || frame.method !== "tools/call") return false;
    const p = frame.params;
    return !!(
      p &&
      typeof p.name === "string" &&
      E2E_RESPONSE_TOOLS.has(canonToolName(p.name))
    );
  }

  // [RELAY-E2E Phase 2 — stale-pubkey retry] True when `frame` is a
  // tools/call that _maybeSealWriteBody would HPKE-seal — i.e. the ONLY
  // class of request that can come back from core as a
  // PUBKEY_VERSION_MISMATCH (a tag-verify failure against a since-rotated
  // pubkey). Mirrors the guards in _maybeSealWriteBody so the retry path
  // retains a pristine clone for exactly the frames that can mismatch and
  // nothing else (keeps every other frame on the byte-identical path).
  _isSealableWriteFrame(frame) {
    if (!this.cfg.e2eEnabled) return false;
    if (!frame || frame.method !== "tools/call") return false;
    const p = frame.params;
    if (!p || typeof p.name !== "string" || !E2E_WRITE_TOOLS.has(canonToolName(p.name)))
      return false;
    const args = p.arguments;
    if (!args || typeof args !== "object") return false;
    if (args._hpke) return false; // already sealed upstream — no plaintext
    return typeof args.text === "string" && args.text.length > 0;
  }

  // [RELAY-E2E Phase 2 — stale-pubkey retry] Handle a correlated
  // PUBKEY_VERSION_MISMATCH result. Returns true when it OWNED the frame
  // (either kicked off the one allowed retry, or terminated after the cap
  // was spent) so _onUp short-circuits; returns false to let _onUp run its
  // byte-identical default fan-down path.
  //
  // Contract (matches this task's post-conditions):
  //   * At most ONE bust + re-fetch + retry per originating jsonrpc id
  //     (hard cap = 1, tracked in this._pubkeyRetries).
  //   * pubkeyCache.bust(entityId) runs BEFORE the re-fetch so the retry
  //     re-seals the pristine plaintext against the freshly-rotated pubkey.
  //   * A SECOND mismatch on the same id (after the one retry) surfaces a
  //     terminal error to the caller and issues NO further fetch.
  _maybePubkeyMismatchRetry(obj) {
    const id = obj && obj.id;
    if (id === undefined || id === null || !this._pending.has(id)) {
      // Not a correlated result (e.g. a server-initiated notification) —
      // there is no originating request to retry, so leave it untouched.
      return false;
    }
    const pending = this._pending.get(id);
    if (!pending || !pending.pristine) {
      return false;
    }
    if (!_isPubkeyVersionMismatch(obj)) {
      // Correlated success / non-pubkey error: drop any retry bookkeeping
      // for this id and defer to _onUp's default fan-down.
      this._pubkeyRetries.delete(id);
      return false;
    }

    const attempts = this._pubkeyRetries.get(id) || 0;

    // Recoverable only while we still hold the pristine pre-seal frame AND
    // the one-retry budget is unspent.
    if (attempts < 1) {
      clearTimeout(pending.timer);
      _wipeEntryReplyKey(pending);
      this._pending.delete(id);
      this._pubkeyRetries.set(id, attempts + 1);

      // Bust the stale pubkey BEFORE the retry re-fetches + re-seals. The
      // mismatch result no longer carries the originating apiKey, so bust
      // clears the whole per-process cache (see pubkey_cache.bust); we
      // pass this connection's entity scope for logging/intent.
      const entityId = this.entity
        ? String(this.entity.entityId)
        : this.apiKeyId != null
        ? "apikey:" + this.apiKeyId
        : null;
      pubkeyCache.bust(entityId);
      log.info("pubkey mismatch — bust + retry once", { id, entityId });

      // Release the single-in-flight gate and re-queue the pristine
      // (pre-seal) frame at the FRONT so _drain re-fetches the fresh
      // pubkey, re-seals, and re-signs it. This is the one allowed retry.
      this._busy = false;
      if (!this._closed) {
        this._queue.unshift(pending.pristine);
        this._drain();
      }
      return true;
    }

    // Budget spent (the one retry ALSO mismatched) or nothing to re-seal:
    // terminal. Surface the mismatch to the caller and issue NO further
    // fetch — no bust, no re-queue.
    const hadReplyKey = !!pending.replyKey;
    let terminalObj = obj;
    try {
      if (hadReplyKey && obj && obj.result !== undefined) {
        terminalObj = _unwrapSealedResponse(obj, pending.replyKey);
      }
    } finally {
      _wipeEntryReplyKey(pending);
    }
    if (pending) {
      clearTimeout(pending.timer);
      this._pending.delete(id);
    }
    this._inlineReplies.delete(id);
    this._pubkeyRetries.delete(id);
    log.warn("pubkey mismatch persisted after retry — terminal", { id });
    if (pending.inlineReply) pending.inlineReply(terminalObj);
    else this._fanDown(terminalObj);
    this._release();
    return true;
  }

  _onUp(obj) {
    // [RELAY-E2E Phase 2 — stale-pubkey retry] Additive guard: a
    // PUBKEY_VERSION_MISMATCH on a still-pending sealed write request is
    // diverted into the at-most-once bust + re-seal + retry path. Every
    // other frame — a success, a non-pubkey error, a server notification,
    // OR a mismatch with no retry budget left — falls through to the
    // byte-identical pre-patch path below, so requests that never mismatch
    // are unaffected (zero hot-path change).
    if (this._maybePubkeyMismatchRetry(obj)) return;

    const id = obj && obj.id;
    if (id !== undefined && id !== null && this._pending.has(id)) {
      const entry = this._pending.get(id);
      // Epoch guard. The per-call epoch captured at send time must still
      // equal the live generation. A mismatch means this result fanned in
      // on a socket that a reconnect has since superseded — and the call
      // was already re-serialized on the fresh socket (see [_onReconnect])
      // — so delivering this stale copy would double-fire the response
      // downstream. Drop it: no fan, and crucially NO _release (the gate
      // is held by the live-generation in-flight call, not this stale
      // one). The guard is reached ONLY when the id is tracked AND pending
      // here, so it is a no-op for any untracked/already-resolved id.
      if (entry.epoch !== this._epoch) {
        log.warn("epoch-drop stale upstream result", {
          id,
          storedEpoch: entry.epoch,
          currentEpoch: this._epoch,
        });
        return;
      }
      clearTimeout(entry.timer);
      this._pending.delete(id);
      this._inlineReplies.delete(id);
      let outObj = obj;
      try {
        if (entry.replyKey) {
          outObj = _unwrapSealedResponse(obj, entry.replyKey);
        }
      } finally {
        _wipeEntryReplyKey(entry);
      }
      if (entry.inlineReply) entry.inlineReply(outObj);
      else this._fanDown(outObj);
      this._release();
      return;
    }
    // [ID-004 result gating] A correlated RESULT (id present, no method)
    // that is no longer pending here must never fan down — its caller
    // already received a terminal frame for this id. Two cases:
    //   * post-timeout arrival (id in _deadCalls): drop WITH a structured
    //     log line — the observable signal for the gating tests.
    //   * genuinely unseen id (never tracked / already swept): exit
    //     cleanly without log or fan — the unseen-id guard.
    // Server-initiated REQUESTS (id + method, e.g. sampling) and
    // notifications (no id) keep the pre-patch fan-down path.
    const isResultShaped =
      id !== undefined &&
      id !== null &&
      !(obj && typeof obj.method === "string");
    if (isResultShaped) {
      if (this._deadCalls.has(id)) {
        const dead = this._deadCalls.get(id);
        this._deadCalls.delete(id);
        log.warn("late-result-drop post-timeout upstream result", {
          id,
          deadEpoch: dead.epoch,
          currentEpoch: this._epoch,
        });
      }
      return;
    }
    // Server-initiated notification/request — fan to this client.
    this._fanDown(obj);
  }

  // [ID-004 result gating] Remember a per-call id whose terminal timeout
  // frame already went downstream (see _drain's timer). FIFO-capped.
  _recordDeadCall(id) {
    this._deadCalls.set(id, { epoch: this._epoch, at: Date.now() });
    if (this._deadCalls.size > 256) {
      const oldest = this._deadCalls.keys().next().value;
      this._deadCalls.delete(oldest);
    }
  }

  _onReconnect() {
    // Fresh upstream session → fresh sessionId + clawsed-auth nonce. This
    // is a NEW WS-client connection generation. Ordering is load-bearing:
    // bump the epoch and reset ready()/nonce BEFORE any replay path can
    // read them, then re-serialize the in-flight calls through the _busy
    // gate so each re-signs against the fresh socket.

    // (1) New generation. Every call still tracked under the prior epoch
    // is now stale: if its result fans in late on the dead socket, the
    // [_onUp] epoch guard drops it instead of double-firing downstream.
    this._epoch += 1;

    // (2) Re-arm ready() with a fresh deferred (new Promise + resolver
    // pair) BEFORE any _pending replay begins. The prior deferred already
    // resolved on the first connect, so without this re-arm _drain's
    // `await this.up.ready()` would return instantly and could race a
    // postMessage ahead of the new endpoint frame. The new endpoint frame
    // drives upstream._markReady, which resolves THIS fresh deferred.
    this.up._readyPromise = new Promise((r) => (this.up._readyResolve = r));

    // (3) Null the nonce BEFORE any replay path can read it. Upstream
    // clears sessionId/endpointPath on reconnect but leaves the nonce
    // STALE; _awaitNonce would then accept it immediately and the replay
    // would sign against the dead chain → nonce_replayed. Forcing null
    // makes the replay block on the fresh clawsed-auth nonce, so a stale
    // nonce is never reused across socket generations.
    this.up.nonce = null;

    // (4) Re-serialize in-flight calls through the EXISTING _busy gate by
    // re-enqueuing their frames — never a direct re-post, which would
    // bypass the §5 single-use nonce discipline and double-fire. Cancel
    // their stale timers. Entries that carry a frame are left in place
    // bearing the OLD epoch (so a late stale-socket result is epoch-
    // dropped by [_onUp]); _drain overwrites each with the new epoch when
    // it re-sends the frame. Entries with nothing to replay are dropped
    // so they cannot leak.
    const replayFrames = [];
    for (const [id, p] of this._pending) {
      clearTimeout(p.timer);
      _wipeEntryReplyKey(p);
      if (p.frame) {
        p.timer = null;
        replayFrames.push(p.frame);
      } else {
        this._pending.delete(id);
        this._pubkeyRetries.delete(id);
      }
    }
    this._busy = false;

    // (5) Re-establish the channel first: the signed initialize must reach
    // the fresh sessionId (rolling the fresh nonce) before any replayed
    // call signs. Enqueue it at the FRONT so it serializes — through the
    // SAME _busy gate, via _drain — ahead of the in-flight replays and any
    // frames that queued during the outage. _drain awaits ready() + the
    // fresh nonce, then _stamp re-signs it for the new generation.
    const head = [];
    if (this._lastInitialize) {
      try {
        const init = JSON.parse(JSON.stringify(this._lastInitialize));
        delete init.params._meta.clawsedIdentity;
        head.push(init);
      } catch (e) {
        log.warn("initialize replay error", { err: String(e.message) });
      }
    }
    if (head.length || replayFrames.length) {
      this._queue.unshift(...head, ...replayFrames);
    }
    this._drain();
  }

  closeDownstream(status, why) {
    if (this._closed) return;
    this._closed = true;
    for (const [, p] of this._pending) {
      clearTimeout(p.timer);
      _wipeEntryReplyKey(p);
    }
    this._pending.clear();
    this._pubkeyRetries.clear();
    this._deadCalls.clear();
    try {
      this.up.close();
    } catch (_) {}
    try {
      if (this.res.headersSent) this.res.end();
      else jsonError(this.res, status || 503, status || 503, why || "closed");
    } catch (_) {}
  }
}

function buildServer(cfg) {
  const keyObjs = signer.deriveKeyObjects(cfg.relaySeed, cfg.relaySalt);
  log.info("relay idv1 identity", { pub: signer.clawsedB64u(keyObjs.pub) });

  // relaySession token -> ClientSession (downstream POST correlation).
  const sessions = new Map();
  // Stateful Streamable-HTTP sessions, keyed by opaque Mcp-Session-Id.
  const streamSessions = new Map();
  const rateLimiter = new TokenBucketLimiter(cfg);
  let activeConnections = 0;
  let _sid = 0;

  function destroyStreamSession(streamId, why) {
    const cs = typeof streamId === "string" && streamSessions.get(streamId);
    if (!cs) return false;
    streamSessions.delete(streamId);
    activeConnections = Math.max(0, activeConnections - 1);
    try {
      cs.closeDownstream(503, why || "stream session closed");
    } catch (_) {}
    return true;
  }

  const streamIdleMs =
    typeof cfg.streamIdleMs === "number" && cfg.streamIdleMs > 0
      ? cfg.streamIdleMs
      : 1800000;
  const streamSweepIntervalMs =
    typeof cfg.streamSweepIntervalMs === "number" &&
    cfg.streamSweepIntervalMs > 0
      ? cfg.streamSweepIntervalMs
      : 60000;

  function sweepStreamSessions() {
    const now = Date.now();
    for (const [streamId, cs] of streamSessions) {
      if (cs._pending && cs._pending.size > 0) {
        cs.lastActivity = now;
        continue;
      }
      if (cs.lastActivity && now - cs.lastActivity >= streamIdleMs) {
        log.info("idle stream session swept", {
          streamId,
          idleMs: now - cs.lastActivity,
        });
        destroyStreamSession(streamId, "idle timeout");
      }
    }
  }

  const sweepTimer = setInterval(sweepStreamSessions, streamSweepIntervalMs);
  if (typeof sweepTimer.unref === "function") sweepTimer.unref();

  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url, "http://localhost");

    if (u.pathname === "/healthz") {
      const body = JSON.stringify({ status: "ok" });
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(body),
      });
      return res.end(body);
    }

    // Downstream SSE open.
    if (req.method === "GET" && u.pathname === "/sse" && u.searchParams.get("relaySession") == null && !req.headers["mcp-session-id"]) {
      // ── F12 credential precedence ──────────────────────────────────
      // Prefer the per-`McpApiKey` "relay-signed" credential
      // (X-Clawsed-Api-Key, the SAME header agents already use for the
      // direct-core path — the new one-credential model) over the
      // legacy per-entity bearer (X-Clawsed-Relay-Key). EXACTLY ONE
      // path runs:
      //   * X-Clawsed-Api-Key present (string) → F12 api-key path.
      //   * else X-Clawsed-Relay-Key present   → LEGACY entity path,
      //                                          byte-identical to the
      //                                          armed-prod flow.
      //   * neither                            → 401 (missing).
      const apiKeyHdr = req.headers[API_KEY_HEADER];
      const bearer = req.headers[RELAY_KEY_HEADER];
      const hasApiKey =
        typeof apiKeyHdr === "string" && apiKeyHdr.trim() !== "";

      let entity = null; // legacy entity path (null in api-key path)
      let apiKeyId = null; // F12 api-key path (null in legacy path)
      let rateKey = null; // never a raw credential
      let logLabel; // safe-to-log connection label

      if (hasApiKey) {
        // ── F12: per-`McpApiKey` relay-signed path ───────────────────
        let resolved;
        try {
          resolved = await resolveRelayApiKey(cfg, apiKeyHdr.trim());
        } catch (e) {
          log.warn("resolveRelayApiKey failed", {
            err: String(e.message),
          });
          return jsonError(
            res,
            502,
            "CLAWSED_RELAY_APIKEY_RESOLVE_FAILED",
            "could not resolve relay api key"
          );
        }
        if (!resolved || resolved.found !== true || !resolved.apiKeyId) {
          return jsonError(
            res,
            401,
            "CLAWSED_RELAY_APIKEY_UNKNOWN",
            "api key is unknown"
          );
        }
        if (resolved.enabled !== true) {
          return jsonError(
            res,
            401,
            "CLAWSED_RELAY_APIKEY_DISABLED",
            "api key is revoked or expired"
          );
        }
        if (resolved.relaySigned !== true) {
          return jsonError(
            res,
            401,
            "CLAWSED_RELAY_APIKEY_NOT_SIGNED",
            "api key is not enabled for relay-signed access"
          );
        }
        apiKeyId = resolved.apiKeyId;
        // API-key sessions have no relay bearer; the resolved numeric id is
        // stable, non-secret and identifies the same effective entity.
        rateKey = "apikey:" + apiKeyId;
        logLabel = { apiKeyId: resolved.apiKeyId };
      } else {
        // ── LEGACY: per-entity bearer path (UNCHANGED) ───────────────
        if (!bearer || typeof bearer !== "string") {
          return jsonError(
            res,
            401,
            "CLAWSED_RELAY_KEY_MISSING",
            "X-Clawsed-Relay-Key or X-Clawsed-Api-Key header required"
          );
        }
        try {
          // The bucket key is the existing SHA-256 relay-key hash. Never
          // retain or log the raw bearer after this request is accepted.
          rateKey = relayKeyHash(bearer);
          entity = await resolveRelayEntity(cfg, rateKey);
        } catch (e) {
          log.warn("resolveRelayEntity failed", { err: String(e.message) });
          return jsonError(
            res,
            502,
            "CLAWSED_RELAY_RESOLVE_FAILED",
            "could not resolve relay entity"
          );
        }
        if (
          !entity ||
          entity.found !== true ||
          !entity.entityId ||
          entity.enabled !== true
        ) {
          return jsonError(
            res,
            401,
            "CLAWSED_RELAY_ENTITY_DISABLED",
            "relay key is unknown or disabled"
          );
        }
        logLabel = { entityId: entity.entityId };
      }

      // Transport authentication must be the successfully resolved agent key.
      // A legacy entity bearer has no raw agent API key to forward, so opening
      // an upstream here would either fall back to coreApiKey or blind-forward.
      // Both are forbidden: reject before ClientSession/Upstream construction.
      if (!hasApiKey || !apiKeyId) {
        return jsonError(
          res,
          401,
          "CLAWSED_RELAY_APIKEY_REQUIRED",
          "a resolved relay-signed X-Clawsed-Api-Key is required"
        );
      }

      // Count only authenticated SSE sessions. This is per-instance; Phase 2
      // consistent-hash affinity makes it an effective per-entity boundary.
      if (activeConnections >= cfg.maxConnections) {
        return jsonError(
          res,
          429,
          "CLAWSED_RELAY_CONNECTION_LIMIT",
          "relay connection limit reached",
          { reason: "max_connections", maxConnections: cfg.maxConnections }
        );
      }
      activeConnections += 1;
      let connectionReleased = false;
      const releaseConnection = () => {
        if (connectionReleased) return;
        connectionReleased = true;
        activeConnections = Math.max(0, activeConnections - 1);
      };

      res.writeHead(200, {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache, no-transform",
        Connection: "keep-alive",
      });
      res.write(": clawsed-relay connected\n\n");

      const ownerSessionToken = req.headers[OWNER_SESSION_HEADER];
      // F13 — snapshot the downstream connection ONCE at SSE-open (the
      // request is gone by the time tools/call frames arrive). NON-secret
      // + best-effort; null never alters the signed body.
      const observedCtx = snapshotObservedCtx(req, cfg);
      const token = "rs" + ++_sid;
      const cs = new ClientSession(
        cfg,
        keyObjs,
        entity,
        res,
        typeof ownerSessionToken === "string" ? ownerSessionToken : null,
        apiKeyId,
        observedCtx,
        hasApiKey ? apiKeyHdr.trim() : null,
        rateLimiter,
        rateKey
      );
      sessions.set(token, cs);

      let cleanedUp = false;
      let pingTimer;
      const cleanup = () => {
        if (cleanedUp) return;
        cleanedUp = true;
        clearInterval(pingTimer);
        sessions.delete(token);
        releaseConnection();
        cs.closeDownstream();
        log.info("client session closed", logLabel);
      };
      req.on("close", cleanup);
      req.on("error", cleanup);
      res.on("close", cleanup);
      res.on("error", cleanup);

      log.info("client session open", logLabel);
      try {
        await cs.start();
        if (cleanedUp) return;
        // Absolute endpoint (Claude Code's native MCP client never
        // POSTs back to a relative one) with THIS client's token.
        cs._sse(
          "endpoint",
          cfg.publicUrl + "/sse?relaySession=" + token
        );
        const pingMs = cfg.downstreamPingMs;
        if (Number.isSafeInteger(pingMs) && pingMs > 0 && pingMs <= 0x7fffffff) {
          pingTimer = setInterval(() => {
            if (res.writableEnded || res.destroyed || !res.writable) {
              cleanup();
              return;
            }
            try {
              res.write(": ping\n\n", (error) => {
                if (error) cleanup();
              });
            } catch (_) {
              cleanup();
            }
          }, pingMs);
          pingTimer.unref();
        }
      } catch (e) {
        log.warn("client start failed", { err: String(e.message) });
        cs.closeDownstream(502, "upstream init failed");
      }
      return;
    }

    // Streamable HTTP MCP: request-scoped JSON result, while ClientSession
    // still receives the core result through its private legacy-SSE upstream.
    if (u.pathname === "/sse" && u.searchParams.get("relaySession") == null) {
      const streamId = req.headers["mcp-session-id"];
      if (req.method === "DELETE") {
        if (!destroyStreamSession(streamId, "client delete")) {
          return jsonError(res, 404, "CLAWSED_RELAY_NO_SESSION", "unknown or expired MCP session");
        }
        res.writeHead(204); return res.end();
      }
      if (req.method === "GET") {
        res.writeHead(405, { Allow: "POST, DELETE" }); return res.end();
      }
      if (req.method !== "POST") {
        res.writeHead(405, { Allow: "POST, DELETE" }); return res.end();
      }
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", async () => {
        let frame;
        try { frame = JSON.parse(Buffer.concat(chunks).toString("utf8")); }
        catch (_) { return jsonError(res, 400, "CLAWSED_RELAY_BAD_JSON", "invalid JSON"); }
        let cs = typeof streamId === "string" ? streamSessions.get(streamId) : null;
        let minted = null;
        if (!cs) {
          if (streamId) return jsonError(res, 404, "CLAWSED_RELAY_NO_SESSION", "unknown or expired MCP session");
          if (!frame || frame.method !== "initialize") return jsonError(res, 400, "CLAWSED_RELAY_SESSION_REQUIRED", "initialize requires a new MCP session");
          const apiKeyHdr = req.headers[API_KEY_HEADER];
          if (typeof apiKeyHdr !== "string" || !apiKeyHdr.trim()) return jsonError(res, 401, "CLAWSED_RELAY_KEY_MISSING", "X-Clawsed-Api-Key header required");
          let resolved;
          try { resolved = await resolveRelayApiKey(cfg, apiKeyHdr.trim()); }
          catch (_) { return jsonError(res, 502, "CLAWSED_RELAY_APIKEY_RESOLVE_FAILED", "could not resolve relay api key"); }
          if (!resolved || resolved.found !== true || !resolved.apiKeyId) return jsonError(res, 401, "CLAWSED_RELAY_APIKEY_UNKNOWN", "api key is unknown");
          if (resolved.enabled !== true) return jsonError(res, 401, "CLAWSED_RELAY_APIKEY_DISABLED", "api key is revoked or expired");
          if (resolved.relaySigned !== true) return jsonError(res, 401, "CLAWSED_RELAY_APIKEY_NOT_SIGNED", "api key is not enabled for relay-signed access");
          if (activeConnections >= cfg.maxConnections) return jsonError(res, 429, "CLAWSED_RELAY_CONNECTION_LIMIT", "relay connection limit reached");
          const inertResponse = { writable: false, headersSent: true, end() {} };
          cs = new ClientSession(cfg, keyObjs, null, inertResponse, typeof req.headers[OWNER_SESSION_HEADER] === "string" ? req.headers[OWNER_SESSION_HEADER] : null, resolved.apiKeyId, snapshotObservedCtx(req, cfg), apiKeyHdr.trim(), rateLimiter, "apikey:" + resolved.apiKeyId);
          try { await cs.start(); }
          catch (_) { cs.closeDownstream(); return jsonError(res, 502, "CLAWSED_RELAY_UPSTREAM_FAILED", "could not open core MCP session"); }
          minted = crypto.randomBytes(24).toString("base64url");
          cs.lastActivity = Date.now();
          streamSessions.set(minted, cs);
          activeConnections += 1;
        } else {
          cs.lastActivity = Date.now();
        }
        // Streamable HTTP notifications/responses have no JSON-RPC id and
        // therefore MUST be accepted with an empty 202, not held open for a
        // result frame that the core correctly never sends.
        const hasRequest = Array.isArray(frame)
          ? frame.some((item) => item && item.id !== undefined && item.id !== null)
          : frame && frame.id !== undefined && frame.id !== null;
        if (!hasRequest) {
          const admission = cs.forward(frame);
          if (!admission || !admission.allowed) return jsonError(res, 429, "CLAWSED_RELAY_RATE_LIMIT", "relay rate limit exceeded");
          res.writeHead(202);
          return res.end();
        }
        let resolveResult;
        const result = new Promise((resolve) => { resolveResult = resolve; });
        const admission = cs.forward(frame, resolveResult);
        if (!admission || !admission.allowed) return jsonError(res, 429, "CLAWSED_RELAY_RATE_LIMIT", "relay rate limit exceeded");
        const responseFrame = await result;
        cs.lastActivity = Date.now();
        const headers = { "Content-Type": "application/json" };
        if (minted) headers["Mcp-Session-Id"] = minted;
        res.writeHead(200, headers);
        res.end(JSON.stringify(responseFrame));
      });
      return;
    }

    // Downstream JSON-RPC POST.
    if (req.method === "POST" && u.pathname === "/sse" && u.searchParams.get("relaySession") != null) {
      const token = u.searchParams.get("relaySession");
      const cs = token && sessions.get(token);
      if (!cs) {
        return jsonError(
          res,
          404,
          "CLAWSED_RELAY_NO_SESSION",
          "unknown or expired relay session"
        );
      }
      const chunks = [];
      let size = 0;
      let bodyTooLarge = false;
      req.on("data", (c) => {
        if (bodyTooLarge) return; // already responded 413; drain the rest
        size += c.length;
        if (size > 2 * 1024 * 1024) {
          bodyTooLarge = true;
          sendError(res, 413, {
            error: "Request body too large",
            code: "BODY_TOO_LARGE",
          });
          return;
        }
        chunks.push(c);
      });
      req.on("end", () => {
        if (bodyTooLarge) return; // 413 already sent in the data handler
        let frame;
        try {
          frame = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        } catch (e) {
          return jsonError(res, 400, "CLAWSED_RELAY_BAD_JSON", "invalid JSON");
        }
        try {
          const admission = cs.forward(frame);
          if (!admission || !admission.allowed) {
            return sendError(res, 429, {
              jsonrpc: "2.0",
              id:
                frame && frame.id !== undefined && frame.id !== null
                  ? frame.id
                  : null,
              error: {
                code: -32029,
                message: "relay rate limit exceeded",
                data: {
                  reason: "rate_per_entity",
                  retryAfterMs: admission ? admission.retryAfterMs : 0,
                },
              },
            });
          }
          res.writeHead(202, { "Content-Type": "application/json" });
          res.end('{"status":"accepted"}');
        } catch (e) {
          log.warn("forward failed", { err: String(e.message) });
          jsonError(
            res,
            502,
            "CLAWSED_RELAY_FORWARD_FAILED",
            "could not forward to core"
          );
        }
      });
      return;
    }

    jsonError(res, 404, "CLAWSED_RELAY_NOT_FOUND", "not found");
  });

  server.on("close", () => {
    clearInterval(sweepTimer);
  });

  return { server, sessions, streamSessions, sweepTimer };
}

function main() {
  let cfg;
  try {
    cfg = loadConfig();
  } catch (e) {
    log.error("config error", { err: String(e.message) });
    process.exit(1);
    return;
  }
  log.info("clawsed-relay starting", summary(cfg));

  const { server, sessions, streamSessions, sweepTimer } = buildServer(cfg);
  server.listen(cfg.port, cfg.bind, () => {
    log.info("listening", { bind: cfg.bind, port: cfg.port });
  });

  let shuttingDown = false;
  const shutdown = (sig) => {
    if (shuttingDown) return;
    shuttingDown = true;
    log.info("shutdown", { signal: sig });
    clearInterval(sweepTimer);
    for (const cs of sessions.values()) {
      try {
        cs.closeDownstream(503, "relay shutting down");
      } catch (_) {}
    }
    for (const cs of streamSessions.values()) {
      try {
        cs.closeDownstream(503, "relay shutting down");
      } catch (_) {}
    }
    streamSessions.clear();
    server.close(() => {
      log.info("closed");
      process.exit(0);
    });
    setTimeout(() => process.exit(0), 5000).unref();
  };
  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));
}

if (require.main === module) main();

module.exports = {
  buildServer,
  clientIpFromXff,
  TokenBucketLimiter,
  E2E_WRITE_TOOLS,
  E2E_RESPONSE_TOOLS,
};
