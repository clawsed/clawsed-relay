"use strict";

// Upstream connection to the Clawsed core MCP server (legacy-SSE
// transport — see project_mcp_transport_split).
//
//   * GET  {coreUrl}/sse           with this client's resolved agent API key.
//       -> SSE stream. We read:
//          - event: endpoint    data: /message?sessionId=<sid>...
//          - event: clawsed-auth data: {"protocol":"...","nonce":...}
//          - message frames carrying JSON-RPC responses (these FAN
//            over the SSE stream — the POST below is only an ack).
//   * POST {coreUrl}{endpointPath} with the same resolved agent API key.
//       -> 202/200 ack ONLY. A naive read of this body to get the
//          JSON-RPC result HANGS forever; the result arrives on the
//          SSE stream and is correlated by request `id`.
//
// Secrets: the resolved agent API key is sent only upstream and is never
// logged or sent downstream.

const http = require("http");
const https = require("https");
const { URL } = require("url");
const { SseParser } = require("./sse.js");

function transport(u) {
  return u.protocol === "https:" ? https : http;
}

// Global active upstream connection counter across the relay process (Bremse).
let _globalOpenConnections = 0;

class Upstream {
  static get openConnections() {
    return _globalOpenConnections;
  }

  static get totalOpenConnections() {
    return _globalOpenConnections;
  }

  static _resetGlobalOpenConnections() {
    _globalOpenConnections = 0;
  }

  get openConnections() {
    return this._openConnections;
  }

  constructor(cfg, log, agentApiKey) {
    this.cfg = cfg;
    this.log = log;
    // One ClientSession owns one Upstream, so this credential belongs to
    // exactly one resolved relay-signed agent. Never fall back to coreApiKey.
    this.agentApiKey =
      typeof agentApiKey === "string" && agentApiKey.trim()
        ? agentApiKey.trim()
        : null;
    if (!this.agentApiKey) {
      throw new Error("resolved agent API key required for upstream transport");
    }
    this.sessionId = null;
    this.nonce = null; // current idv1 nonce (rolls forward)
    this._endpointPath = null; // e.g. /message?sessionId=...
    this._sseReq = null;
    this._sseRes = null;
    this._untrackSse = null;
    this._reconnectTimer = null;
    this._closed = false;
    this._retries = 0;
    this._openConnections = 0;
    // downstream JSON-RPC frame sink (set by relay): (obj) => void
    this.onJsonRpc = null;
    // resolved once the endpoint + first nonce are known
    this._readyResolve = null;
    this._readyPromise = new Promise((r) => (this._readyResolve = r));

    // Dedicated agent with keepAlive: false and bounded maxSockets (Point 3)
    const coreUrl = new URL(this.cfg.coreUrl);
    const lib = transport(coreUrl);
    const maxSockets =
      (this.cfg && this.cfg.maxSocketsPerUpstream) ||
      parseInt(process.env.CLAWSED_RELAY_MAX_SOCKETS_PER_UPSTREAM || "4", 10);
    this._agent = new lib.Agent({
      keepAlive: false,
      maxSockets: maxSockets,
    });
  }

  ready() {
    return this._readyPromise;
  }

  _markReady() {
    if (this._readyResolve && this.sessionId) {
      const r = this._readyResolve;
      this._readyResolve = null;
      r();
    }
  }

  _coreHeaders(extra) {
    return Object.assign(
      {
        // Upstream transport is authenticated as the resolved agent, never
        // as the relay's RPC coreApiKey. This value is never logged.
        // (NOT Authorization: Bearer — a Bearer header makes Serverpod's
        // web server invoke its unimplemented auth handler → HTTP 500).
        "X-Clawsed-Api-Key": this.agentApiKey,
      },
      extra || {}
    );
  }

  _cleanupSse() {
    if (this._untrackSse) {
      this._untrackSse();
      this._untrackSse = null;
    }
    if (this._sseRes) {
      try {
        this._sseRes.destroy();
      } catch (_) {}
      this._sseRes = null;
    }
    if (this._sseReq) {
      try {
        this._sseReq.destroy();
      } catch (_) {}
      this._sseReq = null;
    }
  }

  // Open (or reopen) the SSE stream. Bounded retry w/ backoff.
  connect() {
    if (this._closed) return;
    // Point 1: Idempotently tear down previous _sseReq BEFORE establishing a new one
    this._cleanupSse();

    // Point 4: Hard cap brake on open upstream connections
    const maxConns =
      (this.cfg && this.cfg.maxUpstreamConnections) ||
      parseInt(process.env.CLAWSED_RELAY_MAX_UPSTREAM_CONNS || "512", 10);
    if (_globalOpenConnections >= maxConns) {
      this.log.error("upstream connection cap reached; failing connection", {
        openConnections: _globalOpenConnections,
        maxUpstreamConnections: maxConns,
      });
      if (this.onFatal) this.onFatal();
      return;
    }

    const sseUrl = new URL(this.cfg.coreUrl + "/sse");
    const lib = transport(sseUrl);

    let tracked = false;
    const track = () => {
      if (!tracked) {
        tracked = true;
        this._openConnections++;
        _globalOpenConnections++;
        this.log.info("upstream connection opened", {
          openConnections: _globalOpenConnections,
        });
      }
    };
    const untrack = () => {
      if (tracked) {
        tracked = false;
        if (this._openConnections > 0) this._openConnections--;
        if (_globalOpenConnections > 0) _globalOpenConnections--;
        this.log.info("upstream connection closed", {
          openConnections: _globalOpenConnections,
        });
      }
    };
    track();
    this._untrackSse = untrack;

    const req = lib.request(
      sseUrl,
      {
        method: "GET",
        headers: this._coreHeaders({ Accept: "text/event-stream" }),
        timeout: 0, // SSE is long-lived; no socket idle timeout
        agent: this._agent,
      },
      (res) => {
        this._sseRes = res;
        // Point 2: Destroy connection on non-200 rather than only draining
        if (res.statusCode !== 200) {
          this.log.warn("upstream sse non-200", {
            status: res.statusCode,
            openConnections: _globalOpenConnections,
          });
          try {
            res.destroy();
          } catch (_) {}
          try {
            req.destroy();
          } catch (_) {}
          this._cleanupSse();
          return this._scheduleReconnect();
        }
        this._retries = 0;
        res.setEncoding("utf8");
        const parser = new SseParser((name, data) =>
          this._onSseEvent(name, data)
        );
        res.on("data", (c) => parser.push(c));
        res.on("end", () => {
          this._cleanupSse();
          if (!this._closed) {
            this.log.warn("upstream sse ended", {
              openConnections: _globalOpenConnections,
            });
            this._scheduleReconnect();
          }
        });
        res.on("error", (e) => {
          this._cleanupSse();
          if (!this._closed) {
            this.log.warn("upstream sse error", {
              err: String(e.message),
              openConnections: _globalOpenConnections,
            });
            this._scheduleReconnect();
          }
        });
        res.on("close", () => {
          untrack();
        });
      }
    );
    req.on("error", (e) => {
      this._cleanupSse();
      if (!this._closed) {
        this.log.warn("upstream sse req error", {
          err: String(e.message),
          openConnections: _globalOpenConnections,
        });
        this._scheduleReconnect();
      }
    });
    req.on("close", () => {
      untrack();
    });
    req.end();
    this._sseReq = req;
  }

  _scheduleReconnect() {
    if (this._closed) return;
    if (this._retries >= this.cfg.maxUpstreamRetries) {
      this.log.error("upstream retries exhausted; failing connection");
      if (this.onFatal) this.onFatal();
      return;
    }
    const n = this._retries++;
    const delay = Math.min(
      this.cfg.retryMaxMs,
      this.cfg.retryBaseMs * Math.pow(2, n)
    );
    this.log.info("upstream reconnect scheduled", { attempt: n + 1, delay });
    // Invalidate stale session — a fresh /sse mints a new one.
    this.sessionId = null;
    this._endpointPath = null;
    if (this._reconnectTimer) {
      clearTimeout(this._reconnectTimer);
    }
    this._reconnectTimer = setTimeout(() => {
      this._reconnectTimer = null;
      if (this._closed) return;
      this.connect();
      // Transparent replay of initialize handled by the relay via
      // onReconnect (it re-sends the signed initialize once ready).
      this.ready().then(() => {
        if (this.onReconnect) this.onReconnect();
      });
    }, delay);
  }

  _onSseEvent(name, data) {
    if (name === "endpoint") {
      // data is the message endpoint path/URL incl. sessionId param.
      try {
        const u = new URL(data, this.cfg.coreUrl);
        this._endpointPath = u.pathname + u.search;
        this.sessionId = u.searchParams.get("sessionId");
        this.log.info("upstream endpoint", { sessionId: this.sessionId });
        this._markReady();
      } catch (e) {
        this.log.warn("bad endpoint frame");
      }
      return;
    }
    if (name === "clawsed-auth") {
      try {
        const d = JSON.parse(data);
        if (d && d.nonce) {
          this.nonce = d.nonce; // pre-initialize nonce (§5)
          this.log.info("upstream idv1 nonce captured");
        }
      } catch (_) {}
      return;
    }
    // message frame: JSON-RPC response/notification fanned over SSE.
    let obj;
    try {
      obj = JSON.parse(data);
    } catch (_) {
      return; // non-JSON keepalive / unknown
    }
    // Roll the idv1 nonce forward from result._meta.identityNonce (§5).
    try {
      const nxt =
        obj && obj.result && obj.result._meta && obj.result._meta.identityNonce;
      if (nxt) this.nonce = nxt;
    } catch (_) {}
    if (this.onJsonRpc) this.onJsonRpc(obj);
  }

  // POST a JSON-RPC frame to the core. Resolves on the HTTP ACK only
  // (status < 300). The actual JSON-RPC *result* arrives later on the
  // SSE stream and is delivered via onJsonRpc — callers MUST correlate
  // by request id and MUST NOT await a result here.
  postMessage(frameObj) {
    return new Promise((resolve, reject) => {
      if (!this._endpointPath) {
        return reject(new Error("upstream not ready (no endpoint)"));
      }
      const body = Buffer.from(JSON.stringify(frameObj), "utf8");
      const u = new URL(this.cfg.coreUrl + this._endpointPath);
      const lib = transport(u);
      const req = lib.request(
        u,
        {
          method: "POST",
          headers: this._coreHeaders({
            "Content-Type": "application/json",
            "Content-Length": body.length,
          }),
          timeout: this.cfg.upstreamTimeoutMs,
          agent: this._agent,
        },
        (res) => {
          // Drain & discard — the body is just an ack in legacy-SSE.
          if (res.statusCode && res.statusCode < 300) {
            res.resume();
            resolve();
          } else {
            try {
              res.destroy();
            } catch (_) {}
            try {
              req.destroy();
            } catch (_) {}
            reject(
              new Error("upstream post status " + res.statusCode)
            );
          }
        }
      );
      req.on("timeout", () => req.destroy(new Error("upstream post timeout")));
      req.on("error", reject);
      req.end(body);
    });
  }

  close() {
    this._closed = true;
    if (this._reconnectTimer) {
      clearTimeout(this._reconnectTimer);
      this._reconnectTimer = null;
    }
    this._cleanupSse();
    if (this._agent) {
      try {
        this._agent.destroy();
      } catch (_) {}
    }
  }
}

module.exports = { Upstream };
