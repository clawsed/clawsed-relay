"use strict";

// Calls the core's `mcp.resolveRelayEntity` Serverpod endpoint method
// (hosted_relay_contract §2.1 / §3). The relay authenticates with the
// core API key and sends the sha256 HASH of the per-entity bearer —
// NEVER the raw bearer.
//
// ---------------------------------------------------------------------
// AUTHORITATIVE Serverpod 3.4.7 HTTP method-call wire format
// (derived from the pub-cache client, byte-for-protocol):
//
//   * URL path: serverpod_client_shared.dart:559 builds
//       Uri.parse('$host$endpoint')
//     where `host` is normalized to ALWAYS end with '/'
//     (serverpod_client_shared.dart:233). The METHOD name is NOT in
//     the path. So the request URL is exactly:
//       POST {rpcBase}/mcp
//
//   * Body: serverpod_client_shared_private.dart:8 `formatArgs`
//       args['method'] = method;
//       return SerializationManager.encode(args);   // == jsonEncode
//     i.e. a FLAT JSON object: every named arg at top level PLUS a
//     "method" key. For this call (generated client.dart:1467-1474):
//       { "coreApiKey": "<key>",
//         "relayKeyHash": "<sha256 hex>",
//         "method": "resolveRelayEntity" }
//     coreApiKey is a BODY ARG (NOT an Authorization header — the
//     method takes no auth; McpApiKeyValidator validates the body arg).
//
//   * Content-Type: application/json; charset=utf-8
//     (serverpod_client_io.dart:46-50)
//
//   * Response: server.dart:514-518 returns HTTP 200 with body
//       SerializationManager.encodeForProtocol(result)
//     RelayEntityResolveResult is a plain SerializableModel, so
//     serialization.dart:255 emits object.toJson(), which (generated
//     relay_entity_resolve_result.dart:65-73) is:
//       { "__className__": "RelayEntityResolveResult",
//         "found": <bool>, "enabled": <bool>,
//         "entityId": "<str>", "scopesJson": "<str>" }
//     NO `.result` / `.data` envelope. We read found/enabled/entityId/
//     scopesJson at top level and ignore __className__.
//
//   * Non-200 → genuine transport/protocol failure (handled by caller
//     as RESOLVE_FAILED). A valid key with an unknown hash returns
//     HTTP 200 + found:false (the contract's fail-closed path).
// ---------------------------------------------------------------------
//
// The endpoint path is overridable (CLAWSED_RESOLVE_PATH) so a server
// naming change does not require a relay code change. The RPC base URL
// is cfg.coreRpcUrl (Serverpod API server, :8080) — distinct from the
// /sse+/message transport (cfg.coreUrl, :8082) which is untouched.

const http = require("http");
const https = require("https");
const { URL } = require("url");

function transport(u) {
  return u.protocol === "https:" ? https : http;
}

function resolveRelayEntity(cfg, relayKeyHashHex) {
  // Serverpod path is /<endpoint> (method goes in the body, not the
  // URL). Endpoint class name is `mcp`.
  const pathName = process.env.CLAWSED_RESOLVE_PATH || "/mcp";
  const u = new URL((cfg.coreRpcUrl || cfg.coreUrl) + pathName);
  const body = Buffer.from(
    JSON.stringify({
      coreApiKey: cfg.coreApiKey,
      relayKeyHash: relayKeyHashHex,
      method: "resolveRelayEntity",
    }),
    "utf8"
  );
  return new Promise((resolve, reject) => {
    const lib = transport(u);
    const req = lib.request(
      u,
      {
        method: "POST",
        headers: {
          // coreApiKey is a Serverpod BODY ARG (validated by
          // McpApiKeyValidator) — NOT an Authorization header. Never
          // logged / forwarded.
          "Content-Type": "application/json; charset=utf-8",
          "Content-Length": body.length,
        },
        timeout: cfg.upstreamTimeoutMs,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const txt = Buffer.concat(chunks).toString("utf8");
          if (!res.statusCode || res.statusCode >= 300) {
            // Genuine transport/protocol failure (NOT an unknown key —
            // an unknown key is HTTP 200 + found:false below). Do not
            // echo the body: it could carry an error frame; never any
            // secret (the request body is never reflected by Serverpod
            // on a method-call error), but stay conservative.
            return reject(
              new Error("resolveRelayEntity http " + res.statusCode)
            );
          }
          let parsed;
          try {
            parsed = JSON.parse(txt);
          } catch (e) {
            return reject(new Error("resolveRelayEntity bad JSON"));
          }
          // Serverpod 3.4.7 returns the model's toJson() at the top
          // level (no envelope). Be defensive about a legacy `.result`
          // wrapper just in case a proxy re-wraps it.
          const v =
            parsed && typeof parsed === "object" && parsed.result !== undefined
              ? parsed.result
              : parsed;
          if (!v || typeof v !== "object" || typeof v.found !== "boolean") {
            return reject(
              new Error("resolveRelayEntity unexpected response shape")
            );
          }
          resolve({
            found: v.found === true,
            enabled: v.enabled === true,
            entityId: typeof v.entityId === "string" ? v.entityId : "",
            scopesJson: typeof v.scopesJson === "string" ? v.scopesJson : "",
          });
        });
      }
    );
    req.on("timeout", () =>
      req.destroy(new Error("resolveRelayEntity timeout"))
    );
    req.on("error", reject);
    req.end(body);
  });
}

// F12 — resolve the per-`McpApiKey` "relay-signed" credential. Exact
// sibling of resolveRelayEntity (same Serverpod 3.4.7 wire format,
// same `mcp` endpoint path, coreApiKey as a BODY ARG). The ONE
// difference: the relay CANNOT pre-hash an MCP API key (the core's
// peppered HMAC needs `mcpApiKeyPepper`, which lives only in the
// core's passwords.yaml), so it sends the RAW key value in
// `relayApiKeyRaw` over the SAME internal RPC channel that already
// carries `coreApiKey`. The core peppered-HMAC-resolves it via the
// canonical McpApiKeyValidator (no new crypto scheme). The raw key is
// NEVER logged here. Response model RelayApiKeyResolveResult.toJson():
//   { "__className__": "RelayApiKeyResolveResult",
//     "found": <bool>, "apiKeyId": <int>,
//     "enabled": <bool>, "relaySigned": <bool> }
function resolveRelayApiKey(cfg, rawApiKey) {
  const pathName = process.env.CLAWSED_RESOLVE_PATH || "/mcp";
  const u = new URL((cfg.coreRpcUrl || cfg.coreUrl) + pathName);
  const body = Buffer.from(
    JSON.stringify({
      coreApiKey: cfg.coreApiKey,
      relayApiKeyRaw: rawApiKey,
      method: "resolveRelayApiKey",
    }),
    "utf8"
  );
  return new Promise((resolve, reject) => {
    const lib = transport(u);
    const req = lib.request(
      u,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Content-Length": body.length,
        },
        timeout: cfg.upstreamTimeoutMs,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const txt = Buffer.concat(chunks).toString("utf8");
          if (!res.statusCode || res.statusCode >= 300) {
            return reject(
              new Error("resolveRelayApiKey http " + res.statusCode)
            );
          }
          let parsed;
          try {
            parsed = JSON.parse(txt);
          } catch (e) {
            return reject(new Error("resolveRelayApiKey bad JSON"));
          }
          const v =
            parsed && typeof parsed === "object" && parsed.result !== undefined
              ? parsed.result
              : parsed;
          if (!v || typeof v !== "object" || typeof v.found !== "boolean") {
            return reject(
              new Error("resolveRelayApiKey unexpected response shape")
            );
          }
          resolve({
            found: v.found === true,
            apiKeyId:
              typeof v.apiKeyId === "number"
                ? v.apiKeyId
                : parseInt(v.apiKeyId, 10) || 0,
            enabled: v.enabled === true,
            relaySigned: v.relaySigned === true,
          });
        });
      }
    );
    req.on("timeout", () =>
      req.destroy(new Error("resolveRelayApiKey timeout"))
    );
    req.on("error", reject);
    req.end(body);
  });
}

module.exports = { resolveRelayEntity, resolveRelayApiKey };
