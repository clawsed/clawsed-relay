"use strict";

// ── Clawsed idv1 signer (Contract v1) ────────────────────────────────
//
// This is the crypto core of the hosted relay. It is a
// VERBATIM-EQUIVALENT extraction of the contract-verified Node signer
// shipped to external agents in
//   clawsed_flutter/lib/ui/widgets/mcp_snippet_templates.dart
//   (McpSnippetTemplates.node).
//
// Same `canonicalEncode` (recursive sorted keys, no whitespace, Dart
// `jsonEncode` string escaping), HKDF-SHA256(seed,salt,
// info="clawsed-mcp-identity-v1",L=32) -> Ed25519, and the §3/§4
// envelope. Node built-in `crypto` only. Do NOT re-derive crypto here:
// any change must keep byte-parity with the idv1 §7 fixture
// (clawsed_server/test/fixtures/idv1_vector.json).
//
// SECURITY: this module is given the relay's seed/salt buffers. It
// never logs them and never returns them. Callers must never log the
// returned envelope's relationship to the seed.

const crypto = require("crypto");

// §3 dom + HKDF info — the single constant baked into the signed body
// and HKDF info string. MUST match the fixture's `hkdfInfo`.
const CLAWSED_DOM = "clawsed-mcp-identity-v1";

// RFC 4648 §5 base64url, no padding (contract §4).
function clawsedB64u(buf) {
  return Buffer.from(buf)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function clawsedSha256B64u(buf) {
  return clawsedB64u(crypto.createHash("sha256").update(buf).digest());
}

// canonicalEncode — byte-identical to Dart jsonEncode(<sorted map>).
// Recursive sorted keys (UTF-16 code-unit ascending), no whitespace,
// Dart string escaping: `/` NOT escaped, non-ASCII raw, control chars
// as lowercase \u00xx.
function clawsedCanonical(obj) {
  const esc = (s) => {
    let out = '"';
    for (const ch of s) {
      const c = ch.codePointAt(0);
      if (ch === '"') out += '\\"';
      else if (ch === "\\") out += "\\\\";
      else if (c === 0x08) out += "\\b";
      else if (c === 0x09) out += "\\t";
      else if (c === 0x0a) out += "\\n";
      else if (c === 0x0c) out += "\\f";
      else if (c === 0x0d) out += "\\r";
      else if (c < 0x20) out += "\\u" + c.toString(16).padStart(4, "0");
      else out += ch; // `/` and non-ASCII pass through raw
    }
    return out + '"';
  };
  const enc = (v) => {
    if (v === null) return "null";
    if (Array.isArray(v)) return "[" + v.map(enc).join(",") + "]";
    if (typeof v === "object") {
      // Default JS string sort is by UTF-16 code unit — matches Dart.
      const keys = Object.keys(v).sort();
      return (
        "{" +
        keys.map((k) => esc(String(k)) + ":" + enc(v[k])).join(",") +
        "}"
      );
    }
    if (typeof v === "string") return esc(v);
    if (typeof v === "boolean") return v ? "true" : "false";
    if (typeof v === "number") return JSON.stringify(v);
    throw new TypeError("uncanonicalisable: " + typeof v);
  };
  return enc(obj);
}

// RFC3339 UTC, second precision, Z suffix (contract §3).
function clawsedNowTs() {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

// HKDF-SHA256(ikm=seed, salt=salt, info=dom, L=32) -> Ed25519 keypair
// (RFC 8032 seed->key). Derives once per (seed,salt) and caches the
// KeyObjects on the returned signer. seed:Buffer(32), salt:Buffer(16).
function deriveKeyObjects(seed, salt) {
  if (!Buffer.isBuffer(seed) || seed.length !== 32) {
    throw new Error("idv1: seed must be a 32-byte Buffer");
  }
  if (!Buffer.isBuffer(salt) || salt.length !== 16) {
    throw new Error("idv1: salt must be a 16-byte Buffer");
  }
  const edSeed = Buffer.from(
    crypto.hkdfSync("sha256", seed, salt, Buffer.from(CLAWSED_DOM, "utf8"), 32)
  );
  // Wrap the 32-byte raw seed in a PKCS#8 DER for Ed25519:
  //   302e020100300506032b657004220420 || <32-byte seed>
  const pkcs8 = Buffer.concat([
    Buffer.from("302e020100300506032b657004220420", "hex"),
    edSeed,
  ]);
  const privateKey = crypto.createPrivateKey({
    key: pkcs8,
    format: "der",
    type: "pkcs8",
  });
  const pubDer = crypto
    .createPublicKey(privateKey)
    .export({ format: "der", type: "spki" });
  // SPKI Ed25519 = 12-byte header || 32-byte raw pubkey.
  const pub = pubDer.subarray(pubDer.length - 32);
  return { privateKey, pub };
}

// Build the §3 flat string-map body, canonical-encode it, sign the
// UTF-8 bytes with plain Ed25519 (no prehash, RFC 8032), and return
// the §4 envelope object (params._meta.clawsedIdentity).
//
//   keyObjs : { privateKey, pub } from deriveKeyObjects
//   apiKey  : the UPSTREAM core API key string (its SHA256 -> akf;
//             the secret itself is never signed/logged)
//   sessionId : the SSE sessionId query param (channel binding)
//   nonce   : the current server nonce (from `event: clawsed-auth`
//             then rolled by result._meta.identityNonce)
//   method  : JSON-RPC method ("initialize" | "tools/call")
//   params  : the request params WITH _meta.clawsedIdentity removed
//             (caller must delete it first; rqh is over params')
function buildEnvelope(keyObjs, apiKey, sessionId, nonce, method, params) {
  const akf = clawsedSha256B64u(Buffer.from(apiKey, "utf8"));
  const rqh = clawsedSha256B64u(
    Buffer.from(clawsedCanonical(params), "utf8")
  );
  const ts = clawsedNowTs();
  const body = {
    dom: CLAWSED_DOM,
    akf: akf,
    sid: sessionId,
    non: nonce,
    ts: ts,
    mth: method,
    rqh: rqh,
  };
  const signedString = clawsedCanonical(body);
  const { privateKey, pub } = keyObjs;
  const sig = crypto.sign(null, Buffer.from(signedString, "utf8"), privateKey);
  const pubB64u = clawsedB64u(pub);
  const kid = clawsedB64u(
    crypto.createHash("sha256").update(pub).digest()
  ).slice(0, 22);
  return {
    v: 1,
    pub: pubB64u,
    kid: kid,
    akf: akf,
    sid: sessionId,
    non: nonce,
    ts: ts,
    mth: method,
    rqh: rqh,
    sig: clawsedB64u(sig),
  };
}

// Convenience used by the parity test: derive from hex seed/salt and
// return { pubB64u, kid, canonical, sigB64u } for a fixed body. This
// mirrors exactly what `buildEnvelope` does on the signed `body`.
function signCanonicalBody(seedHex, saltHex, body) {
  const seed = Buffer.from(seedHex, "hex");
  const salt = Buffer.from(saltHex, "hex");
  const { privateKey, pub } = deriveKeyObjects(seed, salt);
  const canonical = clawsedCanonical(body);
  const sig = crypto.sign(null, Buffer.from(canonical, "utf8"), privateKey);
  const pubB64u = clawsedB64u(pub);
  const kid = clawsedB64u(
    crypto.createHash("sha256").update(pub).digest()
  ).slice(0, 22);
  return {
    pubB64u: pubB64u,
    kid: kid,
    canonical: canonical,
    sigB64u: clawsedB64u(sig),
  };
}

module.exports = {
  CLAWSED_DOM,
  clawsedB64u,
  clawsedSha256B64u,
  clawsedCanonical,
  clawsedNowTs,
  deriveKeyObjects,
  buildEnvelope,
  signCanonicalBody,
};
