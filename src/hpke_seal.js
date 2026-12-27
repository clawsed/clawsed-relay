"use strict";

// HPKE-style envelope sealing for [RELAY-E2E Phase 2].
//
// Encrypts an agent's plaintext memo body against the recipient (vault
// user)'s X25519 pubkey. The output is a self-describing envelope the
// dashboard unwraps with its X25519 privkey before handing the cleartext
// to saveSecureMemory.
//
// PROTOCOL (relay-v3-hpke):
//   1. Generate ephemeral X25519 keypair (epk_pub, epk_priv).
//   2. ECDH(epk_priv, recipient_pub) → shared_secret (32 bytes).
//   3. HKDF-SHA256 over shared_secret with:
//        salt   = empty (RFC 5869 default)
//        info   = "clawsed/relay-e2e/v1" || recipient_pub || epk_pub
//        length = 44 bytes → split into:
//                  - 32 byte ChaCha20-Poly1305 key
//                  - 12 byte nonce
//   4. ChaCha20-Poly1305 AEAD encrypt the body with:
//        aad = "clawsed/relay-e2e/v1" || pubkeyVersion (4 bytes BE)
//      → ciphertext + 16 byte tag (single byte string).
//   5. Wire shape (JSON-safe):
//        { v: 1,
//          alg: "x25519-hkdf-sha256-chacha20-poly1305",
//          epk: base64url(epk_pub),
//          pkv: pubkeyVersion,
//          ct:  base64url(ciphertext_with_tag) }
//
// The dashboard reverses these steps with its own privkey. Nonce is
// deterministic from the ECDH+HKDF so we don't need to store it; the
// freshness comes from the per-call ephemeral keypair (every call gets
// a unique epk → unique shared_secret → unique key/nonce).
//
// Threat model notes:
//   - We do NOT key-confirm beyond the AEAD tag. If the dashboard's
//     privkey is wrong the unseal fails with an explicit auth error.
//   - We bind the pubkeyVersion into the AAD so a downgrade attack
//     (relay holding an older recipient pubkey while the user has
//     rotated) surfaces as a tag-verify failure on the dashboard side
//     instead of silently encrypting against a stale key.
//   - Node 18+ provides x25519, hkdf, and chacha20-poly1305 natively;
//     this file deliberately avoids any npm dep so the open-source
//     relay container has zero runtime dependencies.

const crypto = require("crypto");

const PROTOCOL_LABEL = Buffer.from("clawsed/relay-e2e/v1", "utf8");
const RESP_PROTOCOL_LABEL = Buffer.from("clawsed/relay-e2e-resp/v1", "utf8");
const ALG = "x25519-hkdf-sha256-chacha20-poly1305";
const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
const X25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");

function b64uEncode(buf) {
  return Buffer.from(buf)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function b64Decode(s) {
  return Buffer.from(String(s).replace(/-/g, "+").replace(/_/g, "/"), "base64");
}

// Derive ChaCha20-Poly1305 key+nonce material via HKDF-SHA256.
// Salt is empty (RFC 5869 §2.2 — empty salt is well-defined). The
// info string binds the derivation to BOTH the recipient pubkey and
// the ephemeral pubkey so cross-protocol replay can't shift keys
// between two relay sessions that happen to share an ECDH secret.
function deriveAeadMaterial(sharedSecret, recipientPubBytes, epkPubBytes) {
  const info = Buffer.concat([
    PROTOCOL_LABEL,
    recipientPubBytes,
    epkPubBytes,
  ]);
  // Node 18+ exposes crypto.hkdfSync synchronously; total output 44 bytes
  // → first 32 for the AEAD key, last 12 for the nonce.
  const okm = crypto.hkdfSync(
    "sha256",
    sharedSecret,
    Buffer.alloc(0),
    info,
    44
  );
  // hkdfSync returns an ArrayBuffer — coerce to Buffer for slice().
  const buf = Buffer.from(okm);
  return {
    key: buf.subarray(0, 32),
    nonce: buf.subarray(32, 44),
  };
}

// Seal `plaintextBuf` (Buffer) against the recipient's base64
// X25519 pubkey + pubkey version. Returns the JSON-safe envelope
// described in the protocol doc above.
//
// `pubkeyVersion` is bound INTO the AEAD aad so a stale-pubkey relay
// can't silently downgrade — the dashboard verifies aad before decrypt.
function seal(plaintextBuf, recipientPubB64, pubkeyVersion) {
  if (!Buffer.isBuffer(plaintextBuf)) {
    throw new TypeError("seal: plaintextBuf must be a Buffer");
  }
  if (typeof recipientPubB64 !== "string" || !recipientPubB64) {
    throw new TypeError("seal: recipientPubB64 must be a non-empty string");
  }
  if (!Number.isInteger(pubkeyVersion) || pubkeyVersion < 1) {
    throw new TypeError("seal: pubkeyVersion must be a positive integer");
  }

  const recipientPubBytes = b64Decode(recipientPubB64);
  if (recipientPubBytes.length !== 32) {
    throw new Error(
      "seal: recipient pubkey must decode to exactly 32 bytes (got " +
        recipientPubBytes.length +
        ")"
    );
  }

  // Generate ephemeral X25519 keypair. Node 18 exposes this via
  // generateKeyPairSync('x25519') — KEM-side ephemeral, never persisted
  // beyond this function call.
  const { publicKey: epkPubObj, privateKey: epkPrivObj } =
    crypto.generateKeyPairSync("x25519");
  const epkPubBytes = epkPubObj.export({ type: "spki", format: "der" });
  // The SPKI-DER blob has a 12-byte header before the raw 32-byte point.
  // Strip it so the wire-encoded epk matches the recipient's raw-32-byte
  // representation (vault_user.pubkeyX25519 is the raw 32 bytes).
  const rawEpkPub = epkPubBytes.subarray(epkPubBytes.length - 32);

  // Wrap the recipient raw-32 pubkey back as a KeyObject for diffieHellman.
  const recipientPubKeyObj = crypto.createPublicKey({
    key: Buffer.concat([
      // SPKI prefix for X25519: 0x302a300506032b656e032100 (12 bytes)
      Buffer.from("302a300506032b656e032100", "hex"),
      recipientPubBytes,
    ]),
    format: "der",
    type: "spki",
  });

  const sharedSecret = crypto.diffieHellman({
    privateKey: epkPrivObj,
    publicKey: recipientPubKeyObj,
  });

  const { key, nonce } = deriveAeadMaterial(
    sharedSecret,
    recipientPubBytes,
    rawEpkPub
  );

  // Bind the protocol label + pubkey version into the AEAD aad so a
  // tampered envelope (or a relay holding a stale pubkey version)
  // surfaces as a tag-verify failure on the dashboard.
  const versionBuf = Buffer.alloc(4);
  versionBuf.writeUInt32BE(pubkeyVersion, 0);
  const aad = Buffer.concat([PROTOCOL_LABEL, versionBuf]);

  const cipher = crypto.createCipheriv("chacha20-poly1305", key, nonce, {
    authTagLength: 16,
  });
  cipher.setAAD(aad);
  const ctChunks = [cipher.update(plaintextBuf), cipher.final()];
  const tag = cipher.getAuthTag();
  const ctWithTag = Buffer.concat([...ctChunks, tag]);

  return {
    v: 1,
    alg: ALG,
    epk: b64uEncode(rawEpkPub),
    pkv: pubkeyVersion,
    ct: b64uEncode(ctWithTag),
  };
}

function _isAllZero(buf) {
  let acc = 0;
  for (let i = 0; i < buf.length; i++) acc |= buf[i];
  return acc === 0;
}

function _wipeBuf(buf) {
  if (Buffer.isBuffer(buf)) buf.fill(0);
}

// Strict Base64url / Base64 decoder (counterpart to Dart decodeRelayHpkeBase64Url).
function decodeRespB64u(s) {
  if (typeof s !== "string" || s.length === 0) {
    throw new Error("invalid base64url: empty or non-string");
  }
  if (!/^[A-Za-z0-9+/_-]*={0,2}$/.test(s) || s.includes("====")) {
    throw new Error("invalid base64url characters");
  }
  const normalized = s.replace(/-/g, "+").replace(/_/g, "/");
  let padded;
  if (normalized.includes("=")) {
    if (!/^[^=]+={1,2}$/.test(normalized) || normalized.length % 4 !== 0) {
      throw new Error("invalid base64url padding");
    }
    padded = normalized;
  } else {
    const mod = normalized.length % 4;
    if (mod === 1) {
      throw new Error("invalid base64url length");
    }
    padded = mod === 0 ? normalized : normalized + "=".repeat(4 - mod);
  }
  return Buffer.from(padded, "base64");
}

function replyKeyPairFromSeed(seedBuf32) {
  if (!Buffer.isBuffer(seedBuf32) || seedBuf32.length !== 32) {
    throw new TypeError("replyKeyPairFromSeed: seed must be 32-byte Buffer");
  }
  if (_isAllZero(seedBuf32)) {
    throw new Error("replyKeyPairFromSeed: seed must not be all-zero");
  }
  const privBytes = Buffer.from(seedBuf32);
  let pkcs8 = null;
  let spki = null;
  try {
    pkcs8 = Buffer.concat([X25519_PKCS8_PREFIX, privBytes]);
    const privObj = crypto.createPrivateKey({
      key: pkcs8,
      format: "der",
      type: "pkcs8",
    });
    const pubObj = crypto.createPublicKey(privObj);
    spki = pubObj.export({ type: "spki", format: "der" });
    const pubBytes = Buffer.from(spki.subarray(spki.length - 32));
    if (pubBytes.length !== 32 || _isAllZero(pubBytes)) {
      throw new Error("replyKeyPairFromSeed: derived pubkey invalid");
    }
    return {
      privBytes,
      pubBytes,
      pubB64u: b64uEncode(pubBytes),
      wiped: false,
      wipe() {
        privBytes.fill(0);
        this.wiped = true;
      },
    };
  } finally {
    _wipeBuf(pkcs8);
    _wipeBuf(spki);
  }
}

function generateReplyKeyPair() {
  const { privateKey } = crypto.generateKeyPairSync("x25519");
  let pkcs8 = null;
  let seed = null;
  try {
    pkcs8 = privateKey.export({ type: "pkcs8", format: "der" });
    seed = Buffer.from(pkcs8.subarray(pkcs8.length - 32));
    return replyKeyPairFromSeed(seed);
  } finally {
    _wipeBuf(pkcs8);
    _wipeBuf(seed);
  }
}

function openResponse(wireEnvelope, replyKey) {
  if (
    !replyKey ||
    typeof replyKey !== "object" ||
    replyKey.wiped === true ||
    !Buffer.isBuffer(replyKey.privBytes) ||
    replyKey.privBytes.length !== 32 ||
    _isAllZero(replyKey.privBytes) ||
    !Buffer.isBuffer(replyKey.pubBytes) ||
    replyKey.pubBytes.length !== 32 ||
    _isAllZero(replyKey.pubBytes)
  ) {
    throw new Error("openResponse: invalid or wiped replyKey");
  }
  if (!wireEnvelope || typeof wireEnvelope !== "object" || Array.isArray(wireEnvelope)) {
    throw new Error("openResponse: wireEnvelope must be an object");
  }
  const env = wireEnvelope._hpke_resp;
  if (!env || typeof env !== "object" || Array.isArray(env)) {
    throw new Error("openResponse: missing _hpke_resp envelope");
  }
  if (env.v !== 1) {
    throw new Error("openResponse: unsupported envelope version");
  }
  if (env.alg !== ALG) {
    throw new Error("openResponse: unsupported algorithm");
  }
  if (typeof env.epk !== "string" || typeof env.ct !== "string") {
    throw new Error("openResponse: missing epk or ct");
  }
  const epkRaw = decodeRespB64u(env.epk);
  if (epkRaw.length !== 32 || _isAllZero(epkRaw)) {
    throw new Error("openResponse: invalid ephemeral pubkey");
  }
  const ctWithTag = decodeRespB64u(env.ct);
  if (ctWithTag.length < 16) {
    throw new Error("openResponse: ciphertext too short");
  }

  let pkcs8 = null;
  let sharedSecret = null;
  let okm = null;
  let key = null;
  let nonce = null;
  let ptBuf = null;
  try {
    pkcs8 = Buffer.concat([X25519_PKCS8_PREFIX, replyKey.privBytes]);
    const privKeyObj = crypto.createPrivateKey({
      key: pkcs8,
      format: "der",
      type: "pkcs8",
    });
    const epkPubObj = crypto.createPublicKey({
      key: Buffer.concat([X25519_SPKI_PREFIX, epkRaw]),
      format: "der",
      type: "spki",
    });
    sharedSecret = crypto.diffieHellman({
      privateKey: privKeyObj,
      publicKey: epkPubObj,
    });
    if (!Buffer.isBuffer(sharedSecret) || sharedSecret.length !== 32 || _isAllZero(sharedSecret)) {
      throw new Error("openResponse: ECDH shared secret invalid or all-zero");
    }
    const info = Buffer.concat([RESP_PROTOCOL_LABEL, replyKey.pubBytes, epkRaw]);
    okm = Buffer.from(
      crypto.hkdfSync("sha256", sharedSecret, Buffer.alloc(0), info, 44)
    );
    key = Buffer.from(okm.subarray(0, 32));
    nonce = Buffer.from(okm.subarray(32, 44));
    const body = ctWithTag.subarray(0, ctWithTag.length - 16);
    const tag = ctWithTag.subarray(ctWithTag.length - 16);
    const aad = Buffer.concat([RESP_PROTOCOL_LABEL, replyKey.pubBytes]);
    const decipher = crypto.createDecipheriv("chacha20-poly1305", key, nonce, {
      authTagLength: 16,
    });
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    ptBuf = Buffer.concat([decipher.update(body), decipher.final()]);
    return new TextDecoder("utf-8", { fatal: true }).decode(ptBuf);
  } finally {
    _wipeBuf(pkcs8);
    _wipeBuf(sharedSecret);
    _wipeBuf(okm);
    _wipeBuf(key);
    _wipeBuf(nonce);
    _wipeBuf(ptBuf);
  }
}

module.exports = {
  seal,
  openResponse,
  generateReplyKeyPair,
  replyKeyPairFromSeed,
  decodeRespB64u,
  ALG,
  RESP_PROTOCOL_LABEL,
};
