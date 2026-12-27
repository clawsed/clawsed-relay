"use strict";

// [RELAY-E2E Phase 2] Roundtrip smoke test for hpke_seal.js.
//
// Validates that:
//   1. A freshly-sealed envelope decrypts back to the original plaintext
//      under a matching X25519 recipient privkey.
//   2. Tampering the ciphertext fails AEAD verification.
//   3. Wrong privkey fails (ECDH derives different shared secret).
//   4. Tampering pubkeyVersion in the envelope fails (aad mismatch).
//
// This is intentionally a single-file pure-Node test — no external
// dep — so the relay container's `npm test` keeps zero dependencies.

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");

const hpke = require("../src/hpke_seal.js");

const PROTOCOL_LABEL = Buffer.from("clawsed/relay-e2e/v1", "utf8");

function b64uDecode(s) {
  return Buffer.from(String(s).replace(/-/g, "+").replace(/_/g, "/"), "base64");
}

function _rawPubFromKey(k) {
  const spki = k.export({ type: "spki", format: "der" });
  return spki.subarray(spki.length - 32);
}

function _spkiFromRawX25519(raw32) {
  return Buffer.concat([
    Buffer.from("302a300506032b656e032100", "hex"),
    raw32,
  ]);
}

// Mirror of the dashboard's unseal path (in JS so we can run it here).
function unseal(envelope, recipientPrivKeyObj, pubkeyVersionExpected) {
  if (!envelope || envelope.v !== 1) throw new Error("bad envelope version");
  if (envelope.alg !== hpke.ALG) throw new Error("alg mismatch");
  if (envelope.pkv !== pubkeyVersionExpected) {
    throw new Error("pubkeyVersion mismatch");
  }
  const epk = b64uDecode(envelope.epk);
  const ct = b64uDecode(envelope.ct);
  if (epk.length !== 32) throw new Error("epk wrong size");
  const recipientPubBytes = _rawPubFromKey(
    crypto.createPublicKey(recipientPrivKeyObj)
  );
  const epkPubObj = crypto.createPublicKey({
    key: _spkiFromRawX25519(epk),
    type: "spki",
    format: "der",
  });
  const sharedSecret = crypto.diffieHellman({
    privateKey: recipientPrivKeyObj,
    publicKey: epkPubObj,
  });
  const info = Buffer.concat([PROTOCOL_LABEL, recipientPubBytes, epk]);
  const okm = Buffer.from(
    crypto.hkdfSync("sha256", sharedSecret, Buffer.alloc(0), info, 44)
  );
  const key = okm.subarray(0, 32);
  const nonce = okm.subarray(32, 44);
  const tag = ct.subarray(ct.length - 16);
  const body = ct.subarray(0, ct.length - 16);
  const versionBuf = Buffer.alloc(4);
  versionBuf.writeUInt32BE(envelope.pkv, 0);
  const aad = Buffer.concat([PROTOCOL_LABEL, versionBuf]);
  const decipher = crypto.createDecipheriv("chacha20-poly1305", key, nonce, {
    authTagLength: 16,
  });
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(body), decipher.final()]);
}

test("seal then unseal roundtrips plaintext", () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("x25519");
  const recipientRawPub = _rawPubFromKey(publicKey);
  const recipientB64 = Buffer.from(recipientRawPub).toString("base64");

  const plaintext = Buffer.from(
    "[DECISION-RELAY-E2E] core never sees this string",
    "utf8"
  );

  const envelope = hpke.seal(plaintext, recipientB64, 1);

  assert.equal(envelope.v, 1);
  assert.equal(envelope.alg, hpke.ALG);
  assert.equal(envelope.pkv, 1);
  assert.ok(envelope.epk && envelope.epk.length > 30);
  assert.ok(envelope.ct && envelope.ct.length > 0);

  const recovered = unseal(envelope, privateKey, 1);
  assert.equal(recovered.toString("utf8"), plaintext.toString("utf8"));
});

test("each seal produces a fresh ephemeral key", () => {
  const { publicKey } = crypto.generateKeyPairSync("x25519");
  const recipientB64 = Buffer.from(_rawPubFromKey(publicKey)).toString("base64");
  const pt = Buffer.from("same body twice", "utf8");
  const a = hpke.seal(pt, recipientB64, 1);
  const b = hpke.seal(pt, recipientB64, 1);
  // ephemeral key MUST differ → ciphertext MUST differ.
  assert.notEqual(a.epk, b.epk);
  assert.notEqual(a.ct, b.ct);
});

test("wrong privkey fails to decrypt", () => {
  const { publicKey: pkA } = crypto.generateKeyPairSync("x25519");
  const { privateKey: skB } = crypto.generateKeyPairSync("x25519");
  const recipientB64 = Buffer.from(_rawPubFromKey(pkA)).toString("base64");
  const envelope = hpke.seal(Buffer.from("secret", "utf8"), recipientB64, 1);
  assert.throws(() => unseal(envelope, skB, 1));
});

test("tampered ciphertext fails AEAD", () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("x25519");
  const recipientB64 = Buffer.from(_rawPubFromKey(publicKey)).toString("base64");
  const envelope = hpke.seal(Buffer.from("secret", "utf8"), recipientB64, 1);
  // flip a bit in the ct
  const tampered = b64uDecode(envelope.ct);
  tampered[0] ^= 1;
  envelope.ct = Buffer.from(tampered)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
  assert.throws(() => unseal(envelope, privateKey, 1));
});

test("pubkeyVersion downgrade fails AAD verification", () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("x25519");
  const recipientB64 = Buffer.from(_rawPubFromKey(publicKey)).toString("base64");
  const envelope = hpke.seal(Buffer.from("secret", "utf8"), recipientB64, 2);
  // dashboard says "we're on version 3 now"; tampered envelope claims v3
  envelope.pkv = 3;
  assert.throws(() => unseal(envelope, privateKey, 3));
});

test("seal rejects malformed pubkey length", () => {
  // 31-byte (instead of 32) raw pubkey.
  const bad = Buffer.alloc(31, 0x42).toString("base64");
  assert.throws(() => hpke.seal(Buffer.from("x", "utf8"), bad, 1));
});

test("seal rejects non-positive pubkeyVersion", () => {
  const { publicKey } = crypto.generateKeyPairSync("x25519");
  const recipientB64 = Buffer.from(_rawPubFromKey(publicKey)).toString("base64");
  assert.throws(() =>
    hpke.seal(Buffer.from("x", "utf8"), recipientB64, 0)
  );
  assert.throws(() =>
    hpke.seal(Buffer.from("x", "utf8"), recipientB64, -1)
  );
});
