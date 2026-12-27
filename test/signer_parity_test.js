"use strict";

// idv1 §7 signer parity test.
//
// Reproduces the deterministic vector committed at
//   clawsed_server/test/fixtures/idv1_vector.json
// from seedHex/saltHex. The relay signer MUST produce the EXACT
//   expectedPubB64u / expectedKid / expectedCanonical / expectedSigB64u
// — any mismatch is a contract violation that must be fixed before
// commit (idv1 contract §7, hosted_relay_contract §7).
//
// Self-contained: `node --test` or plain `node test/signer_parity_test.js`.

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");

const signer = require("../src/idv1_signer.js");

// The fixture is vendored at test/fixtures/idv1_vector.json so the
// relay tree is fully self-contained (npm test works in a fresh
// clone with no sibling clawsed_server checkout). If the vendored
// copy is missing we fall back to the monorepo path so in-tree
// developers still byte-lock against the canonical server fixture.
const FIXTURE_VENDORED = path.resolve(
  __dirname,
  "fixtures",
  "idv1_vector.json"
);
const FIXTURE_MONOREPO = path.resolve(
  __dirname,
  "..",
  "..",
  "clawsed_server",
  "test",
  "fixtures",
  "idv1_vector.json"
);
const FIXTURE_PATH = fs.existsSync(FIXTURE_VENDORED)
  ? FIXTURE_VENDORED
  : FIXTURE_MONOREPO;

function loadFixture() {
  const raw = fs.readFileSync(FIXTURE_PATH, "utf8");
  return JSON.parse(raw);
}

function compute(fx) {
  return signer.signCanonicalBody(fx.seedHex, fx.saltHex, fx.body);
}

test("idv1 §7 fixture parity — pub / kid / canonical / sig", () => {
  const fx = loadFixture();
  const got = compute(fx);

  assert.equal(
    got.pubB64u,
    fx.expectedPubB64u,
    "pub mismatch (HKDF/Ed25519 derivation)"
  );
  assert.equal(got.kid, fx.expectedKid, "kid mismatch (SHA256(pub)[:22])");
  assert.equal(
    got.canonical,
    fx.expectedCanonical,
    "canonical mismatch (canonicalEncode)"
  );
  assert.equal(
    got.sigB64u,
    fx.expectedSigB64u,
    "sig mismatch (Ed25519 over utf8(canonical))"
  );
});

test("HKDF info constant matches the fixture", () => {
  const fx = loadFixture();
  assert.equal(signer.CLAWSED_DOM, fx.hkdfInfo);
});

test("buildEnvelope echoes the signed body fields verbatim", () => {
  const fx = loadFixture();
  const seed = Buffer.from(fx.seedHex, "hex");
  const salt = Buffer.from(fx.saltHex, "hex");
  const keyObjs = signer.deriveKeyObjects(seed, salt);
  const env = signer.buildEnvelope(
    keyObjs,
    "some-core-api-key",
    "S1",
    "6e6f6e6365",
    "initialize",
    { hello: "world" }
  );
  // Structural / non-secret assertions only.
  assert.equal(env.v, 1);
  assert.equal(env.pub, fx.expectedPubB64u);
  assert.equal(env.kid, fx.expectedKid);
  assert.equal(env.sid, "S1");
  assert.equal(env.non, "6e6f6e6365");
  assert.equal(env.mth, "initialize");
  assert.equal(typeof env.sig, "string");
  assert.equal(typeof env.rqh, "string");
  assert.equal(typeof env.akf, "string");
});

// Standalone reporter so a plain `node test/signer_parity_test.js`
// prints the computed-vs-fixture values (the report the task wants).
if (require.main === module) {
  const fx = loadFixture();
  const got = compute(fx);
  const row = (label, g, e) =>
    `${label.padEnd(10)} computed=${g}\n${" ".repeat(11)}fixture =${e}\n` +
    `${" ".repeat(11)}${g === e ? "MATCH" : "*** MISMATCH ***"}`;
  console.log(row("pub", got.pubB64u, fx.expectedPubB64u));
  console.log(row("kid", got.kid, fx.expectedKid));
  console.log(row("canonical", got.canonical, fx.expectedCanonical));
  console.log(row("sig", got.sigB64u, fx.expectedSigB64u));
}
