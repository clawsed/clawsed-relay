"use strict";

// X-Forwarded-For hop resolver test (ID-005). Asserts the shared
// client-IP module reads XFF from the RIGHT (trusted-proxy hops) and
// never the attacker-prependable left, and fails safe to the socket
// peer. Pure-Node, no external dep, so the relay's `npm test` keeps a
// zero-dependency footprint.

const test = require("node:test");
const assert = require("node:assert/strict");

const { clientIp, clientIpFromXff } = require("../src/clientIp.js");

test("clientIpFromXff reads the Nth entry from the right", () => {
  assert.equal(clientIpFromXff("1.1.1.1, 2.2.2.2, 3.3.3.3", 1), "3.3.3.3");
  assert.equal(clientIpFromXff("1.1.1.1, 2.2.2.2, 3.3.3.3", 2), "2.2.2.2");
});

test("a spoofed left-most entry is never returned", () => {
  // depth=1 behind a single trusted proxy: the genuine client is the
  // rightmost hop; the forged left entry must be ignored.
  assert.equal(clientIpFromXff("attacker, real-client", 1), "real-client");
});

test("out-of-range hop returns null (no fall-through to a spoofable index)", () => {
  assert.equal(clientIpFromXff("only-one", 2), null);
  assert.equal(clientIpFromXff("a, b", 5), null);
});

test("absent / malformed header returns null", () => {
  assert.equal(clientIpFromXff(undefined, 1), null);
  assert.equal(clientIpFromXff("", 1), null);
  assert.equal(clientIpFromXff("   ,  ", 1), null);
});

test("depth < 1 is rejected (never exposes index 0)", () => {
  assert.equal(clientIpFromXff("a, b", 0), null);
  assert.equal(clientIpFromXff("a, b", -1), null);
});

test("clientIp resolves the trusted-hop entry, not the forged left", () => {
  const req = {
    headers: { "x-forwarded-for": "attacker, real-client" },
    socket: { remoteAddress: "10.0.0.9" },
  };
  assert.equal(clientIp(req, { xffTrustedHops: 1 }), "real-client");
});

test("clientIp fails safe to the socket peer when XFF is absent", () => {
  const req = { headers: {}, socket: { remoteAddress: "10.0.0.9" } };
  assert.equal(clientIp(req, { xffTrustedHops: 1 }), "10.0.0.9");
});

test("clientIp fails safe to the socket peer when the hop is out of range", () => {
  const req = {
    headers: { "x-forwarded-for": "forged" },
    socket: { remoteAddress: "10.0.0.9" },
  };
  // hop=5 > entries → null from the resolver → socket peer, NOT 'forged'.
  assert.equal(clientIp(req, { xffTrustedHops: 5 }), "10.0.0.9");
});

test("clientIp falls back to X-Real-IP before the socket peer", () => {
  const req = {
    headers: { "x-real-ip": "5.5.5.5" },
    socket: { remoteAddress: "10.0.0.9" },
  };
  assert.equal(clientIp(req, { xffTrustedHops: 1 }), "5.5.5.5");
});

test("clientIp never throws and always returns a string", () => {
  assert.equal(typeof clientIp({}, {}), "string");
  assert.equal(typeof clientIp({ headers: {} }, undefined), "string");
});
