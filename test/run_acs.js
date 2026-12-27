"use strict";
// Acceptance-check harness for the relay lifecycle work (ID-001..005).
// Runs against src/ with a stubbed upstream. Exit 0 = all checks green.
const fs = require("fs");
const path = require("path");
const http = require("http");
const crypto = require("crypto");
const assert = require("assert");

const SRC = path.join(__dirname, "..", "src");
const TEST_COPY = path.join(SRC, "_relay_under_test.js");

// --- test copy with ClientSession export (prod file stays untouched) ---
fs.writeFileSync(
  TEST_COPY,
  fs.readFileSync(path.join(SRC, "relay.js"), "utf8") +
    "\nmodule.exports.__test = { ClientSession };\n"
);

const log = require(path.join(SRC, "log.js"));
const pubkeyCache = require(path.join(SRC, "pubkey_cache.js"));
const { clientIp, clientIpFromXff } = require(path.join(SRC, "clientIp.js"));
const relayMod = require(TEST_COPY);
const { ClientSession } = relayMod.__test;
const { buildServer } = relayMod;

// capture warn/info logs
const warns = [];
const origWarn = log.warn;
log.warn = (m, f) => {
  warns.push({ m, f });
  origWarn(m, f);
};

let passed = 0;
function ok(name, cond) {
  if (!cond) {
    console.error("FAIL: " + name);
    process.exitCode = 1;
  } else {
    passed++;
    console.log("PASS: " + name);
  }
}

function makeSession(cfgExtra) {
  const writes = [];
  const res = {
    writable: true,
    write: (s) => {
      writes.push(String(s));
      return true;
    },
  };
  const cfg = Object.assign(
    { coreUrl: "http://127.0.0.1:9", e2eEnabled: true, upstreamTimeoutMs: 60 },
    cfgExtra || {}
  );
  const s = new ClientSession(cfg, {}, { entityId: 42 }, res, null, null, {}, "fixture-agent-key");
  // stub the upstream so no network is touched
  s.up.ready = async () => {};
  s.up.close = () => {};
  s._awaitNonce = async () => {};
  s._stamp = (f) => f;
  s._maybeSealWriteBody = async () => {};
  const sent = [];
  s.up.postMessage = async (f) => {
    sent.push(f);
  };
  return { s, writes, sent };
}
const tick = () => new Promise((r) => setImmediate(r));

(async () => {
  // ============== ID-005: XFF resolver (ac-3 / ac-4) ==============
  ok(
    "ID-005 ac-3: spoofed XFF 'attacker, real-client' + hops=1 -> real-client",
    clientIpFromXff("attacker, real-client", 1) === "real-client" &&
      clientIp(
        { headers: { "x-forwarded-for": "attacker, real-client" }, socket: { remoteAddress: "10.0.0.9" } },
        { xffTrustedHops: 1 }
      ) === "real-client"
  );
  ok(
    "ID-005 ac-4a: XFF absent -> socket peer (fail-safe)",
    clientIp({ headers: {}, socket: { remoteAddress: "10.0.0.9" } }, { xffTrustedHops: 1 }) === "10.0.0.9"
  );
  ok(
    "ID-005 ac-4b: hops beyond entry count -> null path -> socket peer (no left-spoof exposure)",
    clientIp(
      { headers: { "x-forwarded-for": "forged" }, socket: { remoteAddress: "10.0.0.9" } },
      { xffTrustedHops: 5 }
    ) === "10.0.0.9"
  );

  // ============== ID-001 ac-4/5: epoch lifecycle ==============
  {
    const { s, writes, sent } = makeSession();
    // happy path: single connection, correlated result fans exactly once, no epoch-drop
    s._queue.push({ jsonrpc: "2.0", id: 11, method: "tools/list", params: {} });
    s._drain();
    await tick();
    await tick();
    const before = warns.length;
    s._onUp({ jsonrpc: "2.0", id: 11, result: { tools: [] } });
    ok(
      "ID-001 ac-5: happy path — 1 send, 1 fan, no epoch/drop log",
      sent.length === 1 &&
        writes.some((w) => w.includes('"id":11')) &&
        warns.length === before &&
        s._epoch === 0
    );

    // forced reconnect mid-flight: exactly one replay, stale result dropped
    const { s: s2, writes: w2, sent: sent2 } = makeSession();
    s2._queue.push({ jsonrpc: "2.0", id: 21, method: "tools/call", params: { name: "x", arguments: {} } });
    s2._drain();
    await tick();
    await tick();
    ok("ID-001 setup: call in flight", sent2.length === 1 && s2._pending.has(21));
    s2._onReconnect(); // socket drop + new socket
    await tick();
    await tick();
    const replayed = sent2.length === 2 && sent2[1].id === 21;
    const entry = s2._pending.get(21);
    ok(
      "ID-001 ac-4a: exactly ONE replay on fresh socket, entry re-stamped to new epoch",
      replayed && entry && entry.epoch === 1 && s2._epoch === 1
    );
    // stale-socket result (old epoch) arrives — wait: entry now carries new
    // epoch. Simulate the pre-resend window instead: pending entry with old
    // epoch + live epoch already bumped.
    const { s: s3, writes: w3 } = makeSession();
    s3._pending.set(31, { timer: setTimeout(() => {}, 500), epoch: 0, frame: { id: 31 } });
    s3._epoch = 1;
    const warnsBefore = warns.length;
    const fanBefore = w3.length;
    s3._onUp({ jsonrpc: "2.0", id: 31, result: { stale: true } });
    ok(
      "ID-001 ac-4b: stale-epoch result -> ZERO fan + structured epoch-drop log",
      w3.length === fanBefore &&
        warns.length === warnsBefore + 1 &&
        warns[warns.length - 1].m.includes("epoch-drop")
    );
  }

  // ============== ID-004: result gating (ac-3/ac-5) ==============
  {
    const { s, writes } = makeSession();
    // ac-3: response after per-call timeout fired (same epoch) -> zero fan + drop log
    s._recordDeadCall(41);
    const wb = warns.length;
    const fb = writes.length;
    s._onUp({ jsonrpc: "2.0", id: 41, result: { late: true } });
    ok(
      "ID-004 ac-3: post-timeout result -> zero fan + late-result-drop log",
      writes.length === fb && warns.length === wb + 1 && warns[warns.length - 1].m.includes("late-result-drop")
    );
    // ac-5: unseen id -> clean exit, NO log, no fan, no throw
    const wb2 = warns.length;
    let threw = false;
    try {
      s._onUp({ jsonrpc: "2.0", id: 99, result: {} });
    } catch (_) {
      threw = true;
    }
    ok(
      "ID-004 ac-5: unseen-id result -> no throw, no log, no fan",
      !threw && warns.length === wb2 && writes.length === fb
    );
    // notifications and server-initiated REQUESTS still fan
    s._onUp({ jsonrpc: "2.0", method: "notifications/x", params: {} });
    const fanNotif = writes.length === fb + 2; // event:+data: lines per _sse write? _sse writes multiple chunks
    s._onUp({ jsonrpc: "2.0", id: 5, method: "sampling/createMessage", params: {} });
    ok("ID-004 guard: notifications + server-requests keep fanning", writes.length > fb && writes.some((w) => w.includes("notifications/x")) && writes.some((w) => w.includes("sampling/createMessage")));
  }

  // ============== ID-002: pubkey bust + retry once (ac-2/ac-3) ==============
  {
    let busts = 0;
    const origBust = pubkeyCache.bust;
    pubkeyCache.bust = () => {
      busts++;
    };
    const { s, writes, sent } = makeSession();
    // sealable write frame (e2eEnabled, store tool, plaintext text)
    s._queue.push({
      jsonrpc: "2.0",
      id: 51,
      method: "tools/call",
      params: { name: "clawsed_store_memory", arguments: { text: "hello" } },
    });
    s._drain();
    await tick();
    await tick();
    const pend = s._pending.get(51);
    ok("ID-002 setup: pristine pre-seal clone retained", sent.length === 1 && pend && pend.pristine && pend.pristine.params.arguments.text === "hello");
    // first mismatch -> exactly one bust + one retry (re-send)
    s._onUp({ jsonrpc: "2.0", id: 51, error: { code: -32011, message: "PUBKEY_VERSION_MISMATCH: rotate" } });
    await tick();
    await tick();
    ok(
      "ID-002 ac-2: one bust + exactly one retry re-send, no fan yet",
      busts === 1 && sent.length === 2 && sent[1].id === 51 && !writes.some((w) => w.includes("PUBKEY_VERSION_MISMATCH"))
    );
    // second mismatch -> terminal error to caller, NO further fetch/bust
    s._onUp({ jsonrpc: "2.0", id: 51, error: { code: -32011, message: "PUBKEY_VERSION_MISMATCH: still" } });
    await tick();
    ok(
      "ID-002 ac-3: double mismatch -> terminal fan, no third attempt",
      busts === 1 && sent.length === 2 && writes.some((w) => w.includes("PUBKEY_VERSION_MISMATCH")) && !s._pending.has(51)
    );
    pubkeyCache.bust = origBust;
  }

  // ============== ID-003 ac-2: 2MiB+ POST -> HTTP 413 JSON (e2e) ==============
  await (async () => {
    // fake core: answers resolveRelayApiKey; /sse kept open silently
    const fakeCore = http.createServer((req, res) => {
      if (req.method === "POST") {
        let b = [];
        req.on("data", (c) => b.push(c));
        req.on("end", () => {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ found: true, apiKeyId: 42, enabled: true, relaySigned: true }));
        });
      } else {
        res.writeHead(200, { "Content-Type": "text/event-stream" });
        res.write(": fake core sse\n\n"); // keep open, never ready
      }
    });
    await new Promise((r) => fakeCore.listen(0, "127.0.0.1", r));
    const corePort = fakeCore.address().port;

    const cfg = {
      relaySeed: crypto.randomBytes(32),
      relaySalt: crypto.randomBytes(16),
      coreUrl: "http://127.0.0.1:" + corePort,
      coreRpcUrl: "http://127.0.0.1:" + corePort,
      coreApiKey: "test",
      publicUrl: "http://127.0.0.1:0",
      upstreamTimeoutMs: 2000,
      xffTrustedHops: 1,
      e2eEnabled: false,
      port: 0,
    };
    const { server: srv } = buildServer(cfg);
    await new Promise((r) => srv.listen(0, "127.0.0.1", r));
    const rport = srv.address().port;

    // open SSE (session rs1 created BEFORE upstream ready)
    const sseReq = http.request({
      host: "127.0.0.1",
      port: rport,
      path: "/sse",
      headers: { "X-Clawsed-Api-Key": "fixture-agent-key" },
    });
    sseReq.end();
    await new Promise((resolve) => sseReq.on("response", resolve));
    await new Promise((r) => setTimeout(r, 300)); // let auth+session settle

    const result = await new Promise((resolve, reject) => {
      const post = http.request(
        {
          host: "127.0.0.1",
          port: rport,
          path: "/sse?relaySession=rs1",
          method: "POST",
          headers: { "Content-Type": "application/json" },
        },
        (res) => {
          let body = "";
          res.on("data", (c) => (body += c));
          res.on("end", () => resolve({ status: res.statusCode, ct: res.headers["content-type"], body }));
        }
      );
      post.on("error", reject);
      // stream ~3 MiB
      const chunk = Buffer.alloc(256 * 1024, 65);
      for (let i = 0; i < 12; i++) post.write(chunk);
      post.end();
    }).catch((e) => ({ error: String(e) }));

    ok(
      "ID-003 ac-2: 3MiB POST -> HTTP 413 application/json {error, code} (no TCP reset)",
      result.status === 413 &&
        String(result.ct).includes("application/json") &&
        (() => {
          try {
            const j = JSON.parse(result.body);
            return typeof j.error === "string" && j.code === "BODY_TOO_LARGE";
          } catch (_) {
            return false;
          }
        })()
    );
    sseReq.destroy();
    srv.close();
    fakeCore.close();
  })();

  console.log("\n" + passed + " checks passed, exit=" + (process.exitCode || 0));
  fs.unlinkSync(TEST_COPY);
  process.exit(process.exitCode || 0);
})().catch((e) => {
  console.error("HARNESS ERROR:", e);
  try {
    fs.unlinkSync(TEST_COPY);
  } catch (_) {}
  process.exit(1);
});
