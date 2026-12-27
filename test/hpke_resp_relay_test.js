"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const crypto = require("node:crypto");

const hpke = require("../src/hpke_seal.js");
const signer = require("../src/idv1_signer.js");
const { buildServer, E2E_WRITE_TOOLS, E2E_RESPONSE_TOOLS } = require("../src/relay.js");

const RESP_LABEL = Buffer.from("clawsed/relay-e2e-resp/v1", "utf8");
const ALG = "x25519-hkdf-sha256-chacha20-poly1305";

function b64uEncode(buf) {
  return Buffer.from(buf)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function b64uDecode(s) {
  const norm = String(s).replace(/-/g, "+").replace(/_/g, "/");
  const pad = norm.length % 4 === 0 ? norm : norm + "=".repeat(4 - (norm.length % 4));
  return Buffer.from(pad, "base64");
}

function sealRespForTest(plaintext, replyPubB64u) {
  const replyPubBytes = b64uDecode(replyPubB64u);
  const { publicKey: epkPubObj, privateKey: epkPrivObj } = crypto.generateKeyPairSync("x25519");
  const epkDer = epkPubObj.export({ type: "spki", format: "der" });
  const epkRaw = epkDer.subarray(epkDer.length - 32);
  const replyPubObj = crypto.createPublicKey({
    key: Buffer.concat([Buffer.from("302a300506032b656e032100", "hex"), replyPubBytes]),
    format: "der",
    type: "spki",
  });
  const shared = crypto.diffieHellman({ privateKey: epkPrivObj, publicKey: replyPubObj });
  const info = Buffer.concat([RESP_LABEL, replyPubBytes, epkRaw]);
  const okm = Buffer.from(crypto.hkdfSync("sha256", shared, Buffer.alloc(0), info, 44));
  const key = okm.subarray(0, 32);
  const nonce = okm.subarray(32, 44);
  const aad = Buffer.concat([RESP_LABEL, replyPubBytes]);
  const cipher = crypto.createCipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
  cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(Buffer.from(plaintext, "utf8")), cipher.final(), cipher.getAuthTag()]);
  return {
    _hpke_resp: {
      v: 1,
      alg: ALG,
      epk: b64uEncode(epkRaw),
      ct: b64uEncode(ct),
    },
  };
}

function listen(server) {
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server.address().port)));
}

function closeServer(server) {
  try { server.closeAllConnections(); } catch (_) {}
  return new Promise((resolve) => server.close(() => resolve()));
}

function httpRequest(port, method, path, body, headers = {}) {
  const encoded = body === undefined ? null : Buffer.from(JSON.stringify(body));
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: "127.0.0.1",
        port,
        method,
        path,
        headers: Object.assign(
          {},
          headers,
          encoded ? { "Content-Type": "application/json", "Content-Length": encoded.length } : {}
        ),
      },
      (res) => {
        let out = "";
        res.setEncoding("utf8");
        res.on("data", (c) => (out += c));
        res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: out }));
        res.on("error", reject);
      }
    );
    req.on("error", reject);
    req.end(encoded || undefined);
  });
}

function openLegacySse(port) {
  return new Promise((resolve, reject) => {
    const events = [];
    let buf = "";
    const req = http.get(
      {
        host: "127.0.0.1",
        port,
        path: "/sse",
        headers: { "X-Clawsed-Api-Key": "test-agent-key" },
      },
      (res) => {
        if (res.statusCode !== 200) {
          reject(new Error("SSE status " + res.statusCode));
          return;
        }
        let resolved = false;
        res.setEncoding("utf8");
        res.on("data", (chunk) => {
          buf += chunk;
          let idx;
          while ((idx = buf.indexOf("\n\n")) !== -1) {
            const block = buf.slice(0, idx);
            buf = buf.slice(idx + 2);
            const evMatch = /^event: (.+)$/m.exec(block);
            const dataMatch = /^data: (.+)$/m.exec(block);
            if (evMatch && dataMatch) {
              events.push({ event: evMatch[1], data: dataMatch[1] });
              if (!resolved && evMatch[1] === "endpoint") {
                resolved = true;
                const ep = new URL(dataMatch[1]);
                resolve({ req, res, endpoint: ep.pathname + ep.search, events });
              }
            }
          }
        });
      }
    );
    req.on("error", reject);
  });
}

async function waitForSseJson(events, id, timeoutMs = 2000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    for (const ev of events) {
      if (ev.event !== "message") continue;
      try {
        const parsed = JSON.parse(ev.data);
        if (parsed && parsed.id === id) return parsed;
      } catch (_) {}
    }
    await new Promise((r) => setTimeout(r, 10));
  }
  throw new Error("timed out waiting for SSE response id=" + id);
}

async function makeHarness(onToolCall, cfgOverrides = {}) {
  const streams = new Map();
  const forwarded = [];
  let serial = 0;
  const core = http.createServer((req, res) => {
    const u = new URL(req.url, "http://localhost");
    if (u.pathname === "/mcp") {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ found: true, apiKeyId: 7, enabled: true, relaySigned: true }));
      });
      return;
    }
    if (u.pathname === "/sse") {
      const sid = "core-" + ++serial;
      streams.set(sid, res);
      res.writeHead(200, { "Content-Type": "text/event-stream" });
      res.write(`event: endpoint\ndata: /message?sessionId=${sid}\n\n`);
      res.write('event: clawsed-auth\ndata: {"nonce":"n-' + sid + '"}\n\n');
      req.on("close", () => streams.delete(sid));
      return;
    }
    if (u.pathname === "/message") {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        const frame = JSON.parse(body);
        forwarded.push(frame);
        res.writeHead(202);
        res.end();
        const sid = u.searchParams.get("sessionId");
        const stream = streams.get(sid);
        let reply;
        if (frame.method === "initialize") {
          reply = { jsonrpc: "2.0", id: frame.id, result: { serverInfo: { name: "stub-core" } } };
        } else if (frame.method === "tools/call") {
          reply = onToolCall(frame);
        } else {
          reply = { jsonrpc: "2.0", id: frame.id, result: {} };
        }
        stream.write("event: message\ndata: " + JSON.stringify(reply) + "\n\n");
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });
  const corePort = await listen(core);
  const cfg = {
    coreUrl: `http://127.0.0.1:${corePort}`,
    coreRpcUrl: `http://127.0.0.1:${corePort}`,
    coreApiKey: "rpc-key",
    relaySeed: Buffer.alloc(32, 0x11),
    relaySalt: Buffer.alloc(16, 0x22),
    publicUrl: "http://127.0.0.1",
    maxUpstreamRetries: 0,
    retryBaseMs: 1,
    retryMaxMs: 1,
    upstreamTimeoutMs: 2000,
    maxConnections: 16,
    ratePerMinute: 120,
    rateBurst: 30,
    e2eEnabled: false,
    pubkeyLookupTimeoutMs: 1000,
    ...cfgOverrides,
  };
  const built = buildServer(cfg);
  const relayPort = await listen(built.server);
  return {
    cfg,
    relayPort,
    forwarded,
    async stop() {
      try { clearInterval(built.sweepTimer); } catch (_) {}
      for (const cs of built.sessions.values()) {
        try { cs.closeDownstream(503, "test stop"); } catch (_) {}
      }
      for (const cs of built.streamSessions.values()) {
        try { cs.closeDownstream(503, "test stop"); } catch (_) {}
      }
      await closeServer(built.server);
      await closeServer(core);
    },
  };
}

test("(a) Paket-3.1-Vektor + Negativproben + wipe() in hpke_seal.js", { timeout: 5000 }, () => {
  const replySeedHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
  const expectedReplyPubHex = "8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f";
  const epkB64u = "NYBy1jZYgNGu6jKa35EhODhR7SGijjt16WXQ0s0WYlQ";
  const ctB64u = "B5yrirSOqJ12btBmjpBqir7Mj9CS1JLRjgauaFTuEeqCcSXhFAVtmBzMLhB9-sgIra4wHAkCMw";
  const expectedCtHex = "079cab8ab48ea89d766ed0668e906a8abecc8fd092d492d18e06ae6854ee11ea827125e114056d981ccc2e107dfac808adae301c090233";
  assert.equal(hpke.decodeRespB64u(ctB64u).toString("hex"), expectedCtHex);

  const replyKey = hpke.replyKeyPairFromSeed(Buffer.from(replySeedHex, "hex"));
  assert.equal(replyKey.pubBytes.toString("hex"), expectedReplyPubHex);
  const wire = { _hpke_resp: { v: 1, alg: ALG, epk: epkB64u, ct: ctB64u } };
  assert.equal(hpke.openResponse(wire, replyKey), '{"ok":true,"reply":"stage3-e2e-vector"}');

  // Strict base64url rejects malformed values
  for (const bad of [null, "", "A", "====", "abc$def"]) {
    assert.throws(() => hpke.decodeRespB64u(bad));
  }

  // Tampered ct
  const badCtBuf = Buffer.from(hpke.decodeRespB64u(ctB64u));
  badCtBuf[0] ^= 0xff;
  assert.throws(() =>
    hpke.openResponse({ _hpke_resp: { v: 1, alg: ALG, epk: epkB64u, ct: b64uEncode(badCtBuf) } }, replyKey)
  );

  // Wrong key
  const otherKey = hpke.generateReplyKeyPair();
  assert.throws(() => hpke.openResponse(wire, otherKey));
  otherKey.wipe();

  // Low-order X25519 point (0x01 || 0x00*31)
  const lowOrder = Buffer.alloc(32, 0);
  lowOrder[0] = 1;
  assert.throws(() =>
    hpke.openResponse({ _hpke_resp: { v: 1, alg: ALG, epk: b64uEncode(lowOrder), ct: ctB64u } }, replyKey)
  );

  // wipe() zeroes privBytes and blocks second open
  replyKey.wipe();
  assert.equal(replyKey.wiped, true);
  assert.equal(replyKey.privBytes.every((b) => b === 0), true);
  assert.throws(() => hpke.openResponse(wire, replyKey));
});

test("(b) buildServer: Streamable HTTP + Legacy SSE Entsiegelung, Fail-Closed & Null-Logging", { timeout: 5000 }, async () => {
  assert.ok(E2E_RESPONSE_TOOLS instanceof Set);
  for (const t of E2E_WRITE_TOOLS) assert.ok(E2E_RESPONSE_TOOLS.has(t));
  for (const t of ["clawsed_agent_ask", "clawsed_agent_ask_result", "clawsed_recall_chat"]) {
    assert.ok(E2E_RESPONSE_TOOLS.has(t));
  }

  let mode = "seal";
  const capturedSeals = [];
  const h = await makeHarness((frame) => {
    const name = frame.params && frame.params.name;
    const meta = frame.params && frame.params._meta;
    if (name === "list_contexts") {
      return { jsonrpc: "2.0", id: frame.id, result: { content: [{ type: "text", text: '{"contexts":[304]}' }] } };
    }
    if (mode === "plaintext") {
      return { jsonrpc: "2.0", id: frame.id, result: { content: [{ type: "text", text: "secret-plaintext-must-not-leak" }] } };
    }
    if (mode === "seal_failed") {
      return { jsonrpc: "2.0", id: frame.id, result: { content: [{ type: "text", text: "RELAY_SEAL_FAILED: missing pubkey" }] } };
    }
    const pub = meta && meta.clawsedReplyPubkey;
    const sealed = sealRespForTest(JSON.stringify({ ok: true, tool: name, secret: "sensitive-body-" + name }), pub);
    if (mode === "tamper_ct") {
      const raw = Buffer.from(b64uDecode(sealed._hpke_resp.ct));
      raw[0] ^= 0x55;
      sealed._hpke_resp.ct = b64uEncode(raw);
    }
    capturedSeals.push(sealed._hpke_resp);
    return { jsonrpc: "2.0", id: frame.id, result: { content: [{ type: "text", text: JSON.stringify(sealed) }] } };
  });

  const logs = [];
  const origOut = process.stdout.write.bind(process.stdout);
  const origErr = process.stderr.write.bind(process.stderr);
  process.stdout.write = (chunk, ...rest) => { logs.push(String(chunk)); return origOut(chunk, ...rest); };
  process.stderr.write = (chunk, ...rest) => { logs.push(String(chunk)); return origErr(chunk, ...rest); };

  let legacy;
  try {
    // Streamable HTTP session
    const init = await httpRequest(
      h.relayPort,
      "POST",
      "/sse",
      { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
      { "X-Clawsed-Api-Key": "test-agent-key" }
    );
    assert.equal(init.status, 200);
    const sid = init.headers["mcp-session-id"];
    assert.ok(sid);

    for (let i = 0; i < 4; i++) {
      const toolName = ["agent_ask", "agent_ask_result", "recall_chat", "store_memory"][i];
      const r = await httpRequest(
        h.relayPort,
        "POST",
        "/sse",
        { jsonrpc: "2.0", id: 10 + i, method: "tools/call", params: { name: toolName, arguments: {} } },
        { "Mcp-Session-Id": sid }
      );
      assert.equal(r.status, 200);
      const parsed = JSON.parse(r.body);
      assert.equal(parsed.error, undefined);
      assert.equal(parsed.result.content[0].text, JSON.stringify({ ok: true, tool: toolName, secret: "sensitive-body-" + toolName }));
    }

    // Fail-closed checks on Streamable HTTP
    for (const [failMode, tool] of [["plaintext", "agent_ask"], ["seal_failed", "recall_chat"], ["tamper_ct", "store_memory"]]) {
      mode = failMode;
      const r = await httpRequest(
        h.relayPort,
        "POST",
        "/sse",
        { jsonrpc: "2.0", id: failMode, method: "tools/call", params: { name: tool, arguments: {} } },
        { "Mcp-Session-Id": sid }
      );
      assert.equal(r.status, 200);
      const parsed = JSON.parse(r.body);
      assert.equal(parsed.result, undefined);
      assert.equal(parsed.error.code, -32020);
      assert.equal(r.body.includes("secret-plaintext-must-not-leak"), false);
    }

    // Gegenrichtung: non-response-sealed tool passes plaintext and has no clawsedReplyPubkey
    mode = "seal";
    const plainCall = await httpRequest(
      h.relayPort,
      "POST",
      "/sse",
      { jsonrpc: "2.0", id: 99, method: "tools/call", params: { name: "list_contexts", arguments: {} } },
      { "Mcp-Session-Id": sid }
    );
    assert.equal(JSON.parse(plainCall.body).result.content[0].text, '{"contexts":[304]}');
    const listFwd = h.forwarded.find((f) => f.id === 99);
    assert.equal(listFwd.params._meta.clawsedReplyPubkey, undefined);

    // Legacy SSE path
    legacy = await openLegacySse(h.relayPort);
    const postSse = await httpRequest(
      h.relayPort,
      "POST",
      legacy.endpoint,
      { jsonrpc: "2.0", id: 201, method: "tools/call", params: { name: "agent_ask", arguments: {} } }
    );
    assert.equal(postSse.status, 202);
    const sseMsg = await waitForSseJson(legacy.events, 201);
    assert.equal(sseMsg.error, undefined);
    assert.equal(sseMsg.result.content[0].text, JSON.stringify({ ok: true, tool: "agent_ask", secret: "sensitive-body-agent_ask" }));

    mode = "plaintext";
    const postSseFail = await httpRequest(
      h.relayPort,
      "POST",
      legacy.endpoint,
      { jsonrpc: "2.0", id: 202, method: "tools/call", params: { name: "agent_ask_result", arguments: {} } }
    );
    assert.equal(postSseFail.status, 202);
    const sseFail = await waitForSseJson(legacy.events, 202);
    assert.equal(sseFail.result, undefined);
    assert.equal(sseFail.error.code, -32020);
    assert.equal(JSON.stringify(sseFail).includes("secret-plaintext-must-not-leak"), false);

    const allLogs = logs.join("");
    assert.equal(allLogs.includes("sensitive-body-"), false);
    assert.equal(allLogs.includes("secret-plaintext-must-not-leak"), false);
    for (const s of capturedSeals) {
      assert.equal(allLogs.includes(s.ct), false);
      assert.equal(allLogs.includes(s.epk), false);
    }
  } finally {
    process.stdout.write = origOut;
    process.stderr.write = origErr;
    if (legacy) {
      try { legacy.req.destroy(); } catch (_) {}
      try { legacy.res.destroy(); } catch (_) {}
    }
    await h.stop();
  }
});

test("(c) clawsedReplyPubkey rotiert pro Aufruf und ist durch idv1-Signatur (rqh + Ed25519) gedeckt", { timeout: 5000 }, async () => {
  const h = await makeHarness((frame) => {
    const pub = frame.params._meta.clawsedReplyPubkey;
    return {
      jsonrpc: "2.0",
      id: frame.id,
      result: { content: [{ type: "text", text: JSON.stringify(sealRespForTest('{"ok":true}', pub)) }] },
    };
  });
  try {
    const init = await httpRequest(
      h.relayPort,
      "POST",
      "/sse",
      { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
      { "X-Clawsed-Api-Key": "test-agent-key" }
    );
    const sid = init.headers["mcp-session-id"];
    await httpRequest(h.relayPort, "POST", "/sse", { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "agent_ask", arguments: {} } }, { "Mcp-Session-Id": sid });
    await httpRequest(h.relayPort, "POST", "/sse", { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "agent_ask", arguments: {} } }, { "Mcp-Session-Id": sid });

    const f2 = h.forwarded.find((f) => f.id === 2);
    const f3 = h.forwarded.find((f) => f.id === 3);
    const pub2 = f2.params._meta.clawsedReplyPubkey;
    const pub3 = f3.params._meta.clawsedReplyPubkey;
    assert.equal(typeof pub2, "string");
    assert.equal(typeof pub3, "string");
    assert.notEqual(pub2, pub3);

    // Verify idv1 rqh + Ed25519 signature over f2.params
    const env = f2.params._meta.clawsedIdentity;
    const paramsNoId = JSON.parse(JSON.stringify(f2.params));
    delete paramsNoId._meta.clawsedIdentity;
    const expectedRqh = signer.clawsedSha256B64u(Buffer.from(signer.clawsedCanonical(paramsNoId), "utf8"));
    assert.equal(env.rqh, expectedRqh);

    const signedBody = signer.clawsedCanonical({
      dom: signer.CLAWSED_DOM,
      akf: env.akf,
      sid: env.sid,
      non: env.non,
      ts: env.ts,
      mth: env.mth,
      rqh: env.rqh,
    });
    const pubKeyObj = crypto.createPublicKey({
      key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), b64uDecode(env.pub)]),
      format: "der",
      type: "spki",
    });
    assert.equal(crypto.verify(null, Buffer.from(signedBody, "utf8"), pubKeyObj, b64uDecode(env.sig)), true);

    // Mutating clawsedReplyPubkey breaks rqh
    paramsNoId._meta.clawsedReplyPubkey = "X" + pub2.slice(1);
    const mutatedRqh = signer.clawsedSha256B64u(Buffer.from(signer.clawsedCanonical(paramsNoId), "utf8"));
    assert.notEqual(mutatedRqh, env.rqh);
  } finally {
    await h.stop();
  }
});
