"use strict";
// =====================================================================
// End-to-end checks for ID-001 / ID-004: forced mid-flight socket drops.
// Unlike test/run_acs.js (which STUBS the upstream), this
// exercises the REAL network stack end to end:
//
//   downstream HTTP client  →  real buildServer() relay  →  real
//   upstream.js SSE+POST    →  a protocol-accurate fake core that can
//   drop its SSE mid-flight.
//
// Only the core is faked (it does not verify idv1 signatures — that is
// irrelevant to the epoch/reconnect lifecycle under test). Every line
// of upstream.js (_scheduleReconnect, connect, _markReady, the ready()
// re-arm, nonce reset) and relay.js (_onReconnect, epoch capture/guard,
// _drain replay) runs for real over real sockets.
//
// Exit 0 = all reconnect invariants hold.
// =====================================================================
const fs = require("fs");
const path = require("path");
const http = require("http");
const crypto = require("crypto");

const SRC = path.join(__dirname, "..", "src");
const TEST_COPY = path.join(SRC, "_relay_reconnect_uut.js");
fs.writeFileSync(
  TEST_COPY,
  fs.readFileSync(path.join(SRC, "relay.js"), "utf8") +
    "\nmodule.exports.__test = { ClientSession };\n"
);
const log = require(path.join(SRC, "log.js"));

// capture relay log lines (the ACs assert on observable log output)
const logLines = [];
for (const lvl of ["info", "warn", "error"]) {
  const orig = log[lvl].bind(log);
  log[lvl] = (m, f) => {
    logLines.push({ lvl, m, f });
    orig(m, f);
  };
}
const { buildServer } = require(TEST_COPY);

let passed = 0,
  failed = 0;
function ok(name, cond, extra) {
  if (cond) {
    passed++;
    console.log("PASS: " + name);
  } else {
    failed++;
    console.error("FAIL: " + name + (extra ? "  -- " + extra : ""));
  }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let SID = 0;

// --------------------------------------------------------------------
// Protocol-accurate fake core (legacy-SSE transport).
//   GET  /sse                -> SSE: event:endpoint + event:clawsed-auth,
//                               held open; recorded so a test can drop it.
//   POST /message?sessionId= -> 202 ack; frame recorded; per-test hook
//                               decides when/where the JSON-RPC result is
//                               fanned back over an SSE stream.
// --------------------------------------------------------------------
function makeFakeCore() {
  const state = {
    sseStreams: [], // { res, sessionId }
    posts: [], // { sessionId, frame, nonce }
    onPost: null, // (post, state) => void
    onSseOpen: null, // (res) => void, runs before the endpoint frame
  };
  const server = http.createServer((req, res) => {
    const u = new URL(req.url, "http://core");
    if (req.method === "GET" && u.pathname === "/sse") {
      const sessionId = "core-sid-" + ++SID;
      res.writeHead(200, {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache",
        Connection: "keep-alive",
      });
      res.write(": fake-core connected\n\n");
      if (state.onSseOpen) state.onSseOpen(res);
      res.write("event: endpoint\ndata: /message?sessionId=" + sessionId + "\n\n");
      res.write(
        'event: clawsed-auth\ndata: {"protocol":"clawsed-idv1","nonce":"nonce-' +
          sessionId +
          '"}\n\n'
      );
      const entry = { res, sessionId };
      state.sseStreams.push(entry);
      req.on("close", () => {
        entry.closed = true;
      });
      return;
    }
    if (req.method === "POST" && u.pathname === "/message") {
      const sessionId = u.searchParams.get("sessionId");
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        let frame = null;
        try {
          frame = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        } catch (_) {}
        const post = { sessionId, frame };
        state.posts.push(post);
        res.writeHead(202, { "Content-Type": "application/json" });
        res.end('{"status":"accepted"}');
        if (state.onPost) state.onPost(post, state);
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });
  // helpers
  state.fanResult = (sessionId, id, result) => {
    const s = state.sseStreams.find((x) => x.sessionId === sessionId && !x.closed);
    if (!s) return false;
    const frame = JSON.stringify({
      jsonrpc: "2.0",
      id,
      result: Object.assign({ _meta: { identityNonce: "n2-" + sessionId } }, result),
    });
    s.res.write("data: " + frame + "\n\n");
    return true;
  };
  state.dropNewestSse = () => {
    const s = state.sseStreams[state.sseStreams.length - 1];
    if (s && !s.closed) {
      s.closed = true;
      s.res.destroy(); // hard socket drop mid-flight
      return true;
    }
    return false;
  };
  return { server, state };
}

// open a downstream SSE client against the relay; resolve once the
// relay hands us our message endpoint (event: endpoint).
function openDownstream(relayPort) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: "127.0.0.1",
        port: relayPort,
        path: "/sse",
        headers: { "X-Clawsed-Api-Key": "fixture-agent-key" },
      },
      (res) => {
        if (res.statusCode !== 200) return reject(new Error("sse " + res.statusCode));
        res.setEncoding("utf8");
        const ctx = {
          req,
          res,
          endpoint: null,
          results: [], // parsed JSON-RPC frames fanned down
          raw: "",
        };
        let buf = "";
        res.on("data", (c) => {
          buf += c;
          let i;
          while ((i = buf.indexOf("\n\n")) >= 0) {
            const block = buf.slice(0, i);
            buf = buf.slice(i + 2);
            for (const line of block.split("\n")) {
              if (line.startsWith("event: endpoint")) ctx._expectEndpoint = true;
              if (line.startsWith("data:")) {
                const data = line.slice(5).trim();
                if (ctx._expectEndpoint) {
                  ctx.endpoint = data;
                  ctx._expectEndpoint = false;
                  resolve(ctx);
                } else {
                  try {
                    ctx.results.push(JSON.parse(data));
                  } catch (_) {}
                }
              }
            }
          }
        });
        res.on("error", () => {});
      }
    );
    req.on("error", reject);
    req.end();
  });
}

function postToRelay(relayPort, endpoint, frame) {
  return new Promise((resolve, reject) => {
    const body = Buffer.from(JSON.stringify(frame));
    const u = new URL("http://127.0.0.1:" + relayPort + endpoint);
    const req = http.request(
      u,
      { method: "POST", headers: { "Content-Type": "application/json", "Content-Length": body.length } },
      (res) => {
        res.resume();
        res.on("end", () => resolve(res.statusCode));
      }
    );
    req.on("error", reject);
    req.end(body);
  });
}

async function startRelay(corePort) {
  const cfg = {
    relaySeed: crypto.randomBytes(32),
    relaySalt: crypto.randomBytes(16),
    coreUrl: "http://127.0.0.1:" + corePort,
    coreRpcUrl: "http://127.0.0.1:" + corePort,
    coreApiKey: "fake",
    publicUrl: "http://127.0.0.1",
    upstreamTimeoutMs: 4000,
    maxUpstreamRetries: 20,
    retryBaseMs: 10, // fast reconnect for the test
    retryMaxMs: 50,
    xffTrustedHops: 1,
    e2eEnabled: false,
    port: 0,
  };
  // fake-core resolveRelayApiKey is a POST to /mcp — intercept by giving
  // the relay a coreRpcUrl that the fake core answers. Reuse same server.
  const { server } = buildServer(cfg);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  return { server, port: server.address().port, cfg };
}

(async () => {
  // The fake core must ALSO answer resolveRelayApiKey (POST /mcp). Extend
  // its handler before any relay connects.
  const fc = makeFakeCore();
  const baseHandler = fc.server.listeners("request")[0];
  fc.server.removeAllListeners("request");
  fc.server.on("request", (req, res) => {
    const u = new URL(req.url, "http://core");
    if (req.method === "POST" && u.pathname === "/mcp") {
      let b = [];
      req.on("data", (c) => b.push(c));
      req.on("end", () => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ found: true, apiKeyId: 42, enabled: true, relaySigned: true }));
      });
      return;
    }
    baseHandler(req, res);
  });
  await new Promise((r) => fc.server.listen(0, "127.0.0.1", r));
  const corePort = fc.server.address().port;

  const relay = await startRelay(corePort);
  await sleep(150);

  // The relay opens ONE upstream SSE per downstream client session (not a
  // global pool), so the upstream connection appears only after a client
  // connects — assert it then.
  const dc = await openDownstream(relay.port);
  await sleep(200);
  const relayEndpoint = new URL(dc.endpoint).pathname + new URL(dc.endpoint).search;
  ok("setup: downstream client opened, relay minted endpoint", !!dc.endpoint);
  ok(
    "setup: relay opened its upstream SSE to the fake core (endpoint+nonce)",
    fc.state.sseStreams.length >= 1
  );

  // =================================================================
  // TEST A — HAPPY PATH (no drop): one POST upstream, exactly one fan
  // downstream, NO epoch-drop / late-result log line.
  // =================================================================
  const sessA = fc.state.sseStreams[fc.state.sseStreams.length - 1].sessionId;
  const logMarkA = logLines.length;
  fc.state.onPost = (post, st) => {
    if (post.frame && post.frame.id === 701) st.fanResult(post.sessionId, 701, { ok: "A" });
  };
  await postToRelay(relay.port, relayEndpoint, {
    jsonrpc: "2.0",
    id: 701,
    method: "tools/call",
    params: { name: "ping", arguments: {} },
  });
  await sleep(300);
  const fansA = dc.results.filter((r) => r.id === 701);
  const dropLogsA = logLines
    .slice(logMarkA)
    .filter((l) => l.m.includes("epoch-drop") || l.m.includes("late-result-drop"));
  ok("A ac-5: happy path — exactly ONE downstream fan for id 701", fansA.length === 1, "got " + fansA.length);
  ok("A ac-5: happy path — NO epoch/late-result drop log", dropLogsA.length === 0, JSON.stringify(dropLogsA));

  // =================================================================
  // TEST B — FORCED MID-FLIGHT DROP: hold the result, hard-drop the
  // upstream SSE, let upstream.js reconnect, assert EXACTLY ONE replay
  // on a FRESH core session, then deliver — exactly one downstream fan.
  // =================================================================
  const postsBefore = fc.state.posts.length;
  const sessionsBeforeB = new Set(fc.state.sseStreams.map((s) => s.sessionId));
  let heldDrop = false;
  fc.state.onPost = (post, st) => {
    if (!post.frame || post.frame.id !== 801) return;
    if (!heldDrop) {
      // FIRST arrival: do NOT answer. Drop the upstream SSE mid-flight.
      heldDrop = true;
      setImmediate(() => st.dropNewestSse());
    } else {
      // SECOND arrival = the replay on the reconnected socket. Answer it.
      st.fanResult(post.sessionId, 801, { ok: "B-replay" });
    }
  };
  const logMarkB = logLines.length;
  await postToRelay(relay.port, relayEndpoint, {
    jsonrpc: "2.0",
    id: 801,
    method: "tools/call",
    params: { name: "slow", arguments: {} },
  });
  // wait for: drop -> reconnect (retryBaseMs) -> replay -> result fan
  await sleep(1200);

  const id801Posts = fc.state.posts.filter((p) => p.frame && p.frame.id === 801);
  const id801Sessions = new Set(id801Posts.map((p) => p.sessionId));
  ok(
    "B ac-4: forced drop -> EXACTLY TWO upstream POSTs for id 801 (orig + one replay)",
    id801Posts.length === 2,
    "got " + id801Posts.length
  );
  ok(
    "B ac-4: the replay landed on a FRESH core session (new sessionId)",
    id801Sessions.size === 2,
    [...id801Sessions].join(",")
  );
  const fansB = dc.results.filter((r) => r.id === 801);
  ok(
    "B ac-4: downstream received the result EXACTLY ONCE (no duplicate fan)",
    fansB.length === 1,
    "got " + fansB.length
  );
  ok(
    "B ac-4: that one result is the replay's answer (not a stale copy)",
    fansB.length === 1 && fansB[0].result && fansB[0].result.ok === "B-replay"
  );
  const reconnectLogsB = logLines
    .slice(logMarkB)
    .filter((l) => l.m.includes("reconnect"));
  ok(
    "B ac-4: upstream.js logged the real reconnect cycle",
    reconnectLogsB.length >= 1,
    reconnectLogsB.map((l) => l.m).join(" | ")
  );

  // =================================================================
  // TEST C — STALE-SOCKET RESULT during the reconnect window: a result
  // for the in-flight id arrives on the fresh SSE BEFORE the relay has
  // re-sent the replay (entry still carries the old epoch). Must be
  // epoch-dropped (zero fan), and the later real answer fans once.
  // =================================================================
  let cPhase = 0;
  let staleSent = false;
  fc.state.onPost = (post, st) => {
    if (!post.frame || post.frame.id !== 901) return;
    if (cPhase === 0) {
      cPhase = 1;
      setImmediate(() => st.dropNewestSse());
    } else {
      // replay arrived; answer it for real
      st.fanResult(post.sessionId, 901, { ok: "C-real" });
    }
  };
  // When the NEW upstream SSE opens (reconnect), inject a stale result
  // for 901 ahead of the endpoint frame. The relay cannot send the replay
  // before it has the endpoint, so the ordering is deterministic.
  fc.state.onSseOpen = (res) => {
    fc.state.onSseOpen = null;
    res.write(
      "data: " +
        JSON.stringify({ jsonrpc: "2.0", id: 901, result: { stale: true, _meta: { identityNonce: "nstale" } } }) +
        "\n\n"
    );
    staleSent = true;
  };
  const logMarkC = logLines.length;
  await postToRelay(relay.port, relayEndpoint, {
    jsonrpc: "2.0",
    id: 901,
    method: "tools/call",
    params: { name: "stale", arguments: {} },
  });
  await sleep(1000);
  const fansC = dc.results.filter((r) => r.id === 901);
  const guardedC = logLines
    .slice(logMarkC)
    .filter((l) => l.m.includes("epoch-drop") || l.m.includes("late-result-drop"));
  ok("C: stale result was injected onto the reconnect socket", staleSent);
  // The HARD safety invariant: an injected stale result during the
  // reconnect window must NEVER cause a duplicate or wrong fan. Exactly
  // one downstream frame for id 901, and it must be the REAL replay
  // answer — never the {stale:true} copy. (Which guard suppressed the
  // stale copy — epoch-drop while the entry still bears the old epoch, or
  // the ID-004 unseen-id guard if it landed after the entry was swept —
  // is a microtask-timing detail; the deterministic epoch-drop unit proof
  // is run_acs.js ID-001 ac-4b. Here we assert the user-visible outcome.)
  ok(
    "C ac-4: downstream got id 901 EXACTLY ONCE despite the stale injection",
    fansC.length === 1,
    "got " + fansC.length
  );
  ok(
    "C ac-4: the one fan is the REAL replay answer, never the stale copy",
    fansC.length === 1 && fansC[0].result && fansC[0].result.ok === "C-real" && !fansC[0].result.stale,
    JSON.stringify(fansC.map((f) => f.result))
  );
  console.log(
    "  (info) stale-suppression guard that fired: " +
      (guardedC.length ? guardedC.map((l) => l.m).join(", ") : "ID-004 unseen-id guard (no log, by design)")
  );

  // ---- teardown ----
  dc.req.destroy();
  relay.server.close();
  fc.server.close();
  fs.unlinkSync(TEST_COPY);

  console.log("\n" + passed + " passed, " + failed + " failed");
  process.exit(failed === 0 ? 0 : 1);
})().catch((e) => {
  console.error("HARNESS ERROR:", e && e.stack ? e.stack : e);
  try {
    fs.unlinkSync(TEST_COPY);
  } catch (_) {}
  process.exit(1);
});
