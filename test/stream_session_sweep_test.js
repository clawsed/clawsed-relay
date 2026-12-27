"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const { buildServer } = require("../src/relay.js");
const { Upstream } = require("../src/upstream.js");

function createStubCore(opts = {}) {
  let stubSidCounter = 0;
  const sseClients = new Map();
  let pendingResolvers = [];
  const server = http.createServer((req, res) => {
    const u = new URL(req.url, "http://localhost");
    if (req.method === "POST" && u.pathname === "/mcp") {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        let body;
        try {
          body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        } catch (_) {}
        if (body && body.method === "resolveRelayApiKey") {
          res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
          return res.end(
            JSON.stringify({
              found: true,
              apiKeyId: 42,
              enabled: true,
              relaySigned: true,
            })
          );
        }
        res.writeHead(400);
        res.end();
      });
      return;
    }
    if (req.method === "GET" && u.pathname === "/sse") {
      res.writeHead(200, {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache",
        Connection: "keep-alive",
      });
      const sid = "stub-sid-" + ++stubSidCounter;
      sseClients.set(sid, res);
      res.write(`event: endpoint\ndata: /message?sessionId=${sid}\n\n`);
      res.write(`event: clawsed-auth\ndata: {"protocol":"clawsed-idv1","nonce":1}\n\n`);
      req.on("close", () => {
        sseClients.delete(sid);
      });
      return;
    }
    if (req.method === "POST" && u.pathname === "/message") {
      const sid = u.searchParams.get("sessionId");
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        let frame;
        try {
          frame = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        } catch (_) {}
        res.writeHead(202);
        res.end();
        if (frame && frame.id !== undefined && frame.id !== null) {
          const client = sseClients.get(sid);
          if (client) {
            const sendResp = () => {
              const resp = {
                jsonrpc: "2.0",
                id: frame.id,
                result: {
                  protocolVersion: "2024-11-05",
                  capabilities: {},
                  serverInfo: { name: "stub", version: "1.0.0" },
                },
              };
              client.write(`event: message\ndata: ${JSON.stringify(resp)}\n\n`);
            };
            if (opts.holdNonInit && frame.method !== "initialize") {
              pendingResolvers.push(sendResp);
            } else {
              sendResp();
            }
          }
        }
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const port = server.address().port;
      resolve({
        url: `http://127.0.0.1:${port}`,
        releasePending: () => {
          for (const fn of pendingResolvers) {
            try {
              fn();
            } catch (_) {}
          }
          pendingResolvers = [];
        },
        close: () => {
          for (const sseRes of sseClients.values()) {
            try {
              sseRes.end();
            } catch (_) {}
          }
          sseClients.clear();
          try {
            if (typeof server.closeAllConnections === "function") {
              server.closeAllConnections();
            }
          } catch (_) {}
          return new Promise((res) => server.close(res));
        },
      });
    });
  });
}

function postJson(url, path, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(path, url);
    const data = Buffer.from(JSON.stringify(body), "utf8");
    const req = http.request(
      u,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": data.length,
          ...headers,
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          resolve({
            statusCode: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      }
    );
    req.on("error", reject);
    req.end(data);
  });
}

function deleteRequest(url, path, headers = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(path, url);
    const req = http.request(
      u,
      {
        method: "DELETE",
        headers,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          resolve({
            statusCode: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      }
    );
    req.on("error", reject);
    req.end();
  });
}

function makeConfig(coreUrl, overrides = {}) {
  return {
    coreUrl,
    coreRpcUrl: coreUrl,
    coreApiKey: "test-core-api-key",
    relaySeed: Buffer.alloc(32, 7),
    relaySalt: Buffer.alloc(16, 9),
    maxConnections: 100,
    ratePerMinute: 600,
    rateBurst: 60,
    streamIdleMs: 100,
    streamSweepIntervalMs: 40,
    upstreamTimeoutMs: 2000,
    retryBaseMs: 50,
    retryMaxMs: 100,
    ...overrides,
  };
}

test("idle streamSessions are swept after idle threshold (sessions and upstream connections reach 0)", { timeout: 5000 }, async () => {
  const stub = await createStubCore();
  const cfg = makeConfig(stub.url, {
    streamIdleMs: 100,
    streamSweepIntervalMs: 40,
  });
  const { server, streamSessions } = buildServer(cfg);

  await new Promise((res) => server.listen(0, "127.0.0.1", res));
  const relayUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    const N = 3;
    const sessionIds = [];
    for (let i = 1; i <= N; i++) {
      const res = await postJson(
        relayUrl,
        "/sse",
        {
          jsonrpc: "2.0",
          id: i,
          method: "initialize",
          params: {
            protocolVersion: "2024-11-05",
            capabilities: {},
            clientInfo: { name: `test-client-${i}`, version: "1.0.0" },
          },
        },
        { "x-clawsed-api-key": "test-agent-key" }
      );
      assert.equal(res.statusCode, 200, `client ${i} initialize must succeed with 200`);
      const streamId = res.headers["mcp-session-id"];
      assert.ok(streamId, `client ${i} must receive Mcp-Session-Id header`);
      sessionIds.push(streamId);
    }

    assert.equal(streamSessions.size, N, `streamSessions.size must be ${N} before idle timeout`);
    assert.equal(Upstream.openConnections, N, `Upstream.openConnections must be ${N} before idle timeout`);

    // Wait past the idle threshold (100ms) + sweep interval (40ms)
    await new Promise((r) => setTimeout(r, 250));

    // Unpatched: streamSessions and Upstream.openConnections remain N (no sweep)
    // Patched: both must be 0
    assert.equal(
      streamSessions.size,
      0,
      `Expected 0 stream sessions after idle sweep, but got ${streamSessions.size}`
    );
    assert.equal(
      Upstream.openConnections,
      0,
      `Expected 0 open connections after idle sweep, but got ${Upstream.openConnections}`
    );
  } finally {
    for (const cs of streamSessions.values()) {
      try {
        cs.closeDownstream();
      } catch (_) {}
    }
    try {
      if (typeof server.closeAllConnections === "function") {
        server.closeAllConnections();
      }
    } catch (_) {}
    await new Promise((res) => server.close(res));
    await stub.close();
  }
});

test("active streamSession with periodic POST survives multiple sweep cycles", { timeout: 5000 }, async () => {
  const stub = await createStubCore();
  const cfg = makeConfig(stub.url, {
    streamIdleMs: 100,
    streamSweepIntervalMs: 30,
  });
  const { server, streamSessions } = buildServer(cfg);
  await new Promise((res) => server.listen(0, "127.0.0.1", res));
  const relayUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    const res = await postJson(
      relayUrl,
      "/sse",
      {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2024-11-05",
          capabilities: {},
          clientInfo: { name: "active-client", version: "1.0.0" },
        },
      },
      { "x-clawsed-api-key": "test-agent-key" }
    );
    assert.equal(res.statusCode, 200);
    const streamId = res.headers["mcp-session-id"];
    assert.ok(streamId);

    // Send traffic every 40ms for 4 cycles (total 160ms > streamIdleMs 100ms)
    // spanning multiple sweep intervals (30ms)
    for (let i = 0; i < 4; i++) {
      await new Promise((r) => setTimeout(r, 40));
      const pingRes = await postJson(
        relayUrl,
        "/sse",
        {
          jsonrpc: "2.0",
          method: "notifications/initialized",
        },
        { "mcp-session-id": streamId }
      );
      assert.equal(pingRes.statusCode, 202);
      assert.equal(
        streamSessions.has(streamId),
        true,
        "session must remain active while receiving requests"
      );
    }

    assert.equal(streamSessions.size, 1);
    assert.equal(Upstream.openConnections, 1);
    assert.equal(streamSessions.has(streamId), true, "session must stay alive under continuous traffic");
  } finally {
    for (const cs of streamSessions.values()) {
      try {
        cs.closeDownstream();
      } catch (_) {}
    }
    try {
      if (typeof server.closeAllConnections === "function") {
        server.closeAllConnections();
      }
    } catch (_) {}
    await new Promise((res) => server.close(res));
    await stub.close();
  }
});

test("explicit DELETE tears down streamSession immediately; double DELETE or DELETE after sweep is safe", { timeout: 5000 }, async () => {
  const stub = await createStubCore();
  const cfg = makeConfig(stub.url, {
    streamIdleMs: 120,
    streamSweepIntervalMs: 40,
  });
  const { server, streamSessions } = buildServer(cfg);
  await new Promise((res) => server.listen(0, "127.0.0.1", res));
  const relayUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    // Open session 1
    const r1 = await postJson(
      relayUrl,
      "/sse",
      {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2024-11-05",
          capabilities: {},
          clientInfo: { name: "c1", version: "1.0.0" },
        },
      },
      { "x-clawsed-api-key": "test-agent-key" }
    );
    const s1 = r1.headers["mcp-session-id"];

    // Open session 2
    const r2 = await postJson(
      relayUrl,
      "/sse",
      {
        jsonrpc: "2.0",
        id: 2,
        method: "initialize",
        params: {
          protocolVersion: "2024-11-05",
          capabilities: {},
          clientInfo: { name: "c2", version: "1.0.0" },
        },
      },
      { "x-clawsed-api-key": "test-agent-key" }
    );
    const s2 = r2.headers["mcp-session-id"];

    assert.equal(streamSessions.size, 2);
    assert.equal(Upstream.openConnections, 2);

    // Explicit DELETE on s1
    const del1 = await deleteRequest(relayUrl, "/sse", { "mcp-session-id": s1 });
    assert.equal(del1.statusCode, 204);
    assert.equal(streamSessions.has(s1), false);
    assert.equal(streamSessions.size, 1);
    assert.equal(Upstream.openConnections, 1);

    // Repeated DELETE on s1 (DELETE after DELETE)
    const del1Again = await deleteRequest(relayUrl, "/sse", { "mcp-session-id": s1 });
    assert.equal(del1Again.statusCode, 404);
    assert.equal(Upstream.openConnections, 1, "openConnections must not decrement on 404 DELETE");

    // Wait for s2 to be swept by idle timer
    await new Promise((r) => setTimeout(r, 220));
    assert.equal(streamSessions.size, 0);
    assert.equal(Upstream.openConnections, 0);

    // DELETE on s2 after sweep (DELETE after sweep)
    const del2AfterSweep = await deleteRequest(relayUrl, "/sse", { "mcp-session-id": s2 });
    assert.equal(del2AfterSweep.statusCode, 404);
    assert.equal(Upstream.openConnections, 0, "openConnections must not underflow on DELETE after sweep");
  } finally {
    for (const cs of streamSessions.values()) {
      try {
        cs.closeDownstream();
      } catch (_) {}
    }
    try {
      if (typeof server.closeAllConnections === "function") {
        server.closeAllConnections();
      }
    } catch (_) {}
    await new Promise((res) => server.close(res));
    await stub.close();
  }
});

test("POST to swept/expired streamSession returns HTTP 404 CLAWSED_RELAY_NO_SESSION", { timeout: 5000 }, async () => {
  const stub = await createStubCore();
  const cfg = makeConfig(stub.url, {
    streamIdleMs: 80,
    streamSweepIntervalMs: 30,
  });
  const { server, streamSessions } = buildServer(cfg);
  await new Promise((res) => server.listen(0, "127.0.0.1", res));
  const relayUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    const initRes = await postJson(
      relayUrl,
      "/sse",
      {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2024-11-05",
          capabilities: {},
          clientInfo: { name: "test-client", version: "1.0.0" },
        },
      },
      { "x-clawsed-api-key": "test-agent-key" }
    );
    assert.equal(initRes.statusCode, 200);
    const streamId = initRes.headers["mcp-session-id"];
    assert.ok(streamId);

    // Wait past idle timeout so session is swept
    await new Promise((r) => setTimeout(r, 160));
    assert.equal(streamSessions.has(streamId), false);

    // POST on swept session
    const postRes = await postJson(
      relayUrl,
      "/sse",
      {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/list",
        params: {},
      },
      { "mcp-session-id": streamId }
    );
    assert.equal(postRes.statusCode, 404);
    const body = JSON.parse(postRes.body);
    assert.equal(body.error.code, "CLAWSED_RELAY_NO_SESSION");
    assert.equal(body.error.message, "unknown or expired MCP session");
  } finally {
    for (const cs of streamSessions.values()) {
      try {
        cs.closeDownstream();
      } catch (_) {}
    }
    try {
      if (typeof server.closeAllConnections === "function") {
        server.closeAllConnections();
      }
    } catch (_) {}
    await new Promise((res) => server.close(res));
    await stub.close();
  }
});

test(
  "in-flight request (_pending.size > 0) prevents idle sweep; session swept only after response arrives and idle ensues",
  { timeout: 5000 },
  async () => {
    const stub = await createStubCore({ holdNonInit: true });
    const cfg = makeConfig(stub.url, {
      streamIdleMs: 100,
      streamSweepIntervalMs: 30,
      upstreamTimeoutMs: 5000,
    });
    const { server, streamSessions } = buildServer(cfg);
    await new Promise((res) => server.listen(0, "127.0.0.1", res));
    const relayUrl = `http://127.0.0.1:${server.address().port}`;

    try {
      const initRes = await postJson(
        relayUrl,
        "/sse",
        {
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2024-11-05",
            capabilities: {},
            clientInfo: { name: "test-client", version: "1.0.0" },
          },
        },
        { "x-clawsed-api-key": "test-agent-key" }
      );
      assert.equal(initRes.statusCode, 200);
      const streamId = initRes.headers["mcp-session-id"];
      assert.ok(streamId);
      assert.equal(streamSessions.size, 1);
      assert.equal(Upstream.openConnections, 1);

      let callDone = false;
      const callPromise = postJson(
        relayUrl,
        "/sse",
        {
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "clawsed_list_contexts", arguments: {} },
        },
        { "mcp-session-id": streamId }
      ).then((res) => {
        callDone = true;
        return res;
      });

      // Allow request to reach relay and upstream
      await new Promise((r) => setTimeout(r, 40));
      const cs = streamSessions.get(streamId);
      assert.ok(cs, "ClientSession must exist");
      assert.ok(cs._pending && cs._pending.size > 0, "ClientSession must have in-flight _pending request");

      // Wait past idle threshold (100ms idle + 30ms sweep = 130ms) -> 170ms
      await new Promise((r) => setTimeout(r, 170));

      // In UNPATCHED code: session was swept because now - cs.lastActivity >= 100ms
      // In PATCHED code: session survives because _pending.size > 0
      assert.equal(
        streamSessions.has(streamId),
        true,
        "streamSession must NOT be swept while a request is in-flight (_pending.size > 0)"
      );
      assert.equal(
        Upstream.openConnections,
        1,
        "upstream connection must stay open while request is in-flight"
      );
      assert.equal(callDone, false, "call should still be pending");

      // Release stub response
      stub.releasePending();
      const res = await callPromise;
      assert.equal(res.statusCode, 200, "in-flight call must receive 200 once resolved");

      // Now that request completed and _pending is empty, wait past idle threshold
      await new Promise((r) => setTimeout(r, 180));
      assert.equal(
        streamSessions.size,
        0,
        "session must be swept once idle after in-flight call finishes"
      );
      assert.equal(
        Upstream.openConnections,
        0,
        "upstream connection must be closed once idle"
      );
    } finally {
      for (const cs of streamSessions.values()) {
        try {
          cs.closeDownstream();
        } catch (_) {}
      }
      try {
        if (typeof server.closeAllConnections === "function") {
          server.closeAllConnections();
        }
      } catch (_) {}
      await new Promise((res) => server.close(res));
      await stub.close();
    }
  }
);
