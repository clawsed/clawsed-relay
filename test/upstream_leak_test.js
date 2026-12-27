"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const { Upstream } = require("../src/upstream.js");

function createStubServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, "127.0.0.1", () => {
      const port = server.address().port;
      const url = `http://127.0.0.1:${port}`;
      resolve({
        server,
        url,
        close: () => {
          try {
            if (typeof server.closeAllConnections === "function") {
              server.closeAllConnections();
            }
          } catch (_) {}
          return new Promise((res) => server.close(res));
        },
        getConnections: () =>
          new Promise((res, rej) =>
            server.getConnections((err, count) => (err ? rej(err) : res(count)))
          ),
      });
    });
  });
}

const mockLog = {
  info: () => {},
  warn: () => {},
  error: () => {},
};

const baseCfg = (coreUrl, overrides = {}) => ({
  coreUrl,
  coreApiKey: "test-core-api-key",
  maxUpstreamRetries: 5,
  retryBaseMs: 50,
  retryMaxMs: 100,
  upstreamTimeoutMs: 1000,
  ...overrides,
});

test("non-200 stub with N forced reconnects does not leak connections (open connections does not grow with N)", async () => {
  let requestCount = 0;
  const stub = await createStubServer((req, res) => {
    requestCount++;
    setTimeout(() => {
      try {
        res.writeHead(500, { "Content-Type": "text/plain" });
        res.end("server error");
      } catch (_) {}
    }, 200);
  });

  try {
    const up = new Upstream(baseCfg(stub.url), mockLog, "test-agent-key");
    const N = 8;
    for (let i = 0; i < N; i++) {
      up.connect();
    }

    const openConns = typeof up.openConnections === "number" ? up.openConnections : -1;
    assert.equal(
      openConns,
      1,
      `up.openConnections (${openConns}) must be exactly 1 and not grow with N (${N})`
    );

    await new Promise((r) => setTimeout(r, 250));
    const serverConns = await stub.getConnections();
    assert.equal(
      serverConns <= 1,
      true,
      `stub server open sockets (${serverConns}) must not grow with N (${N})`
    );

    up.close();
    await new Promise((r) => setTimeout(r, 50));
    const afterCloseConns = await stub.getConnections();
    assert.equal(afterCloseConns, 0, "all stub server sockets closed after up.close()");
  } finally {
    await stub.close();
  }
});

test("gegenrichtung: healthy connection holds exactly ONE upstream connection, and close() tears it down", async () => {
  let sseRes = null;
  const stub = await createStubServer((req, res) => {
    if (req.url === "/sse") {
      res.writeHead(200, {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache",
        Connection: "keep-alive",
      });
      res.write("event: endpoint\ndata: /message?sessionId=test-session-1\n\n");
      sseRes = res;
    } else {
      res.writeHead(404);
      res.end();
    }
  });

  try {
    const up = new Upstream(baseCfg(stub.url), mockLog, "test-agent-key");
    up.connect();
    await up.ready();

    assert.equal(
      up.openConnections,
      1,
      "healthy connected upstream must report exactly 1 open connection"
    );
    const serverConnsBefore = await stub.getConnections();
    assert.equal(serverConnsBefore, 1, "stub server must report exactly 1 active socket");

    up.close();
    await new Promise((r) => setTimeout(r, 40));

    assert.equal(
      up.openConnections,
      0,
      "up.openConnections must be 0 after close()"
    );
    const serverConnsAfter = await stub.getConnections();
    assert.equal(serverConnsAfter, 0, "stub server sockets must be 0 after close()");
  } finally {
    if (sseRes) {
      try { sseRes.end(); } catch (_) {}
    }
    await stub.close();
  }
});

test("agent has keepAlive: false and bounded maxSockets", () => {
  const up = new Upstream(baseCfg("http://127.0.0.1:8082"), mockLog, "test-agent-key");
  assert.ok(up._agent, "upstream must have its own agent");
  assert.equal(up._agent.keepAlive, false, "agent keepAlive must be false");
  assert.ok(up._agent.maxSockets <= 8, `agent maxSockets (${up._agent.maxSockets}) must be bounded`);
  up.close();
});

test("bremse: hard connection cap triggers onFatal and rejects further connection attempts", async () => {
  const stub = await createStubServer((req, res) => {
    res.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache",
      Connection: "keep-alive",
    });
    res.write("event: endpoint\ndata: /message?sessionId=cap-session\n\n");
  });

  const cfg = baseCfg(stub.url, { maxUpstreamConnections: 2 });
  const up1 = new Upstream(cfg, mockLog, "test-agent-key");
  const up2 = new Upstream(cfg, mockLog, "test-agent-key");
  const up3 = new Upstream(cfg, mockLog, "test-agent-key");

  try {
    up1.connect();
    up2.connect();
    await new Promise((r) => setTimeout(r, 50));

    let fatalCalled = false;
    up3.onFatal = () => {
      fatalCalled = true;
    };

    up3.connect();

    assert.equal(fatalCalled, true, "onFatal must be called when connection cap is reached");
    assert.equal(up3.openConnections, 0, "capped connection must not be tracked as open");
  } finally {
    try { up1.close(); } catch (_) {}
    try { up2.close(); } catch (_) {}
    try { up3.close(); } catch (_) {}
    await stub.close();
  }
});

test("variation: silent stream without data — reconnecting cleanly destroys old in-flight request", async () => {
  const stub = await createStubServer((req, res) => {
    // Stiller Stream: Nimmt Verbindung an, sendet aber gar nichts
  });

  const up = new Upstream(baseCfg(stub.url), mockLog, "test-agent-key");
  try {
    const N = 5;
    for (let i = 0; i < N; i++) {
      up.connect();
    }
    // Muss durch den Abbau in connect() bei genau 1 aktiven Anfrage stehen
    assert.equal(
      up.openConnections,
      1,
      `silent stream reconnects must not grow beyond 1 (got ${up.openConnections})`
    );
  } finally {
    up.close();
    await stub.close();
  }
});

test("variation: mid-stream socket drop — server destroys stream and reconnect stays bounded", async () => {
  let streams = [];
  const stub = await createStubServer((req, res) => {
    res.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache",
      Connection: "keep-alive",
    });
    res.write("event: endpoint\ndata: /message?sessionId=drop-test\n\n");
    streams.push(res);
  });

  const up = new Upstream(baseCfg(stub.url, { retryBaseMs: 20 }), mockLog, "test-agent-key");
  try {
    up.connect();
    await up.ready();
    assert.equal(up.openConnections, 1);

    // Abbruch mitten im Stream: Server zerstört den aktiven Stream
    if (streams[0]) {
      streams[0].destroy();
    }
    await new Promise((r) => setTimeout(r, 60));

    // Nach dem Abbruch und automatischen Reconnect darf keine Geisterverbindung verbleiben
    assert.equal(
      up.openConnections <= 1,
      true,
      `connections after drop must stay <= 1 (got ${up.openConnections})`
    );
  } finally {
    up.close();
    await stub.close();
  }
});
