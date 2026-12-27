"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { EventEmitter, once } = require("node:events");
const http = require("node:http");
const crypto = require("node:crypto");
const { buildServer } = require("../src/relay.js");
const { Upstream } = require("../src/upstream.js");

const HOST = "127.0.0.1";
const AGENT_KEY = "fixture-agent-key";
const WAIT_MS = 2000;
const TEST_OPTIONS = { timeout: 10000 };

function waitForEvent(emitter, event, description) {
  return once(emitter, event, { signal: AbortSignal.timeout(WAIT_MS) }).catch((error) => {
    if (error.name !== "AbortError") throw error;
    throw new Error(`Timed out waiting for ${description}`);
  });
}

async function listen(t, server) {
  const sockets = new Set();
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
  });
  t.after(async () => {
    if (!server.listening) return;
    const closed = waitForEvent(server, "close", "server teardown");
    server.close();
    for (const socket of sockets) socket.destroy();
    await closed;
  });
  const listening = waitForEvent(server, "listening", "loopback listener");
  server.listen(0, HOST);
  await listening;
  return server.address().port;
}

function makeFakeCore(holdHandshake) {
  const events = new EventEmitter();
  let connection;
  const server = http.createServer((req, res) => {
    if (req.method === "POST" && req.url === "/mcp") {
      let body = "";
      req.setEncoding("utf8");
      req.on("data", (chunk) => { body += chunk; });
      req.on("end", () => {
        const rpc = JSON.parse(body);
        if (rpc.method !== "resolveRelayApiKey" || rpc.relayApiKeyRaw !== AGENT_KEY) {
          res.writeHead(401);
          res.end();
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ found: true, apiKeyId: 42, enabled: true, relaySigned: true }));
      });
      return;
    }
    if (req.method === "GET" && req.url === "/sse" && req.headers["x-clawsed-api-key"] === AGENT_KEY) {
      res.writeHead(200, { "Content-Type": "text/event-stream" });
      res.write(": fake core connected\n\n");
      connection = res;
      events.emit("connected", res);
      if (!holdHandshake) {
        res.write("event: endpoint\ndata: /message?sessionId=fixture\n\n");
        res.write('event: clawsed-auth\ndata: {"nonce":"fixture-nonce"}\n\n');
      }
      return;
    }
    res.writeHead(404);
    res.end();
  });
  return {
    server,
    async opened() {
      if (connection) return connection;
      const [response] = await waitForEvent(events, "connected", "authenticated upstream SSE");
      return response;
    },
  };
}

async function setup(t, holdHandshake = false) {
  const core = makeFakeCore(holdHandshake);
  const corePort = await listen(t, core.server);
  const coreUrl = `http://${HOST}:${corePort}`;
  const relay = buildServer({
    relaySeed: crypto.randomBytes(32),
    relaySalt: crypto.randomBytes(16),
    coreUrl,
    coreRpcUrl: coreUrl,
    coreApiKey: "fixture-core-key",
    publicUrl: `http://${HOST}`,
    upstreamTimeoutMs: WAIT_MS,
    maxUpstreamRetries: 5,
    retryBaseMs: 10,
    retryMaxMs: 50,
    downstreamPingMs: 50,
    maxConnections: 4,
    xffTrustedHops: 1,
    e2eEnabled: false,
  });
  const port = await listen(t, relay.server);
  return { core, port, sessions: relay.sessions };
}

async function makeStreamingProxy(t, relayPort) {
  const events = new EventEmitter();
  let upstream;
  t.after(() => upstream?.destroy());
  const server = http.createServer((req, res) => {
    let downstreamGone = false;
    res.once("close", () => {
      downstreamGone = true;
      events.emit("detached");
    });
    upstream = http.get({ host: HOST, port: relayPort, path: req.url, headers: req.headers }, (relayResponse) => {
      res.writeHead(relayResponse.statusCode, relayResponse.headers);
      relayResponse.on("data", (chunk) => {
        if (downstreamGone) upstream.destroy();
        else res.write(chunk);
      });
      relayResponse.on("end", () => res.end());
      relayResponse.on("error", () => res.destroy());
    });
    upstream.on("error", () => res.destroy());
    // Keep the relay connection open after the client disconnects. The proxy
    // notices the lost downstream on the relay's next streamed write.
  });
  const port = await listen(t, server);
  return { port, events };
}

async function openClient(t, port) {
  const req = http.get({
    host: HOST,
    port,
    path: "/sse",
    headers: { "X-Clawsed-Api-Key": AGENT_KEY },
  });
  t.after(() => req.destroy());
  const [res] = await waitForEvent(req, "response", "downstream HTTP response");
  if (res.statusCode !== 200) {
    res.destroy();
    assert.fail(`Relay rejected downstream SSE (HTTP ${res.statusCode})`);
  }
  res.setEncoding("utf8");
  return { req, res };
}

function waitForFrames(res, matches, description) {
  return new Promise((resolve, reject) => {
    let received = "";
    const timer = setTimeout(() => finish(new Error(`Timed out waiting for ${description}`)), WAIT_MS);
    const onData = (chunk) => {
      received += chunk;
      if (matches(received)) finish();
    };
    const onClose = () => finish(new Error(`Downstream SSE closed before ${description}`));
    function finish(error) {
      clearTimeout(timer);
      res.off("data", onData);
      res.off("close", onClose);
      res.off("error", finish);
      if (error) reject(error);
      else resolve();
    }
    res.once("close", onClose);
    res.once("error", finish);
    res.on("data", onData);
  });
}

test("silent downstream disconnect is cleaned up by the next ping", TEST_OPTIONS, async (t) => {
  const { core, port, sessions } = await setup(t);
  const proxy = await makeStreamingProxy(t, port);
  const client = await openClient(t, proxy.port);
  await waitForFrames(client.res, (text) => text.includes("event: endpoint\n"), "SSE endpoint");
  const coreSse = await core.opened();
  assert.equal(Upstream.openConnections, 1, "upstream is open before client disconnect");
  assert.equal(sessions.size, 1);

  const detached = waitForEvent(proxy.events, "detached", "proxy seeing the client disconnect");
  client.req.destroy();
  await detached;
  await waitForEvent(coreSse, "close", "ping-driven upstream close");
  assert.equal(Upstream.openConnections, 0);
  assert.equal(sessions.size, 0);
});

test("healthy silent downstream receives multiple pings and stays open", TEST_OPTIONS, async (t) => {
  const { core, port, sessions } = await setup(t);
  const client = await openClient(t, port);
  await waitForFrames(client.res, (text) =>
    text.includes("event: endpoint\n") && (text.match(/: ping\n\n/g) || []).length >= 2,
  "SSE endpoint and two downstream pings");
  assert.equal(Upstream.openConnections, 1);
  assert.equal(sessions.size, 1);

  const coreSse = await core.opened();
  const closed = waitForEvent(coreSse, "close", "upstream close after a clean client disconnect");
  client.req.destroy();
  await closed;
  assert.equal(Upstream.openConnections, 0);
  assert.equal(sessions.size, 0);
});

test("authenticated downstream abort during start closes its upstream", TEST_OPTIONS, async (t) => {
  const { core, port, sessions } = await setup(t, true);
  const client = await openClient(t, port);
  // The fake core admits the transport but withholds the endpoint and nonce,
  // so start() is pending after the real relay authentication gate succeeded.
  const coreSse = await core.opened();
  assert.equal(Upstream.openConnections, 1);
  assert.equal(sessions.size, 1);

  const closed = waitForEvent(coreSse, "close", "upstream close during relay start");
  client.req.destroy();
  await closed;
  assert.equal(Upstream.openConnections, 0);
  assert.equal(sessions.size, 0);
});
