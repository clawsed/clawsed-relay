"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const path = require("node:path");
const fs = require("node:fs");

test("graceful stop on SIGTERM cleans up without ReferenceError", { timeout: 10000 }, async () => {
  const triggerScript = path.resolve(__dirname, "_sig_trigger.js");
  fs.writeFileSync(
    triggerScript,
    "setTimeout(() => process.emit('SIGTERM'), 300);\n"
  );

  try {
    const relayPath = path.resolve(__dirname, "../src/relay.js");
    const child = spawn(process.execPath, ["--require", triggerScript, relayPath], {
      env: {
        ...process.env,
        CLAWSED_CORE_API_KEY: "test-api-key",
        CLAWSED_RELAY_SEED_HEX: "00".repeat(32),
        CLAWSED_RELAY_SALT_HEX: "00".repeat(16),
        CLAWSED_RELAY_PORT: "0",
        CLAWSED_RELAY_BIND: "127.0.0.1",
      },
    });

    let stderr = "";
    let stdout = "";
    child.stdout.on("data", (d) => { stdout += d.toString(); });
    child.stderr.on("data", (d) => { stderr += d.toString(); });

    const exitCode = await new Promise((resolve) => {
      child.on("exit", (code) => resolve(code));
    });

    assert.ok(
      !stderr.includes("ReferenceError: sweepTimer is not defined"),
      `Process must not throw ReferenceError, but got stderr:\n${stderr}`
    );
    assert.equal(exitCode, 0, `Process must exit with 0, got ${exitCode}`);
  } finally {
    try {
      fs.unlinkSync(triggerScript);
    } catch (_) {}
  }
});
