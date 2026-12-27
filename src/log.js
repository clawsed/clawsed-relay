"use strict";

// Metadata-only structured logger. There is intentionally no facility
// to log raw request bodies, bearers, the core key, or seed/salt. The
// contract forbids it (hosted_relay_contract §0, §7).

function emit(level, msg, fields) {
  const rec = Object.assign(
    { ts: new Date().toISOString(), level, msg },
    fields || {}
  );
  // stdout for info/debug, stderr for warn/error.
  const line = JSON.stringify(rec);
  if (level === "warn" || level === "error") process.stderr.write(line + "\n");
  else process.stdout.write(line + "\n");
}

module.exports = {
  info: (m, f) => emit("info", m, f),
  warn: (m, f) => emit("warn", m, f),
  error: (m, f) => emit("error", m, f),
  debug: (m, f) => {
    if (process.env.CLAWSED_RELAY_DEBUG === "1") emit("debug", m, f);
  },
};
