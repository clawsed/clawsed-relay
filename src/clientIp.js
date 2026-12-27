"use strict";

// Clawsed relay — client-IP resolver. Single source of truth for
// extracting the genuine downstream client address from a request that
// reached the relay through one or more reverse proxies (Caddy in prod,
// optionally a CDN in front of it). The hosted and OSS relays share
// this module byte-for-byte so the trust model can never drift between
// the two deployments.
//
// Node stdlib only. Never throws; clientIp() always returns a string
// (possibly empty).

// Extract the genuine client IP from an X-Forwarded-For header value by
// reading the Nth entry FROM THE RIGHT — the last (trusted-proxy) hop —
// never the leftmost entry. XFF is appended-to by each proxy in the
// path, so the LEFT entries are wholly attacker-controllable: a client
// can send `X-Forwarded-For: 1.2.3.4` and a naive `split(",")[0]` would
// hand back that forged value. The rightmost entries are the addresses
// our OWN trusted infrastructure observed and appended, so we count
// `depth` hops in from the right.
//
//   depth=1  → entries[len-1] (the address the immediately-trusted
//              proxy, e.g. Caddy, saw the connection come from)
//   depth=N  → entries[len-N]
//
// Returns null when the header is absent/empty OR when `depth` exceeds
// the number of entries present. An out-of-range hop MUST return null
// rather than fall through to a lower (spoofable) index — otherwise an
// attacker could shrink the entry count to expose a forged left entry.
function clientIpFromXff(xffHeaderValue, depth = 1) {
  if (typeof xffHeaderValue !== "string") return null;
  const hops = depth | 0;
  if (hops < 1) return null;
  const entries = xffHeaderValue
    .split(",")
    .map((e) => e.trim())
    .filter((e) => e.length > 0);
  const idx = entries.length - hops;
  if (idx < 0) return null;
  return entries[idx];
}

// Resolve the real client IP for an inbound request. The relay is behind
// Caddy → the genuine client address is the LAST-HOP (rightmost) entry
// of X-Forwarded-For, read `cfg.xffTrustedHops` in from the right; the
// leftmost entries are attacker-prependable and must never be trusted.
// Fall back to X-Real-IP, then the raw socket peer (Caddy itself in
// prod). Best-effort + always returns a string (possibly empty).
function clientIp(req, cfg) {
  if (!req || !req.headers) return "";
  const h = (n) => {
    const v = req.headers[n];
    if (Array.isArray(v)) return v.join(", ").trim();
    return typeof v === "string" ? v.trim() : "";
  };
  const xff = h("x-forwarded-for");
  return (
    clientIpFromXff(xff, cfg && cfg.xffTrustedHops) ||
    h("x-real-ip") ||
    (req.socket && req.socket.remoteAddress
      ? String(req.socket.remoteAddress)
      : "")
  );
}

module.exports = { clientIp, clientIpFromXff };
