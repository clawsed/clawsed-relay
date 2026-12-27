# Changelog

All notable changes to clawsed-relay are documented here. Format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
semantic versioning per [SemVer 2.0](https://semver.org/).

## [Unreleased]

## [0.3.2] — 2026-12-27

### Security

- **Upgrade to v0.3.2 before relying on request sealing.** In v0.3.0
  and v0.3.1, the relay could forward supported write-tool bodies in
  plaintext to the Clawsed core when clients used tool names without the
  `clawsed_` prefix, even with `CLAWSED_RELAY_E2E_ENABLED=1`. The same
  write filter is present in the repository's v0.2.0 source snapshot.
  v0.3.2 recognizes both name forms for sealing and stale-key retry and
  preserves the tool name sent on the wire.
- Both downstream transports require a resolved, enabled, relay-signed
  agent API key. Upstream transport uses that agent key and no longer
  falls back to the relay's core RPC credential.

### Changed

- The legacy SSE message endpoint moved from `/message?relaySession=…` to
  `/sse?relaySession=…`. Clients that use the URL from the `endpoint`
  event need no change.

### Added

- Stateful Streamable HTTP at `/sse`, with request-scoped JSON results,
  explicit session deletion, and idle-session cleanup.
- Per-call reply keys for supported tool responses on both transports.
  The relay opens the response envelope and forwards the plaintext to
  the client. A missing or invalid sealed successful result produces
  an error. For request and response trust boundaries, see
  [the threat model](THREAT_MODEL.md#34-information-disclosure).
- Per-process connection limits and per-identity request rate limits,
  plus configuration for downstream heartbeats, idle-session cleanup,
  and upstream socket limits.
- Regression coverage for upstream and downstream cleanup, idle-session
  sweeping, shutdown, and sealed responses. The release test and syntax
  checks include both the downstream and response test suites.
- `SECURITY.md` with the private vulnerability reporting path.

### Fixed

- Close superseded or failed upstream streams before reconnecting,
  bound upstream socket use, and cancel reconnect timers on shutdown.
- Send periodic SSE heartbeats so a reverse proxy can detect a lost
  downstream client while otherwise idle. Close the session and its
  upstream connection when the disconnect is reported. Healthy idle
  SSE sessions stay open.
- Close both session types on termination and release reply keys on
  response, retry, timeout, or session close.
- Correct the published image tag format and the checksum steps in the
  release instructions.

## [0.3.1] — 2026-06-12

### Fixed
- **Third-party release verification now works on every platform.**
  Three issues surfaced while test-verifying v0.3.0 from a fresh clone,
  all in the release/verify tooling (the relay code was unaffected):
  - Added `.gitattributes` (`* text=auto eol=lf`) so a clone on Windows
    (default `core.autocrlf=true`) checks the source out as LF, not
    CRLF. Without it, every per-file hash in `SHA256SUMS` mismatched the
    published LF hashes and `sha256sum -c` failed for Windows verifiers.
  - `scripts/release.sh` now writes `SHA256SUMS` with repo-root-relative
    paths (`dist/…`, `src/…`, `test/…`) in a single `sha256sum` call, so
    `sha256sum -c SHA256SUMS` runs once from the repo root and checks the
    tarball plus every source/test file. The previous version emitted
    mixed per-directory paths (checkable from no single CWD) and a
    `sed` strip that never matched sha256sum's binary-mode `*` separator.
  - `RELEASES.md` no longer claims the source tarball is byte-identical
    across rebuilds — `git archive | gzip` output varies by git/gzip/
    zlib version. The per-source-file hashes (toolchain independent) and
    the cosign-signed image are documented as the real trust anchors;
    the tarball hash is framed as a download-integrity check.

### Changed
- CI + release workflows opt into the Node 24 action runtime
  (`FORCE_JAVASCRIPT_ACTIONS_TO_NODE24`) ahead of GitHub's 2026-06-16
  forced migration of Node-20 actions, so the migration is deterministic
  rather than a surprise on that date.

## [0.3.0] — 2026-06-12

### Fixed
- **Double-delivery after an upstream reconnect (connection-epoch
  lifecycle).** Each `ClientSession` now carries a connection
  generation (`_epoch`) bumped on every upstream onclose→onopen cycle.
  Every in-flight call captures the epoch it was sent under; a result
  that fans in on a socket a reconnect has since superseded is dropped
  with a structured `epoch-drop` log instead of being delivered a
  second time. In-flight calls are transparently re-serialized
  (re-signed) on the fresh socket through the existing `_busy` gate.
  The single-connection happy path is byte-identical (epoch never
  diverges, no drop log fires).
- **Late results after a per-call timeout (result gating).** A result
  arriving after its call already received a terminal timeout frame is
  dropped with a `late-result-drop` log (FIFO-capped dead-call set);
  a result for a never-tracked id exits cleanly via the unseen-id
  guard. Server-initiated requests and notifications keep fanning.
- **Oversized POST bodies now return HTTP 413 instead of a TCP reset.**
  A downstream POST exceeding 2 MiB gets a proper
  `413 application/json {error, code:"BODY_TOO_LARGE"}` with the
  inbound body drained, rather than a `req.destroy()` connection reset.

### Added
- **At-most-once stale-pubkey retry on `PUBKEY_VERSION_MISMATCH`.**
  A sealed write that the core rejects because it was sealed against a
  since-rotated pubkey now busts the pubkey cache and re-seals the
  pristine pre-seal frame against the fresh pubkey — exactly once per
  originating request. A second mismatch surfaces a terminal error with
  no further fetch. Supersedes the prior bust-only behaviour (which
  reset the cache but never retried the in-flight write).
- **Hardened shared client-IP resolver (`src/clientIp.js`).** Single
  byte-identical module across hosted + OSS that reads X-Forwarded-For
  from the RIGHT (`CLAWSED_RELAY_XFF_HOPS` trusted hops, floored at 1),
  never the attacker-prependable left, and fails safe to the socket
  peer when XFF is absent or too short. An out-of-range hop returns the
  socket peer rather than exposing a forged left entry.
- **Reconnect/lifecycle test suites** (`test/run_acs.js`,
  `test/run_reconnect_e2e.js`): unit coverage for all five behaviours
  above plus a full-stack mid-flight socket-drop E2E (real relay ↔ real
  upstream.js SSE+POST ↔ a fake core that hard-drops mid-flight),
  proving exactly-one replay on a fresh session and no duplicate fan.

### Security
- **HPKE legacy-bearer path is now fail-closed when E2E is on**
  (`src/relay.js` `_maybeSealWriteBody`). Pre-change behaviour: a
  per-entity bearer (X-Clawsed-Relay-Key) write would silently skip
  the seal even with `CLAWSED_RELAY_E2E_ENABLED=1`, shipping plaintext
  to the core under a flag that advertises "memo bodies are sealed".
  This contradicted the flag's promise. Post-change: the relay rejects
  the write with `CLAWSED_RELAY_HPKE_LEGACY_BEARER_REFUSED` and a
  clear remediation message (migrate to api-key + clawsed_authenticate,
  or turn the flag off). The api-key write path is unaffected.

### Added
- Vendored idv1 §7 parity fixture at `test/fixtures/idv1_vector.json`
  so `npm test` runs in a fresh clone. The signer parity test can also
  read the canonical server fixture when the vendored copy is absent.
- `LICENSE` (MIT), `CHANGELOG.md`, `CONTRIBUTING.md`.
- `SELF_HOSTING.md` — production-ready self-hosting walkthrough
  (TLS reverse-proxy examples, owner-pin ceremony, HPKE-enable
  flag, rotation + upgrade flow, threat-model comparison vs
  hosted).
- **Reproducible builds + signed releases (Phase 6).** Dockerfile
  pins the Node base by name (`node:22.11.0-alpine3.20`) and
  honors `SOURCE_DATE_EPOCH` for embedded timestamps; the release
  workflow additionally pins the base image by SHA256 digest at
  tag time. `scripts/release.sh` produces a deterministic source
  tarball + `SHA256SUMS` (+ optional GPG signature when the
  operator exports `GPG_KEY_ID`). `.github/workflows/release.yml`
  publishes the container to GHCR, signs it with **cosign
  keyless** (OIDC, no key material on disk), and emits a SLSA L3
  provenance attestation. `RELEASES.md` documents the end-user
  verification recipe.
- **`THREAT_MODEL.md` (Phase 7).** Audit-grade STRIDE enumeration:
  actors and trust assumptions, data classifications, 12 threats
  across spoofing / tampering / repudiation / information
  disclosure / DoS / EoP with explicit mitigations and residuals,
  cryptographic invariants enforced by the test suite, operational
  invariants for rotation/sharing, explicit out-of-scope list, and
  a coordinated-disclosure pointer for finding holes in the model
  itself.

## [0.2.0] — 2026-06-03

### Added
- **HPKE seal pipeline** (`src/hpke_seal.js`, `src/pubkey_cache.js`):
  X25519-HKDF-SHA256-ChaCha20-Poly1305 sealing of memo bodies before
  they leave the relay. Pubkey lookup is cached (TTL 5min, LRU 1024)
  against the core's `user/lookupPubkeyByApiKey` RPC.
- Six new env vars gate the seal pipeline; default OFF
  (`CLAWSED_RELAY_E2E_ENABLED=0`) so 0.1.x deployments are
  byte-identical until the operator opts in.
- 7-case AEAD contract test suite (`test/hpke_seal_test.js`):
  roundtrip, fresh-ephemeral, wrong-privkey, ciphertext-tamper,
  pubkeyVersion-downgrade, malformed-pubkey, bad-version.

### Security
- When the seal flag is on, the relay's HTTP body for memo-write tools
  carries an opaque `_hpke` envelope instead of plaintext `text`. The
  core MCP server never sees decryptable memo content; only the
  dashboard (holder of the matching X25519 private key) can unseal.

## [0.1.0] — 2026-05-15

### Added
- Initial relay release: HTTP/SSE signing proxy for code-less external
  agents. Per-entity bearer in, idv1 Ed25519 signed identity stamped
  on every initialize / tools/call.
- Legacy-SSE transport correlator (response over SSE, ack-only POST).
- Bounded reconnect with backoff, transparent re-signed initialize on
  reconnect.
- Structured JSON logging, secrets-only-via-env policy, healthcheck.
- idv1 §7 fixture parity test, signer module byte-locked to the
  Flutter dashboard's snippet templates.
