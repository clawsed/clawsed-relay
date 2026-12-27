# Threat model — clawsed-relay

Scope: the clawsed-relay binary, its data flows, its operational
posture. Out of scope: the Clawsed core server, the dashboard
vault encryption, the operator's TLS terminator (those have their
own threat models; this document references them only at trust
boundaries).

Notation: STRIDE labels for clarity (Spoofing, Tampering, Repudiation,
Information disclosure, Denial of service, Elevation of privilege).
Each entry has **Threat → Mitigation → Residual**.

## 1. Actors and trust

| actor | trusted by relay to | trust basis |
|---|---|---|
| operator | provide seed/salt/core-api-key, run a TLS terminator in front, configure restart policy | infrastructure they control |
| external agent (downstream) | present a relay-signed agent API key | the core resolves the key and confirms it is enabled for relay-signed access |
| Clawsed core (upstream) | terminate signed MCP calls, resolve agent API keys, return recipient pubkeys | TLS and the operator's deployment trust boundary |
| dashboard | hold the X25519 private key matching the published pubkey | possession of vault unlock material |
| Sigstore / GHCR (release-time only) | host signed image + transparency log | public-good infrastructure with auditable logs |

The relay does **not** trust:

- The downstream agent's payload content (signed-or-not is irrelevant; we sign on its behalf).
- The upstream core's authority to demand an unsealed copy of a supported write body when request sealing is enabled. The relay's request-sealing checks decide which bodies it seals.

## 2. Data classifications

| data | classification | where it lives in the relay |
|---|---|---|
| `CLAWSED_CORE_API_KEY` | SECRET — server compromise | env only, never logged, never returned in errors |
| `CLAWSED_RELAY_SEED_HEX` / `..._SALT_HEX` | SECRET — identity compromise | env only; HKDF-derived signing key lives only in process memory |
| relay-signed agent API key (`X-Clawsed-Api-Key`) | SECRET — agent impersonation | sent to the core for resolution and held in relay session memory for upstream transport |
| memo body plaintext | PRIVATE | the relay receives plaintext from the agent and seals supported write bodies when enabled |
| supported write body ciphertext (request sealing on) | ciphertext | forwarded to the core as an opaque envelope for the dashboard |
| sealed tool reply and plaintext result | PRIVATE | an ephemeral reply key lives in relay memory for the call, and the relay opens the envelope before returning the result |
| recipient X25519 pubkey | PUBLIC | cached LRU 5min in process memory; never persisted |
| operator's TLS cert/key | SECRET | not handled by relay — terminator owns it |

## 3. Threats

### 3.1 Spoofing

**T-S1: Downstream agent presents another agent's credential.**
*Mitigation.* The relay opens an upstream session only after the core confirms an enabled, relay-signed agent API key. A legacy per-entity bearer alone cannot open a session. The upstream transport uses the resolved agent key.
*Residual.* Anyone who obtains that key can act with its permissions until it is revoked or expires. Report a suspected disclosure and revoke the key in the dashboard.

**T-S2: Upstream MITM presents a substitute Clawsed core.**
*Mitigation.* `CLAWSED_CORE_URL` must be HTTPS; the relay relies on the host TLS stack to verify the certificate chain. The idv1 envelope binds the upstream session id + nonce + canonical body hash, so a MITM that doesn't hold the relay's seed/salt can't forge a response that the dashboard would accept.
*Residual.* A MITM with the relay's seed/salt can impersonate the relay end-to-end — but at that point the operator has lost everything anyway (T-I1).

**T-S3: Attacker spawns a parallel relay process with the same seed/salt.**
*Mitigation.* The relay holds no replay state across processes; idv1 §5 single-use rolling nonces are per-session, so two relays running against the same upstream session would collide on nonce reuse and be rejected. Two relays on **different** upstream sessions both signing correctly is functionally indistinguishable from one relay — that's by design.
*Residual.* Seed/salt compromise = identity compromise. Owner rotates seed/salt and re-pins; see §5.

### 3.2 Tampering

**T-T1: Downstream agent tampers with a memo body in flight.**
*Mitigation.* For E2E-on writes, the body is sealed at the relay; downstream cannot modify the ciphertext without breaking the AEAD tag (verified at the dashboard). For E2E-off paths, transit integrity is whatever TLS provides between agent ↔ relay and relay ↔ core; the dashboard does not re-verify body bytes (that's the documented residual).
*Residual.* E2E-off path has no end-to-end body integrity. The fix is to enable E2E (`CLAWSED_RELAY_E2E_ENABLED=1`).

**T-T2: Upstream core rewrites the body before persisting.**
*Mitigation (E2E on).* The dashboard verifies the AEAD tag on read; a server rewrite breaks the tag and the row surfaces as decrypt-failed.
*Residual (E2E off).* The core can rewrite. Detection is dashboard-side post-fetch hashing if the operator enables it; the relay itself has no opinion.

**T-T3: Build-time tampering with the relay source.**
*Mitigation.* The Dockerfile syntax-checks the relay entry points and runs the signer parity and request-sealing tests. The release workflow also runs `npm run check` and `npm test`. The release workflow attaches build provenance and signs the registry image digest with Cosign keyless. A verifier can use `cosign verify` against the GitHub OIDC identity before pulling.
*Residual.* A compromised GitHub Actions runner *during* a tagged release window could sign a malicious image — but the Sigstore transparency log makes that detectable post-hoc, and the verifier's certificate-identity regexp prevents arbitrary signers from impersonating the project.

### 3.3 Repudiation

**T-R1: Operator denies the relay sent a particular frame.**
*Mitigation.* Every idv1-signed envelope binds `(sid, nonce, mth, rqh)` under the relay's Ed25519 key; the core retains the canonical signed body in its session log. A frame the relay sent is cryptographically attributable to the pinned relay pubkey.
*Residual.* The relay itself does not retain a log of sent frames (zero state by design). Repudiation analysis is core-side; the relay's identity is the anchor.

### 3.4 Information disclosure

**T-I1: Seed / salt / core api key leak via logs.**
*Mitigation.* `log.js` is the only logging surface; it metadata-only by construction (level, ts, msg, structured fields). Every PR is reviewed against "could this leak SECRET-class material under any code path"; CONTRIBUTING calls this out as a hard rule. Error responses return generic strings, never echoes of the offending value.
*Residual.* A future contributor could add a `console.log(cfg)` and bypass the audit. Mitigated by the test suite + review discipline; not by code-level enforcement.

**T-I2: Memo body plaintext leaks via logs.**
*Mitigation.* The body never reaches `log.js` — it's read out of `frame.params.arguments.text`, optionally sealed in place, and forwarded. No log line ingests it. Body-shaped fields are deliberately not included in error responses.
*Residual.* Same as T-I1: code review discipline.

**T-I3: Pubkey cache leak between users on a shared process.**
*Mitigation.* The cache is keyed by `apiKey` (raw bytes), so collisions across users require an apiKey collision (cryptographically infeasible). The cache is in-process memory only; never persisted.
*Residual.* A core-side bug that returns the wrong user's pubkey on a lookup would be cached for up to TTL (5min). Detection: the AEAD tag fails at the dashboard, so the wrong-recipient case is non-silent.

**T-I4: Timing side channel — body length observable to a network attacker.**
*Mitigation (E2E on).* The HPKE envelope is `len(body) + 28` bytes (nonce + tag + version + epk), so plaintext length is observable to anyone watching the wire. We do not pad.
*Residual.* Length oracle. The dashboard-side mitigation (random padding before seal) is not implemented and is tracked as a future hardening item. Not a blocker for ZK because the *content* stays sealed; the length leak only narrows brute-force scope for known-plaintext attacks against memo schemas with predictable shapes.

**T-I5: Plaintext exposure on response-only tools.**
*Mitigation.* `agent_ask`, `agent_ask_result`, and `recall_chat` are on the response-sealing list. The relay supplies a per-call reply public key and expects sealed successful results. It rejects missing or invalid sealed successful results.
*Residual.* These tools are outside request-body sealing. The core can read their request arguments, including any prompt. The relay holds the reply private key and opens the result in memory before forwarding plaintext to the client. This reply protection applies independently of the flag for sealing write requests. Planned hardening is to seal sensitive request payloads and keep response private keys with the receiving client.

### 3.5 Denial of service

**T-D1: A downstream caller floods the relay with connection attempts or requests.**
*Mitigation.* The relay checks agent credentials before opening an upstream connection. It caps authenticated sessions per process and rate-limits admitted requests by agent identity.
*Residual.* Credential resolution can still consume resources before admission. Configure connection and request limits at the TLS terminator as well.

**T-D2: Upstream core unreachable.**
*Mitigation.* Bounded reconnect with backoff (default 5 attempts, 500ms..10s). After exhaustion, the downstream sees a structured error and the relay continues to accept new sessions.
*Residual.* Sustained core outage = relay can't serve traffic. By design — there's no offline mode for a signing proxy.

**T-D3: HPKE seal CPU cost.**
*Mitigation.* Per-call seal is single-recipient X25519 + ChaCha20Poly1305 (cheap; sub-millisecond on commodity hardware). The pubkey cache eliminates the per-call core RPC.
*Residual.* A burst of fresh apiKeys (no cache hit) does one core RPC each, capped to 5s timeout. The cache eviction policy is LRU 1024; a deliberate cache-thrashing attack would force lookups. The 5s timeout bounds the impact.

### 3.6 Elevation of privilege

**T-E1: Downstream bearer escalates to relay-process-level access.**
*Mitigation.* The relay process runs as the unprivileged `node` user inside the container; it has no filesystem write access outside `/tmp` and no privileged capabilities. `security_opt: no-new-privileges:true` in the production compose template.
*Residual.* Container escape via a Node runtime CVE → host access. Mitigations: keep Node base pinned + monitor CVE feeds; the SBOM published with each release narrows the audit surface.

**T-E2: Self-hosted operator inherits all the trust the hosted relay has.**
*Mitigation.* Self-hosting moves control of the relay into the operator's infrastructure. The owner pins the relay's signing identity. Agents still need a valid relay-signed API key.
*Residual.* The owner is on the hook to verify the relay's pubkey matches the source they built. The `cosign verify` recipe in `RELEASES.md` covers the build-source link.

## 4. Cryptographic invariants

These MUST hold or the threat model collapses:

- The signer parity test (`test/signer_parity_test.js`) must pass against the canonical idv1 §7 fixture. A mismatch means the Ed25519 derivation drifted and existing pins are wrong.
- The HPKE seal contract tests (`test/hpke_seal_test.js`) must pass: roundtrip, tamper rejection, wrong-key rejection, version downgrade, malformed pubkey, unknown algorithm.
- AEAD AAD must bind `pubkeyVersion`. A version-downgrade attack succeeds otherwise.
- HKDF info must include `recipient_pub || epk_pub`. Missing recipient_pub breaks key-isolation across users; missing epk_pub allows nonce-reuse attacks if epk is ever reused (which we don't, but the AAD enforces it).

Both test files are run inside the Docker build (`RUN ... node --test ...`), so a contract violation breaks the image, not production.

## 5. Operational invariants

- **Seed/salt rotation requires re-pinning.** There is no "rolling" rotation — the relay's idv1 pubkey changes the instant the seed/salt change, and the core will reject all signed frames until the owner re-pins. Plan a maintenance window.
- **The TLS terminator owns transit security.** The relay binds 0.0.0.0:8787 (or loopback in the recommended self-host template). Don't expose 8787 directly to the internet.
- **Don't share seed/salt across relay deployments.** The pubkey is the global identity; running two relays with the same seed/salt and DIFFERENT bearer sets makes the core unable to attribute write provenance. Each relay deployment mints its own seed/salt and gets its own owner pin.

## 6. What this threat model does NOT cover

- Vault encryption. Bodies are AES-256-GCM (`AesGcm.with256bits()` in the
  dashboard); vector embeddings (V2) and a few
  transport-layer side channels (decoy vault, double-ratchet, paranoid-mode
  cover traffic, guardian shares, trigger envelopes) use
  XChaCha20-Poly1305. The KDF is Argon2id (libsodium `argon2id13`,
  m=64 MiB, t=3) per OWASP. See the Clawsed dashboard's vault security
  doc for the per-artifact cipher matrix.
- Server-side memory storage at rest. See the Clawsed core's security model.
- Side channels in the user's MCP client (Claude, Cursor, …). Out of scope.
- Physical/supply-chain compromise of the operator's host OS. Out of scope.
- Cryptographic primitive breaks (Ed25519 or X25519 broken). Out of scope — at that point the entire industry has a problem, and this document doesn't help.

## 7. Reporting

Report suspected vulnerabilities privately through the security
path in [`SECURITY.md`](./SECURITY.md). Use public issues for ordinary
bugs.
