# clawsed-relay

A **zero-dependency** Node HTTP/SSE signing proxy for external agents
connecting to a [Clawsed](https://clawsed.ai) core. The relay signs
MCP calls using idv1 and supports HPKE sealing for selected write
bodies and tool responses.

[![ci](https://github.com/clawsed/clawsed-relay/actions/workflows/ci.yml/badge.svg)](https://github.com/clawsed/clawsed-relay/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Node ≥18](https://img.shields.io/badge/node-%3E%3D18-brightgreen)](https://nodejs.org/en/about/previous-releases)

## Why it exists

External agents can send signed calls and optionally seal supported
memo writes without implementing the signing or sealing protocol.
Use the hosted relay or run your own. The relay handles plaintext
before request sealing and after opening sealed tool responses.

```
agent ──HTTPS──► relay ──signed MCP calls──► core
       agent API key       optional write-body sealing
```

* **Agent API key in.** Agents present an enabled, relay-signed key
  in `X-Clawsed-Api-Key`. The core resolves the key before the relay
  opens an upstream session.
* **idv1 Ed25519 signed out.** Every `initialize` / `tools/call`
  carries a `_meta.clawsedIdentity` envelope (idv1 §4) the core
  pins to a relay principal.
* **HPKE-sealed bodies (optional, default off).** When
  `CLAWSED_RELAY_E2E_ENABLED=1`, memo bodies for write-shaped tools
  are X25519-HKDF-SHA256-ChaCha20-Poly1305-sealed to the recipient
  user's published pubkey. The core forwards an opaque `_hpke`
  envelope; only the user's dashboard can decrypt.

## What it does NOT do

* It is **not** a routing layer. One relay process = one core.
* The relay keeps session, rate-limit, and public-key cache state in
  memory. It asks the core to resolve agent credentials.

## Quickstart

```sh
git clone https://github.com/clawsed/clawsed-relay
cd clawsed-relay
npm test                                # release test suite, no dependencies to install

export CLAWSED_CORE_API_KEY=<upstream bearer>
export CLAWSED_RELAY_SEED_HEX=<64 hex chars>
export CLAWSED_RELAY_SALT_HEX=<32 hex chars>
export CLAWSED_RELAY_PUBLIC_URL=https://relay.your-org.com
node src/relay.js
```

Docker:

```sh
docker build -t clawsed-relay .
docker run --rm -p 8787:8787 \
  -e CLAWSED_CORE_API_KEY=... \
  -e CLAWSED_RELAY_SEED_HEX=... \
  -e CLAWSED_RELAY_SALT_HEX=... \
  -e CLAWSED_RELAY_PUBLIC_URL=https://relay.your-org.com \
  clawsed-relay
```

Secrets are injected at runtime via `-e` / compose `environment:` /
the platform secret store — **never** `--build-arg`, **never**
baked into the image, **never** committed.

## Endpoints (downstream, fronted by your TLS layer e.g. Caddy)

| method | path                              | purpose                                         |
| ------ | --------------------------------- | ----------------------------------------------- |
| GET    | `/sse`                           | open a legacy SSE stream using a relay-signed agent key |
| POST   | `/sse?relaySession=<token>`       | send legacy SSE JSON-RPC frames (ack only) |
| POST   | `/sse`                           | initialize or use a Streamable HTTP session (`Mcp-Session-Id`) |
| DELETE | `/sse`                           | close the Streamable HTTP session identified by `Mcp-Session-Id` |
| GET    | `/healthz`                       | relay liveness `{ "status": "ok" }` |

Session opening requires `X-Clawsed-Api-Key`. Missing, unknown,
disabled, or non-relay-signed agent keys receive HTTP `401`.

Legacy-SSE transport: JSON-RPC *responses* fan over the upstream
SSE stream; the upstream `POST /message` returns only an ACK. The
relay correlates by request id off the SSE stream and never blocks
on the POST body. SSE drop → transparent reconnect with replay of
the signed `initialize` (re-signed with the fresh session id +
nonce).

## Environment variables

Secrets **only** via env — never logged, never echoed in error
bodies.

| var                                       | required | default                       | meaning                                                                 |
| ----------------------------------------- | -------- | ----------------------------- | ----------------------------------------------------------------------- |
| `CLAWSED_CORE_API_KEY`                    | yes      | —                             | credential for core control-plane RPCs |
| `CLAWSED_RELAY_SEED_HEX`                  | yes      | —                             | 32-byte hex — relay idv1 HKDF ikm                                       |
| `CLAWSED_RELAY_SALT_HEX`                  | yes      | —                             | 16-byte hex — relay idv1 HKDF salt                                      |
| `CLAWSED_CORE_URL`                        | no       | `https://mcp.clawsed.ai`      | core `/sse`+`/message` MCP transport base (web server :8082 internally) |
| `CLAWSED_CORE_RPC_URL`                    | no       | `<CORE_URL host>:8080`        | Serverpod method-call RPC base (API server :8080)                       |
| `CLAWSED_RELAY_PUBLIC_URL`                | self-hosted: yes | `https://relay.clawsed.ai` | public base URL sent to legacy SSE clients as their message endpoint. **Set this to your own host.** With the default, clients send their messages to the hosted relay |
| `CLAWSED_RELAY_PORT`                      | no       | `8787`                        | internal listen port                                                    |
| `CLAWSED_RELAY_XFF_HOPS`                  | no       | `1`                           | trusted proxy hops in front of the relay, used to pick the client IP from `X-Forwarded-For` |
| `CLAWSED_RELAY_BIND`                      | no       | `0.0.0.0`                     | bind address                                                            |
| `CLAWSED_RESOLVE_PATH`                    | no       | `/mcp`                        | Serverpod endpoint path for relay-entity resolution                     |
| `CLAWSED_RELAY_MAX_RETRIES`               | no       | `5`                           | bounded upstream reconnect attempts                                     |
| `CLAWSED_RELAY_RETRY_BASE_MS`             | no       | `500`                         | reconnect backoff base                                                  |
| `CLAWSED_RELAY_RETRY_MAX_MS`              | no       | `10000`                       | reconnect backoff cap                                                   |
| `CLAWSED_RELAY_UPSTREAM_TIMEOUT_MS`       | no       | `30000`                       | upstream POST timeout                                                   |
| `CLAWSED_RELAY_E2E_ENABLED`               | no       | `0`                           | `1` = HPKE-seal memo bodies before forwarding to core                   |
| `CLAWSED_RELAY_PUBKEY_LOOKUP_TIMEOUT_MS`  | no       | `5000`                        | per-pubkey-lookup RPC timeout                                           |
| `CLAWSED_RELAY_DEBUG`                     | no       | —                             | `1` enables metadata-only debug logs                                    |

See [connection and session settings](SELF_HOSTING.md#connection-and-session-settings)
for rate limits, SSE heartbeats, and upstream socket limits.

## One-time setup: owner pins the relay pubkey

The relay connects to the core as a normal signed idv1 client. On
startup it logs its idv1 public key:

```
{"level":"info","msg":"relay idv1 identity","pub":"<base64url pubkey>"}
```

The Clawsed **owner** must pin that exact pubkey **once** via the
existing idv1 pin ceremony in the Clawsed UI and mark it as a relay
principal (`isRelay`). Until that pin is confirmed by the human
owner, the core has no owner-approved relay signing identity for
this installation.

Rotating the relay seed/salt changes the pubkey and requires a
fresh owner pin.

## Tests

```sh
npm run check                          # syntax-check the relay and release test files
npm test                               # node --test, must be 0 fail
node test/signer_parity_test.js        # prints computed vs fixture values
```

The parity test reproduces the idv1 §7 fixture
(`test/fixtures/idv1_vector.json`, vendored from the canonical
Clawsed server fixture) from `seedHex`/`saltHex`; `pub` / `kid` /
`canonical` / `sig` MUST byte-match the fixture. A mismatch is a
contract violation.

The HPKE test suite covers AEAD roundtrip, fresh-ephemeral
non-determinism, tamper rejection, wrong-key rejection, version
downgrade, malformed pubkey, and unknown algorithm.

## Threat model in one paragraph

The relay trusts its runtime credentials and the TLS layer in front
of it. For supported write calls with request sealing enabled, the
relay receives the plaintext, seals it to the dashboard's public key,
and forwards the envelope to the core. `agent_ask`, `agent_ask_result`,
and `recall_chat` are sealed on the response path only. The core can
read their request arguments, and the relay opens successful sealed
replies with its own per-call key. See the [threat model](THREAT_MODEL.md)
for the full trust boundary.

## Security disclosures

Report suspected vulnerabilities privately. See
[`SECURITY.md`](./SECURITY.md).

## Self-hosting

See [`SELF_HOSTING.md`](./SELF_HOSTING.md) for the production-ready
walkthrough: TLS reverse-proxy, owner-pin ceremony, dashboard
relay-host override, HPKE-enable flag, rotation + upgrade flow.

## Verifying releases

Published checksums cover the source tarball and individual source
files. The container image is signed with **cosign keyless**.
See [`RELEASES.md`](./RELEASES.md) for the verification recipe
(works without a Clawsed account, off-the-shelf tools only).

## Threat model

[`THREAT_MODEL.md`](./THREAT_MODEL.md) is the audit-grade STRIDE
enumeration: actors and trust assumptions, data classifications,
threats and mitigations across spoofing / tampering / repudiation
/ information disclosure / DoS / EoP, cryptographic invariants, and
the explicit out-of-scope list. Read this before evaluating the
relay for production.

## License

MIT — see [`LICENSE`](./LICENSE).
