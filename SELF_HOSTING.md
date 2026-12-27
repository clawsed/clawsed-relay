# Self-hosting clawsed-relay

The relay receives plaintext memo bodies from agents before sealing
supported write requests. Running your own relay moves that part of
the trust boundary to your infrastructure.

This guide walks through the production-ready path: TLS-terminated
reverse proxy, secrets via env, healthcheck + restart, owner-pinned
relay pubkey. Everything below is the same shape Clawsed runs in
hosted form, just on your box.

## When to self-host

You should self-host if:

- You don't want **any** non-end-user infrastructure to see plaintext
  memo bodies before the HPKE seal. A self-hosted relay handles those
  plaintext bytes on infrastructure you control.
- Your organisation requires the signing key (`CLAWSED_RELAY_SEED_HEX` +
  `CLAWSED_RELAY_SALT_HEX`) live inside your network boundary.
- You want fine-grained control over rate limits, IP allow-lists,
  audit log retention, or TLS cert rotation.

You probably don't need to self-host if:

- You're comfortable trusting the hosted relay to handle plaintext
  before request sealing and after it opens supported tool responses.
- You can't operationally commit to rotating your relay seed/salt
  when you suspect compromise (this requires re-pinning the relay
  pubkey in the Clawsed dashboard, see below).

## Prerequisites

- Linux host with Docker (or Node 18+ if you'd rather run bare).
- A subdomain you control, with TLS — e.g. `relay.your-org.com`.
- A reverse proxy that terminates TLS in front of port 8787
  (default). Caddy and nginx examples below.
- A Clawsed account with **owner** privileges (you need to pin the
  relay's idv1 pubkey once it boots).
- The relay's core API credential for control-plane RPCs and an
  enabled, relay-signed agent API key for each agent session.

## Step 1 — Generate the relay's idv1 seed/salt

The relay holds its own Ed25519 identity. Mint fresh seed+salt
**locally** (never reuse the hosted relay's bytes):

```sh
node -e "console.log('SEED:', require('crypto').randomBytes(32).toString('hex'))"
node -e "console.log('SALT:', require('crypto').randomBytes(16).toString('hex'))"
```

Store them in your secret manager / Hashicorp Vault / 1Password /
`.env` file. They are **the** identity — leaking them lets an
attacker impersonate your relay against the Clawsed core (until you
notice and unpin).

## Step 2 — Run the container

Minimal docker-compose.yml:

```yaml
services:
  clawsed-relay:
    image: clawsed-relay:0.3.2
    build: .                       # or pull a published tag
    restart: unless-stopped
    ports:
      - "127.0.0.1:8787:8787"      # bind loopback; reverse proxy fronts TLS
    environment:
      CLAWSED_CORE_API_KEY:    ${CLAWSED_CORE_API_KEY}
      CLAWSED_RELAY_SEED_HEX:  ${CLAWSED_RELAY_SEED_HEX}
      CLAWSED_RELAY_SALT_HEX:  ${CLAWSED_RELAY_SALT_HEX}
      # Required for self-hosting. Legacy SSE clients send their messages
      # to this URL. The default points at the hosted relay.
      CLAWSED_RELAY_PUBLIC_URL: https://relay.your-org.com
      # Optional — defaults shown commented:
      # CLAWSED_CORE_URL:                  https://mcp.clawsed.ai
      # CLAWSED_RELAY_PORT:                8787
      # CLAWSED_RELAY_E2E_ENABLED:         0    # set to 1 when ready
      # CLAWSED_RELAY_DEBUG:               0
    healthcheck:
      test: ["CMD", "node", "-e", "require('http').get({host:'127.0.0.1',port:8787,path:'/healthz'},r=>process.exit(r.statusCode===200?0:1)).on('error',()=>process.exit(1))"]
      interval: 30s
      timeout: 5s
      retries: 3
```

The image runs as the unprivileged `node` user and has no npm runtime
dependencies.

### Connection and session settings

| Environment variable | Default | Purpose |
|---|---:|---|
| `CLAWSED_RELAY_DOWNSTREAM_PING_MS` | `25000` | Interval in milliseconds for legacy downstream SSE heartbeat comments. Accepts integers from `1` to `2147483647`. An invalid value prevents startup. |
| `CLAWSED_RELAY_MAX_CONNECTIONS` | `10000` | Per-process admission limit for active downstream SSE and Streamable HTTP sessions combined. |
| `CLAWSED_RELAY_RATE_PER_MIN` | `600` | Requests per minute replenished in each agent identity's rate-limit bucket on this relay instance. |
| `CLAWSED_RELAY_RATE_BURST` | `60` | Maximum burst size of each identity's rate-limit bucket. |
| `CLAWSED_RELAY_STREAM_IDLE_MS` | `1800000` | Idle threshold in milliseconds for Streamable HTTP sessions without pending calls. |
| `CLAWSED_RELAY_STREAM_SWEEP_INTERVAL_MS` | `60000` | Interval in milliseconds between Streamable HTTP idle-session sweeps. |
| `CLAWSED_RELAY_MAX_SOCKETS_PER_UPSTREAM` | `4` | Maximum sockets per session's upstream HTTP agent. |
| `CLAWSED_RELAY_MAX_UPSTREAM_CONNS` | `512` | Per-process cap on open upstream SSE connections. |

Add overrides to the container's `environment` section. Configure
reverse proxies to flush SSE frames without buffering. A heartbeat
lets the proxy detect a lost downstream while the stream is idle.

## Step 3 — Reverse proxy with TLS

The relay does **not** terminate TLS. Put it behind a proxy.

### Caddy (recommended — automatic Let's Encrypt)

```caddyfile
relay.your-org.com {
  reverse_proxy 127.0.0.1:8787 {
    # SSE needs streaming responses + long-lived connections.
    flush_interval -1
  }
}
```

### nginx (HTTP/1.1 SSE-friendly settings)

```nginx
server {
  listen 443 ssl http2;
  server_name relay.your-org.com;

  # ... your TLS cert/key block ...

  location / {
    proxy_pass http://127.0.0.1:8787;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;

    # SSE-critical:
    proxy_buffering off;
    proxy_cache off;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
  }
}
```

## Step 4 — Pin the relay pubkey (one-time, owner-only)

On first boot, watch the structured log for the relay's idv1
pubkey:

```sh
docker compose logs clawsed-relay | grep "relay idv1 identity"
# {"level":"info","msg":"relay idv1 identity","pub":"<base64url>"}
```

In the Clawsed dashboard:

1. Open the **Connect** tab as the owner.
2. Find the idv1 pin ceremony (search "relay pin" or browse
   the security section).
3. Paste the exact pubkey from the log.
4. Mark it as a relay principal (`isRelay = true`).

Pinning establishes the relay's signing identity with the core.
Clients must also present an enabled, relay-signed key using
`X-Clawsed-Api-Key` when opening a downstream session.

## Step 5 — Point the dashboard at your relay

In the Clawsed dashboard's **MCP Connection** dialog, tap the
"Relay host" badge above the snippet block. Enter your relay's
public host:

```
relay.your-org.com
```

(No scheme, no path — just the host, optionally with `:port`.) From
that point on every snippet the dashboard generates targets your
relay instead of the hosted default. To revert, tap the badge again
and choose "Reset to hosted".

## Step 6 — Enable HPKE seal (optional, recommended)

By default the relay forwards memo bodies as the agent sent them.
To seal supported write bodies before forwarding them to the core, set:

```sh
CLAWSED_RELAY_E2E_ENABLED=1
```

Restart the relay. The core receives an opaque `_hpke` envelope for
supported write bodies, which the dashboard can open with its private
key. The relay caches recipient public keys for five minutes.
`CLAWSED_RELAY_PUBKEY_LOOKUP_TIMEOUT_MS` controls the lookup timeout.
For the limits of response-only sealing, see the [threat model](THREAT_MODEL.md#34-information-disclosure).

## Operational notes

### Rotating the relay seed/salt

Rotating changes the relay's idv1 pubkey, which **invalidates the
owner-pin**. The relay will continue to boot, but every signed call
will be rejected until you re-run the pin ceremony with the new
pubkey. Plan a maintenance window: rotate → re-pin → confirm
healthy → all in one operator session.

### Monitoring

The relay's only persistent telemetry is structured JSON to stdout
(logs) + a `/healthz` endpoint. Wire your log shipper / metrics
agent against those:

- `/healthz` reports relay liveness. Use a separate check for core
  reachability and agent-key resolution.
- If agent-key resolution fails, check core connectivity, the relay's
  RPC credential, and whether the agent key is enabled for relay access.

### Backups

None required. The relay is stateless. Recreate from the same
`SEED_HEX` + `SALT_HEX` and you get the same pubkey, the same
owner pin, the same identity. Lose them → mint fresh, re-pin.

### Upgrading

Read the [release notes](CHANGELOG.md), verify the target image
using [the release verification guide](RELEASES.md), and restart
with the new tag.

## Threat model when self-hosting

Compared to hosted:

| | hosted relay | self-hosted relay |
|---|---|---|
| handles plaintext memo body before request sealing | Clawsed-operated infra | your infra |
| opens sealed tool responses to return plaintext | Clawsed-operated infra | your infra |
| holds relay idv1 seed/salt and signs requests | Clawsed | you |

The dashboard keeps the private key for supported sealed write bodies.
The relay holds a separate per-call reply key for sealed tool responses.
Self-hosting changes who operates the relay and who can observe the
plaintext it handles.

## Reporting security issues

Report suspected vulnerabilities privately through the security
path in [`SECURITY.md`](./SECURITY.md). Use public issues for ordinary
configuration questions.
