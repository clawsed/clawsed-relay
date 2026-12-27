# Clawsed hosted-relay — lean image, Node stdlib only (no deps to
# install). The signer parity test is part of the image build so a
# crypto regression fails the build, not production.
#
# Reproducibility (Phase 6):
#   · Base image PINNED by version + alpine tag. The release workflow
#     additionally pins by SHA256 digest at tag time and records the
#     digest in RELEASES.md so anyone can rebuild byte-identical.
#   · SOURCE_DATE_EPOCH is honored by the build for any embedded
#     timestamps; pass it explicitly when building locally:
#       SOURCE_DATE_EPOCH=$(git log -1 --pretty=%ct)
#       docker buildx build \
#         --build-arg SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH \
#         --output type=docker,rewrite-timestamp=true .
#   · No `npm install` ever runs (zero runtime deps), so there is no
#     lockfile or registry-network dependency in the build path.
FROM node:22.11.0-alpine3.20

# Reproducibility timestamp. Defaults to the Unix epoch when not
# supplied so a bare `docker build` still produces deterministic
# bytes; supply the commit timestamp for a release build (see header).
ARG SOURCE_DATE_EPOCH=0
ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}

WORKDIR /app

# Source + tests + vendored fixture only. No node_modules (zero
# runtime deps); the COPY order is stable so layer hashes don't
# drift across rebuilds of the same source.
COPY package.json LICENSE ./
COPY src ./src
COPY test ./test

# Build-time guard: syntax-check every source + test file AND run
# both test suites against the vendored idv1 fixture + the HPKE
# AEAD contract. A crypto regression breaks the build, not prod.
RUN node --check src/relay.js \
 && node --check src/idv1_signer.js \
 && node --check src/upstream.js \
 && node --check src/core_client.js \
 && node --check src/config.js \
 && node --check src/sse.js \
 && node --check src/log.js \
 && node --check src/hpke_seal.js \
 && node --check src/pubkey_cache.js \
 && node --test test/signer_parity_test.js test/hpke_seal_test.js

# Run as the unprivileged built-in node user.
USER node

# Internal port (TLS terminator fronts it). Override with CLAWSED_RELAY_PORT.
EXPOSE 8787

# Secrets are injected ONLY via env at runtime:
#   CLAWSED_CORE_API_KEY      upstream core bearer
#   CLAWSED_RELAY_SEED_HEX    32-byte hex   (relay idv1 ikm)
#   CLAWSED_RELAY_SALT_HEX    16-byte hex   (relay idv1 salt)
#   CLAWSED_CORE_URL          default https://mcp.clawsed.ai
#   CLAWSED_RELAY_E2E_ENABLED 1 = HPKE-seal memo bodies before forwarding
# Never bake these into the image or pass via --build-arg.

# OCI labels — pulled into the manifest, so `docker inspect` /
# `crane manifest` show the canonical source for any image. The
# release workflow patches `org.opencontainers.image.revision` and
# `org.opencontainers.image.created` at build time so each tagged
# release is uniquely identifiable.
LABEL org.opencontainers.image.title="clawsed-relay" \
      org.opencontainers.image.description="Zero-dependency signing + HPKE-sealing relay for Clawsed external agents." \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/clawsed/clawsed-relay" \
      org.opencontainers.image.documentation="https://github.com/clawsed/clawsed-relay#readme" \
      org.opencontainers.image.vendor="Clawsed"

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD node -e "require('http').get({host:'127.0.0.1',port:process.env.CLAWSED_RELAY_PORT||8787,path:'/healthz'},r=>process.exit(r.statusCode===200?0:1)).on('error',()=>process.exit(1))"

CMD ["node", "src/relay.js"]
