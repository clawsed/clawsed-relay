# Release verification

clawsed-relay ships **content-verifiable** source releases and
**signed** container images. Anyone — no Clawsed account, no special
access — can verify both end-to-end with off-the-shelf tools
(`sha256sum`, `cosign`, `docker`). Use this when you don't want to
trust either GitHub's web UI or `npm install` to hand you the right
bytes.

## v0.3.2 security notice

**Upgrade to v0.3.2 before relying on request sealing.** In v0.3.0
and v0.3.1, the relay could forward supported write-tool bodies in
plaintext to the Clawsed core when clients used tool names without the
`clawsed_` prefix, even with `CLAWSED_RELAY_E2E_ENABLED=1`. The same
write filter is present in the repository's v0.2.0 source snapshot.
v0.3.2 recognizes both name forms for sealing and stale-key retry and
preserves the tool name sent on the wire.

## What's signed, and by whom

| artifact | shape | signer | verifier reads |
|---|---|---|---|
| `clawsed-relay-vX.Y.Z.tar.gz` | git-archive over the tag commit | nobody | the tarball line in `SHA256SUMS` — an **integrity** check that the published tarball is the one you downloaded (see the reproducibility note below; the tarball is NOT byte-identical across different git/gzip toolchains) |
| `SHA256SUMS` | sha256 over the tarball + each source/test file | nobody (or a GPG key — see below) | the **per-source-file** hashes — this is the real provenance check, reproducible on any machine because the files are LF (see `.gitattributes`) |
| GHCR image | OCI manifest at `ghcr.io/clawsed/clawsed-relay:X.Y.Z` (no `v` prefix) | **cosign keyless**, signed by the GitHub Actions runner under the `clawsed-relay` repo's OIDC identity | the cert subject must match `^https://github.com/clawsed/clawsed-relay/` |
| Build provenance | attestation attached by the container builder | verify the signed image digest | inspect the provenance on the verified image |

## Verifying the source

The strongest source check is **per-file**, because it does not depend
on anyone's git/gzip versions — it matches the exact LF bytes of the
tag commit.

```sh
# 1. Clone + checkout the tag. The repo's .gitattributes pins every
#    text file to LF, so this works identically on Linux/macOS/Windows
#    regardless of your core.autocrlf setting.
git clone https://github.com/clawsed/clawsed-relay
cd clawsed-relay && git checkout vX.Y.Z

# 2. Drop the published SHA256SUMS + tarball into ./dist (the paths in
#    SHA256SUMS are repo-root-relative: dist/… , src/… , test/…).
gh release download vX.Y.Z -R clawsed/clawsed-relay -D dist
cp dist/SHA256SUMS .

# 3. Check everything in one pass FROM THE REPO ROOT.
sha256sum -c SHA256SUMS
# dist/clawsed-relay-vX.Y.Z.tar.gz: OK   ← downloaded tarball integrity
# src/relay.js: OK                        ← source provenance (the part
# src/clientIp.js: OK                       that matters; toolchain-free)
# test/xff-hop.test.js: OK
# ...
```

### A note on tarball reproducibility

The `dist/…tar.gz: OK` line above confirms the tarball you downloaded
matches the one we published — an **integrity** check. It is NOT a
claim that you can regenerate byte-identical tarball bytes locally:
`git archive | gzip` output varies across git / gzip / zlib versions,
so a rebuild on a different toolchain than the CI runner will produce
a different `.tar.gz` hash even though the *contents* are identical.
That is expected and harmless — the per-source-file hashes (toolchain
independent) and the cosign-signed image are the trust anchors. If you
need a byte-identical rebuild, run the supplied release workflow on a
GitHub runner (same toolchain as the published build).

## Verifying the container image

The image is signed with **cosign keyless** — no long-lived signing
key, just a short-lived Sigstore certificate bound to the GitHub
Actions OIDC identity. The cert is published to the public Sigstore
transparency log (`rekor.sigstore.dev`), so verification is
end-to-end auditable.

```sh
# 1. Install cosign:
#    https://docs.sigstore.dev/system_config/installation
#    (brew install cosign  /  apt install cosign  /  go install ...)

# 2. Verify the image signature:
cosign verify \
  --certificate-identity-regexp '^https://github\.com/clawsed/clawsed-relay/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/clawsed/clawsed-relay:0.3.2
```

If signature verification fails, **do not run that image**. The build
workflow attaches build provenance and signs the image digest. It does
not publish a separate Cosign-signed SLSA attestation.

## Rebuilding the image

Build from the verified source tag if you want to inspect a local
image. The Dockerfile uses a versioned Node base tag. Base-image
updates and builder settings can change the resulting digest. Use
the signed registry digest to verify the published image.

## What's NOT signed (yet)

- The `npm` package on the npm registry — clawsed-relay does not
  publish to npm at all. The container + source tarball ARE the
  release.
- Tarballs from the `Source code (zip/tar.gz)` autogenerated
  GitHub Release assets — GitHub generates those on demand, with
  non-deterministic gzip wrappers. **Use the explicit
  `clawsed-relay-vX.Y.Z.tar.gz` asset**, not GitHub's auto-zip.

## Reporting a verification failure

If you can reproduce a verification failure (a checksum mismatch or
failed image signature verification), report it privately as described
in [`SECURITY.md`](./SECURITY.md). Include the commands and output with
credentials and private configuration removed.
