#!/usr/bin/env bash
# Reproducible source release builder for clawsed-relay.
#
# Produces under dist/:
#   clawsed-relay-vX.Y.Z.tar.gz   — source archive (deterministic;
#                                    git-archive with the commit's
#                                    author timestamp)
#   SHA256SUMS                    — sha256 of the tarball + the
#                                    canonical source files
#   SHA256SUMS.asc                — detached GPG signature (only if
#                                    GPG_KEY_ID is exported; the
#                                    release workflow signs with
#                                    cosign keyless instead)
#
# Run from the repo root:
#   ./scripts/release.sh                # uses package.json version
#   VERSION=0.2.1 ./scripts/release.sh  # explicit override
#
# Idempotent: re-running over the same commit produces byte-identical
# bytes, so any third party can diff their tarball against the
# published one to verify provenance.

set -euo pipefail

cd "$(dirname "$0")/.."

VERSION="${VERSION:-$(node -e "console.log(require('./package.json').version)")}"
TAG="v${VERSION}"

if [[ -z "${VERSION}" ]]; then
  echo "ERROR: VERSION is empty (read from package.json or env)." >&2
  exit 1
fi

# All timestamps in the archive get the commit's author timestamp so
# the tar contents are byte-identical for the same git revision.
COMMIT_TS="$(git log -1 --pretty=%ct HEAD)"
COMMIT_SHA="$(git rev-parse HEAD)"
SHORT_SHA="$(git rev-parse --short=12 HEAD)"

echo "▸ clawsed-relay release ${TAG}"
echo "  commit:    ${COMMIT_SHA}"
echo "  timestamp: ${COMMIT_TS} ($(date -u -d "@${COMMIT_TS}" '+%Y-%m-%dT%H:%M:%SZ'))"
echo

mkdir -p dist
rm -f "dist/clawsed-relay-${TAG}.tar.gz" "dist/SHA256SUMS" "dist/SHA256SUMS.asc"

TARBALL="dist/clawsed-relay-${TAG}.tar.gz"

# git-archive produces a deterministic tar over the tree at HEAD; we
# pipe through gzip -n to strip the embedded filename/timestamp from
# the gzip header. The SOURCE_DATE_EPOCH inside the archive is fixed
# to the commit timestamp.
echo "▸ building deterministic source tarball"
SOURCE_DATE_EPOCH=${COMMIT_TS} \
  git archive \
    --format=tar \
    --prefix="clawsed-relay-${TAG}/" \
    HEAD \
  | gzip -9 -n \
  > "${TARBALL}"

# Sanity: re-running git-archive on the same HEAD must produce the
# same bytes. We don't re-build it here, but the user can verify
# with `sha256sum -c dist/SHA256SUMS` after rebuilding.
echo "  ▸ wrote ${TARBALL}"
echo "    size:  $(stat -c%s "${TARBALL}" 2>/dev/null || wc -c < "${TARBALL}") bytes"
echo

echo "▸ computing SHA256SUMS"
# Every path is written REPO-ROOT-RELATIVE (dist/… , src/… , test/…)
# in one sha256sum call, so a verifier runs a single
# `sha256sum -c SHA256SUMS` from the repo root and it checks the
# tarball AND every source/test file at once — no per-directory `cd`,
# no path-stripping sed (the old `sed "s| dist/| |"` never matched
# sha256sum's binary-mode `*` separator anyway). LC_ALL=C fixes the
# glob sort order so the file list is byte-stable across locales.
LC_ALL=C sha256sum \
  "${TARBALL}" \
  src/*.js \
  test/*.js \
  test/fixtures/*.json \
  > dist/SHA256SUMS
echo "  ▸ wrote dist/SHA256SUMS"
echo

# GPG signing path — only when the operator exports their key id.
# The release workflow uses cosign keyless instead (no key material
# on disk), so this path is for human-driven local releases.
if [[ -n "${GPG_KEY_ID:-}" ]]; then
  echo "▸ signing SHA256SUMS with GPG key ${GPG_KEY_ID}"
  gpg --batch --yes \
      --local-user "${GPG_KEY_ID}" \
      --detach-sign --armor \
      --output dist/SHA256SUMS.asc \
      dist/SHA256SUMS
  echo "  ▸ wrote dist/SHA256SUMS.asc"
else
  echo "(skipping GPG signature — set GPG_KEY_ID to enable)"
fi

echo
echo "▸ release artifacts ready:"
ls -la dist/
echo
echo "Next steps:"
echo "  1) Tag the commit:  git tag ${TAG} && git push origin ${TAG}"
echo "  2) Verify locally:  cd dist && sha256sum -c SHA256SUMS"
echo "  3) The CI workflow at .github/workflows/release.yml will"
echo "     publish the container image to GHCR + sign with cosign"
echo "     keyless + emit SLSA provenance on tag push."
