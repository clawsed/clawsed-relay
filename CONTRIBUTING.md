# Contributing to clawsed-relay

Thanks for taking the time to look. The relay is intentionally
tiny — three goals shape every change:

1. **Zero runtime deps.** Node stdlib only. A new `require()` from
   outside `node:*` is a blocking design discussion, not a PR
   comment. The supply-chain surface area is part of the security
   posture.
2. **Crypto bit-locked to the idv1 contract.** The signer (`idv1_signer.js`)
   and the HPKE seal pipeline (`hpke_seal.js`) MUST keep producing
   the exact bytes their respective fixtures specify. If the parity
   or AEAD-contract tests turn red, the change is wrong, not the
   fixture.
3. **Secrets never logged, never echoed.** Every log line must be
   reviewable for "could this leak the bearer / seed / salt / pubkey
   under any code path." The `log.js` helper exists precisely so
   this stays grep-able.

## Local development

Requirements: Node ≥ 18.

```sh
git clone <repo>
cd clawsed-relay
npm run check    # syntax-check every source + test file
npm test         # node --test, MUST be 0 fail
```

To actually run the relay against a core, you need three env vars
(see README "Environment variables"). For local crypto-only work
you don't need any of them — the test suite is hermetic.

## Pull request checklist

- [ ] `npm run check` is clean (every `node --check` returns 0)
- [ ] `npm test` is green (parity + HPKE suites + any new tests)
- [ ] No new entries in `dependencies` or `devDependencies`
- [ ] If you touched `idv1_signer.js` or `hpke_seal.js`: an entry in
      `CHANGELOG.md` under `### Security` explaining what changed
      and why the bytes are still backward-compatible
- [ ] If you added an env var: README table updated, default chosen
      such that 0.x deployments continue to work unchanged

## Reporting security issues

Don't open a public issue for a vulnerability. See
[`SECURITY.md`](./SECURITY.md) for the private reporting path.

## Code style

- Plain CommonJS (`require` / `module.exports`). No transpiler.
- `"use strict";` at the top of every source file.
- Two-space indent, semicolons on, double-quoted strings, no trailing
  commas in arg lists (the existing files set the convention — match
  them).
- One file per concern. Don't grow `relay.js` further; if a feature
  needs > ~40 LOC, extract a sibling module.
