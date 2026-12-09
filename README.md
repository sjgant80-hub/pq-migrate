**Live: https://sjgant80-hub.github.io/pq-migrate/**

# Automated Post-Quantum Migration

Finds legacy cryptography and P-256 certificate chains in your repositories, opens tested migration pull requests to a
hybrid post-quantum key agreement, and checks the migration did not quietly keep the old lock.

Chrome intends to stop trusting certificate authority keys that use ECDSA P-256 from **15 March 2027**
([Google's announcement, 3 Dec 2026](https://blog.google/security/keeping-https-connections-safe-in-chrome/)).

| Claim | Result |
| --- | --- |
| **P1** · finds the locks, P-256 chains among them, better than the audit | **fail, kept in red**: cert-scan found 133 of 138 (96.4%) against the audit's 80 (58.0%), every certificate verdict right, but it flagged 1 of 87 lines marked safe |
| **M1** · opens a tested migration pull request; holds back one that breaks the tests | sealed and pushed; **the run on real repositories waits for Simon's seal** |
| **V1** · tells a correct migration from a subtly wrong one | **pass**: 3 of 3 correct verified, 4 of 4 subtly wrong caught by the check named in advance, the unmigrated one refused |

Every number is a receipt on the live page. A claim is written, committed and pushed before its run (the commit is the
seal), and a failed claim stays on the page, in red. Claims, bars and controls: [CLAIMS.md](CLAIMS.md).

To run M1 on real repositories once Simon has sealed it: `node scripts/grant-m1.mjs "<his own words>" <owner/repo>=<clone folder> ...`
(writes `data/m1-grant.json` for this exact seal), then `node scripts/run.mjs m1`, commit `data/run-m1.json`, add `m1` to
`data/published.json` and rebuild the page.

```
node --test test/*.test.mjs     # the tests, the page build, the house standard, the rehearsal on made-up repositories
node scripts/make-page.mjs      # build index.html from page/ and the kernels
node scripts/seal.mjs           # freeze the kernels and the claims, before the runs
node scripts/run.mjs p1         # make a sealed run (refuses until the seal commit is on GitHub)
node tools/live-chains.mjs      # read the chains some real sites serve today and say which the Chrome rule reaches
```

<details><summary>How it is built</summary>

Built from [the house standard](https://github.com/sjgant80-hub/house-standard). The three deltas are
`src/cert-scan.mjs` (the P-256 and certificate-chain lens: it opens a certificate and says whether it is a certificate
authority), `src/migrate-pr.mjs` (the recipes, the tests-before-and-after rule, the held-back control; it has no way to
merge) and `src/migrate-verify.mjs` (measures a migrated repository: a hybrid handshake, no silent fallback). `layer/` is
the agility layer a migration leaves behind, `src/probe.mjs` the measuring instrument, `src/synth.mjs` the made-up
repositories, `src/run.mjs` the arithmetic of the runs, `src/claims.mjs` the verdicts.

Reused, byte for byte, in `vendor/organs/quantum-exposure`: the quantum audit at commit ae38abc. Every kernel is
mutation-gated with [witness](https://github.com/sjgant80-hub/witness) v0.7: every mutant killed, nothing baselined
(counts in `data/gates.json`, re-checked in CI). Needs Node 25 (ML-KEM and a hybrid TLS group in the standard library).

</details>

MIT licence, holder Simon Gant. Supplied by [AI Native Solutions](https://www.ai-nativesolutions.com). Powered by the
Konomi architecture, created by Thomas Frumkin.
