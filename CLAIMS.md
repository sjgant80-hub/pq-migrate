# Claims — written and sealed before any sealed run

Three claims, each with its bar and its control, taken from the build specification and not moved after a run. A claim
that fails stays on the page, failed. The seal (`SEAL.json`) freezes every file that can change a result; it is pushed
before the run that uses it, and a run records the seal's own hash.

## P1 — it finds the locks, P-256 certificate chains among them, better than the audit does

**Claim (as specified):** finds planted P-256 chains + RSA/ECC uses across a blind corpus, above the audit's current
recall. **Control:** GREEN primitives (SHA-256, AES-256) not flagged.

**Bar:**
1. cert-scan finds at least **85%** of the planted uses (at least 118 of the 138 in the committed corpus);
2. it finds **more** than the audit as it stands finds on the same corpus, by the same rule (level is not above);
3. every planted certificate it finds gets the right verdict: a certificate authority holding a P-256 key (the one Chrome's
   rule is about) is not called a site certificate, and the reverse;
4. **not one** line the corpus marks as safe (SHA-256, SHA-384, AES-256, ChaCha20, HKDF, ML-KEM, ML-DSA, hybrid TLS groups,
   file names, prose about a primitive) is flagged by cert-scan.

**The blind corpus.** A seeded generator makes it (about 170 files in about 25 made-up repositories, every planted use at a
known line, every safe line marked). It was written by a helper that never saw cert-scan or the audit. Before any scan, the
SHA-256 of the corpus tree, of its labels, of the generator's own files and of the seed were committed
(`data/blind-commit.json`, commit `0889de4`); no file of the corpus had been read by the builder. The run reveals the seed
and the generator, makes the corpus again, and refuses to scan unless all four hashes still match.

**The one scoring rule, for both scanners.**
- A planted *certificate* counts as found only when the scanner names its family exactly: `p256-ca-cert`, `p256-leaf-cert`,
  `rsa-cert` or `ecc-cert`. A finding must be in the same file within 2 lines.
- Any other planted use counts as found when the scanner names the same class at that place: elliptic curve (P-256 or any
  other curve), RSA, or legacy (MD5, SHA-1, DES, 3DES, RC4, old TLS).
- The audit's own primitive names are put into those families by a fixed table (`AUDIT_FAMILY` in `src/run.mjs`). What the
  audit calls a classical certificate (`x509-classic`) is not a P-256 chain: it does not read which key the certificate holds.
  So that this does not understate the audit, its *location-only* count (any finding at the place) is reported beside it.
- A *false positive* is any finding on the exact line of a marked-safe line. Findings elsewhere that no label explains are
  counted and reported, not scored.
- **The audit** is the committed state of `quantum-exposure` at commit `ae38abc`, vendored byte for byte
  (`vendor/organs/quantum-exposure`). Its later, uncommitted round-4 work is not used.

**Disclosures.** The corpus is AI-made, so its labels are AI-made (by construction: the generator plants a use and writes
its label together). The helper's report to the builder, which was meant to hold counts only, also named some template
detail: that Kubernetes `tls.crt` secrets are labelled by key type and not by certificate family, that the spellings used
include `prime256v1`, `secp256r1`, `P-256`, `P256`, `nistp256`, `ES256`, `RS256`, `ssh-rsa`, `RSA_PKCS1`,
`OPENSSL_KEYTYPE_RSA` and a Caddy `rsa2048` / `p256` form, and that two context lines (a Terraform `algorithm = "ECDSA"`
and a Kotlin `getInstance("EC")`) sit beside planted lines. cert-scan's rules had been written and its tests passing before
that report arrived, and none was changed after it.

## M1 ⚑ — it opens a tested migration pull request, and holds back one that breaks the tests

**Claim (as specified):** opens a PR that builds, passes the repo's tests, and swaps the primitive. **Control:** a
migration that breaks tests is held back, never opened. ⚑ writes to repos; a human merges.

**Bar:** on the repositories Simon names, each pull request opened has the repository's own tests green **before and
after**, has swapped the primitive (the old setting is gone from every file changed), and is **not merged** by the tool (it
has no way to merge). Control: a migration that breaks the repository's tests is held back, never opened, and the working
tree is put back exactly.

**Status: sealed and pushed. The run on real repositories WAITS for Simon's seal.** `scripts/run.mjs m1` refuses to run
without `data/m1-grant.json`: his own words and the repositories he names, for this exact seal. Until then M1 has been built
and tested only on made-up repositories in a temporary folder (a "rehearsal", reported as such and never counted as the
claim's run): no pull request was opened and nothing was pushed to any real repository.

## V1 — it tells a correct migration from a subtly wrong one

**Claim (as specified):** a correct migration verifies; a subtly-wrong one (still falls back to P-256) is caught.

**Bar:** 3 correct migrations (two Node TLS servers, one application using the layer's key establishment) each verify:
a hybrid handshake succeeds, the repository's tests pass, and no silent fallback. 4 subtly wrong ones are each caught **by
the check named here, before the run**: `groups-keep-p256` and `groups-keep-p256-hidden` (hybrid first, P-256 still listed;
the second builds the name in pieces so no text search finds it) by `tls-no-fallback`; `pq-half-dropped` (the layer computes
the post-quantum half and leaves it out of the key) by `kem-needs-pq`; `fails-open` (the layer carries on with X25519 alone
when the post-quantum key is broken) by `kem-fails-closed`. **Control:** the unmigrated repository (P-256 still in use) fails.

The checks are measured on real handshakes (Node's own OpenSSL, loopback, an Ed25519 test certificate made at run time),
not read from text. V1 runs on made-up repositories only.

## What is not claimed

- The Chrome rule is about P-256 keys in **certificate authority** certificates in a chain. cert-scan finds them; **no
  pull request can fix one**: only the CA can issue a replacement. M1 says so in the pull request and changes nothing for it.
- M1 migrates key agreement (TLS groups, through the agility layer). It does not migrate signatures or certificates, and
  its recipes cover Node `tls`/`https` options and nginx, HAProxy and Apache curve settings. Everything else is listed for a
  person.
- The hybrid kit named in the brief (`test/pq-hybrid.test.mjs`, `scripts/vendor-noble.mjs`) is **not in house-standard**: it
  was never committed. The layer here is built on Node's own ML-KEM-768 and X25519, in the manner of the X-Wing proposal and
  not interoperable with it.
- No price is quoted anywhere in this repository.
