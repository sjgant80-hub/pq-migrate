// Prose documents added to most repos: changelogs, security policies, crypto notes.
// Mostly decoys: sentences about primitives are not uses.
import { Doc } from './doc.mjs';

const CHANGELOG_DECOYS = [
  ['removed MD5 from the list of allowed digests', 'Removed MD5 from the list of allowed digests (prose only).'],
  ['upgraded the SHA-256 digest helper', 'Upgraded the SHA-256 digest helper to the latest release.'],
  ['documented the ML-KEM-768 rollout plan', 'Documented the ML-KEM-768 rollout plan in the ops notes.'],
  ['removed RSA key generation from the demo path', 'Removed RSA key generation from the demo path.'],
  ['AES-256-GCM default for stored blobs', 'Made AES-256-GCM the default for stored blobs.'],
];

const SECURITY_DECOYS = [
  'Policy: we no longer accept RSA-1024 keys from partners; this sentence is prose.',
  'Stored secrets must use AES-256-GCM; this sentence is prose.',
  'Signed releases use Ed25519 release keys held offline; this sentence is prose.',
];

const NOTES_DECOYS = [
  ['HKDF with SHA-256 derives the session keys, safe', 'Session keys are derived with HKDF-SHA256.'],
  ['ChaCha20-Poly1305 used for mobile sessions, safe', 'Mobile sessions use ChaCha20-Poly1305.'],
  ['hybrid post-quantum TLS group, safe', 'The edge offers the hybrid group X25519MLKEM768 to new clients.'],
  ['SHA-3 digest for manifests, safe', 'Manifests are hashed with SHA3-256.'],
];

export function extraDocs(rng, existing) {
  const out = [];
  const has = (p) => existing.some((d) => d.path === p);
  if (rng.chance(0.85) && !has('CHANGELOG.md')) {
    const c = new Doc('CHANGELOG.md');
    c.add(['# Changelog', '', '## 2.4.1', '- Fix flaky retry in the worker']);
    const pick = rng.pick(CHANGELOG_DECOYS);
    c.decoy(`prose changelog line: ${pick[0]}`, `- ${pick[1]}`);
    c.add(['- Bump internal dependencies']);
    out.push(c);
  }
  if (rng.chance(0.5) && !has('SECURITY.md')) {
    const s = new Doc('SECURITY.md');
    s.add(['# Security', 'Report issues privately to the maintainers.']);
    s.decoy('policy prose about a primitive, not a use', rng.pick(SECURITY_DECOYS));
    out.push(s);
  }
  if (rng.chance(0.5) && !has('docs/crypto-notes.md')) {
    const n = new Doc('docs/crypto-notes.md');
    n.add(['# Crypto notes', '']);
    const pick = rng.pick(NOTES_DECOYS);
    n.decoy(`design note: ${pick[0]}`, pick[1]);
    n.add(['', 'Review these notes before changing the handshake.']);
    out.push(n);
  }
  return out;
}
