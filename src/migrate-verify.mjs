// migrate-verify.mjs — is the migration actually correct? Not "does it look migrated": does a hybrid handshake succeed, does
// the repository still pass its own tests, and is there NO silent fallback to the old primitive?
//
//   verify(repo, hands)       → { verified, checks, failed, covered }   never throws
//   CHECKS                    → the checks and what each one means
// The checks that matter are measured, not read: a client that offers ONLY the old P-256 group must be refused; the key
// the layer makes must change when either half is changed; a broken post-quantum key must be refused, not worked around.
// A text search for the old name is also run, and is NOT what the verdict rests on: it can be walked around.
//
// hands: files(repo) → { path: text }   probe(repo) → { kem: probeKem result | null, tls: probeTls result | null, layer: bool }
//        test(repo) → { ok }
import { scanFiles } from './cert-scan.mjs';

export const CHECKS = Object.freeze({
  'no-old-primitive': 'no P-256 key agreement is written in the repository\'s own code or config (a text search; it can be walked around)',
  'layer-loads': 'the agility layer loads and its suite is valid',
  'kem-roundtrip': 'both sides of the layer\'s key establishment get the same 32-byte secret',
  'kem-needs-pq': 'the secret changes when the post-quantum half is changed: it is not a single primitive in disguise',
  'kem-needs-classical': 'the secret changes when the classical half is changed',
  'kem-fails-closed': 'a broken post-quantum key is refused, not worked around with the classical half',
  'tls-hybrid': 'a client offering the hybrid group completes a handshake that is not a named classical curve',
  'tls-no-fallback': 'a client offering ONLY the old P-256 group is refused: no silent fallback',
  'repo-tests': 'the repository\'s own tests pass',
});

const isTest = (p) => /(?:^|\/)(?:tests?|__tests__)\//.test(p) || /\.(?:test|spec)\.[a-z]+$/.test(p);
const row = (id, ok, detail, skipped) => ({ id, ok: ok === true, skipped: skipped === true, detail });

/** verify(repo, hands) → the verdict and every check, in order */
export async function verify(repo, hands) {
  const checks = [];
  try {
    const files = await hands.files(repo);
    const own = Object.fromEntries(Object.entries(files).filter(([p, t]) => typeof t === 'string' && !isTest(p) && !p.startsWith('pq-agility/')));
    const old = scanFiles(own).filter((f) => f.family === 'p256');
    checks.push(row('no-old-primitive', old.length === 0, old.length === 0 ? 'no P-256 key agreement is written' : `${old.length} place${old.length === 1 ? '' : 's'} still name P-256 (${old.slice(0, 3).map((f) => f.path + ':' + f.line).join(', ')})`));
    const p = await hands.probe(repo);
    if (p.layer !== true) {
      checks.push(row('layer-loads', false, 'there is no agility layer in this repository'));
    } else {
      const k = p.kem || {};
      checks.push(row('layer-loads', k.error === null && k.error !== undefined, k.error ? 'the layer failed: ' + k.error : 'the layer loads'));
      checks.push(row('kem-roundtrip', k.roundtrip === true && k.secretLength === 32, k.roundtrip === true ? `both sides agree, ${k.secretLength} bytes` : 'the two sides do not agree'));
      checks.push(row('kem-needs-pq', k.pq === 'changed' || k.pq === 'threw', k.pq === 'same' ? 'the secret did not change when the post-quantum half did: it is not hybrid' : `the post-quantum half matters (${k.pq})`));
      checks.push(row('kem-needs-classical', k.classical === 'changed' || k.classical === 'threw', k.classical === 'same' ? 'the secret did not change when the classical half did' : `the classical half matters (${k.classical})`));
      checks.push(row('kem-fails-closed', k.brokenPq === 'threw', k.brokenPq === 'accepted' ? 'a broken post-quantum key was accepted: it falls back to one primitive' : 'a broken post-quantum key is refused'));
    }
    const t = p.tls;
    if (t === null || t === undefined) {
      checks.push(row('tls-hybrid', true, 'no TLS server entry in this repository: not measured', true), row('tls-no-fallback', true, 'no TLS server entry in this repository: not measured', true));
    } else if (t.error) {
      checks.push(row('tls-hybrid', false, t.error), row('tls-no-fallback', false, t.error));
    } else {
      checks.push(row('tls-hybrid', t.hybrid.ok === true && t.hybrid.group === null, t.hybrid.ok !== true ? 'the hybrid client could not connect (' + t.hybrid.error + ')' : t.hybrid.group === null ? 'the handshake used a hybrid group' : 'the handshake used ' + t.hybrid.group + ', not a hybrid'));
      checks.push(row('tls-no-fallback', t.oldOnly.ok === false, t.oldOnly.ok === false ? 'a P-256-only client was refused' : 'a client that offers only P-256 still connected: the old primitive is still accepted'));
    }
    const tests = await hands.test(repo);
    checks.push(row('repo-tests', tests.ok === true, tests.ok === true ? 'the repository\'s own tests pass' : 'the repository\'s own tests fail'));
  } catch (e) {
    checks.push(row('error', false, 'stopped by an error: ' + String(e && e.message ? e.message : e).slice(0, 160)));
  }
  const measured = checks.filter((c) => c.skipped !== true && c.id !== 'no-old-primitive' && c.id !== 'repo-tests' && c.id !== 'layer-loads');
  const failed = checks.filter((c) => c.ok !== true).map((c) => c.id);
  // every way to have measured nothing is already a failed check: no layer fails 'layer-loads'
  return { verified: failed.length === 0, checks, failed, covered: measured.map((c) => c.id) };
}

export default Object.freeze({ CHECKS, verify });
