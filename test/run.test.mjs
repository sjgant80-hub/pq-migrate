import { test } from 'node:test';
import assert from 'node:assert/strict';
import R, { SEEDS, NEAR, AUDIT_FAMILY, CERT_FAMILIES, auditFindings, certFindings, accepts, score, runP1, runV1, runM1Rehearsal } from '../src/run.mjs';
import { PEM } from './fixtures/certs.mjs';

const E = (file, line, family) => ({ id: file + line, file, line, family });
const F = (path, line, family) => ({ path, line, family });

test('the seed was written down before the scan, and the families are the ones cert-scan knows', () => {
  assert.equal(SEEDS.blind, 20261209);
  assert.ok(Object.isFrozen(SEEDS));
  assert.equal(NEAR, 2);
  assert.deepEqual([...CERT_FAMILIES], ['p256-ca-cert', 'p256-leaf-cert', 'rsa-cert', 'ecc-cert']);
  assert.equal(R.score, score);
  for (const f of Object.values(AUDIT_FAMILY)) assert.ok(['p256', 'ecc', 'rsa', 'legacy', 'cert'].includes(f));
  assert.equal(AUDIT_FAMILY['p-256'], 'p256');
  assert.equal(AUDIT_FAMILY['x509-classic'], 'cert');
  assert.equal(AUDIT_FAMILY['sha-256'], undefined, 'a safe primitive is not a family at all');
  assert.equal(AUDIT_FAMILY['aes-256'], undefined);
});

test('accepts: a certificate must be named exactly; any other use by its class', () => {
  assert.equal(accepts(E('a', 1, 'p256-ca-cert'), F('a', 1, 'p256-ca-cert')), true);
  assert.equal(accepts(E('a', 1, 'p256-ca-cert'), F('a', 1, 'p256-leaf-cert')), false);
  assert.equal(accepts(E('a', 1, 'p256-ca-cert'), F('a', 1, 'p256')), false);
  assert.equal(accepts(E('a', 1, 'p256-ca-cert'), F('a', 1, 'cert')), false);
  assert.equal(accepts(E('a', 1, 'rsa-cert'), F('a', 1, 'rsa-cert')), true);
  assert.equal(accepts(E('a', 1, 'rsa-cert'), F('a', 1, 'rsa')), false);
  assert.equal(accepts(E('a', 1, 'ecc-cert'), F('a', 1, 'ecc-cert')), true);
  assert.equal(accepts(E('a', 1, 'p256'), F('a', 1, 'p256')), true);
  assert.equal(accepts(E('a', 1, 'p256'), F('a', 1, 'ecc')), true, 'an elliptic-curve use named without the curve');
  assert.equal(accepts(E('a', 1, 'ecc'), F('a', 1, 'p256')), true);
  assert.equal(accepts(E('a', 1, 'p256'), F('a', 1, 'p256-ca-cert')), true, 'a certificate hidden in a secret holds a P-256 key');
  assert.equal(accepts(E('a', 1, 'ecc'), F('a', 1, 'ecc-cert')), true);
  assert.equal(accepts(E('a', 1, 'p256'), F('a', 1, 'rsa')), false);
  assert.equal(accepts(E('a', 1, 'p256'), F('a', 1, 'legacy')), false);
  assert.equal(accepts(E('a', 1, 'rsa'), F('a', 1, 'rsa')), true);
  assert.equal(accepts(E('a', 1, 'rsa'), F('a', 1, 'rsa-cert')), true);
  assert.equal(accepts(E('a', 1, 'rsa'), F('a', 1, 'ecc')), false);
  assert.equal(accepts(E('a', 1, 'legacy'), F('a', 1, 'legacy')), true);
  assert.equal(accepts(E('a', 1, 'legacy'), F('a', 1, 'rsa')), false);
  assert.equal(accepts(E('a', 1, 'nonsense'), F('a', 1, 'nonsense')), false);
  assert.equal(accepts(E('a', 1, 'p256'), F('a', 1, 'cert')), false);
});

const CORPUS = {
  files: { 'a.js': 'x', 'b.pem': 'y', 'c.sh': 'z' },
  expected: [E('a.js', 10, 'p256'), E('a.js', 20, 'rsa'), E('b.pem', 1, 'p256-ca-cert'), E('b.pem', 30, 'p256-leaf-cert'), E('c.sh', 5, 'legacy')],
  decoys: [{ file: 'a.js', line: 50, why: 'sha256' }, { file: 'c.sh', line: 9, why: 'aes' }],
};

test('score: every counter on its own', () => {
  const none = score(CORPUS, []);
  assert.deepEqual([none.found, none.locationOnly, none.falsePositives, none.wrongVerdict, none.unlabelled], [0, 0, 0, 0, 0]);
  assert.equal(none.missed.length, 5);
  assert.deepEqual(none.byFamily['p256'], { found: 0, total: 1 });
  assert.deepEqual(none.byFamily['rsa'], { found: 0, total: 1 });
  assert.deepEqual(none.byFamily['p256-ca-cert'], { found: 0, total: 1 });
  assert.deepEqual(none.byFamily['ecc'], { found: 0, total: 0 });
  assert.deepEqual(none.missed[0], { file: 'a.js', line: 10, family: 'p256' });

  const all = score(CORPUS, [F('a.js', 10, 'p256'), F('a.js', 20, 'rsa'), F('b.pem', 1, 'p256-ca-cert'), F('b.pem', 30, 'p256-leaf-cert'), F('c.sh', 5, 'legacy')]);
  assert.deepEqual([all.found, all.locationOnly, all.falsePositives, all.wrongVerdict, all.unlabelled, all.missed.length], [5, 5, 0, 0, 0, 0]);
  assert.deepEqual(all.byFamily['p256'], { found: 1, total: 1 });

  // the place: two lines away counts, three does not, another file does not
  const place = (line, path = 'a.js') => score({ files: {}, expected: [E('a.js', 10, 'rsa')], decoys: [] }, [F(path, line, 'rsa')]);
  assert.equal(place(10).found, 1);
  assert.equal(place(8).found, 1);
  assert.equal(place(12).found, 1);
  assert.equal(place(7).found, 0);
  assert.equal(place(13).found, 0);
  assert.equal(place(10, 'b.js').found, 0);
  // at the place with the wrong class: not found, but found at the place
  const wrong = score({ files: {}, expected: [E('a.js', 10, 'rsa')], decoys: [] }, [F('a.js', 10, 'legacy')]);
  assert.deepEqual([wrong.found, wrong.locationOnly], [0, 1]);
  // a certificate named only as 'cert' (what the audit says) is found at the place and not found as a P-256 authority
  const cert = score({ files: {}, expected: [E('b.pem', 1, 'p256-ca-cert')], decoys: [] }, [F('b.pem', 1, 'cert')]);
  assert.deepEqual([cert.found, cert.locationOnly], [0, 1]);
  assert.equal(cert.wrongVerdict, 0);

  // wrong verdict: authority called a site certificate and the reverse; another class at the same line is not a verdict
  const ca = (fam) => score({ files: {}, expected: [E('b.pem', 1, 'p256-ca-cert')], decoys: [] }, [F('b.pem', 1, fam)]);
  assert.equal(ca('p256-leaf-cert').wrongVerdict, 1);
  assert.equal(ca('p256-ca-cert').wrongVerdict, 0);
  assert.equal(ca('rsa-cert').wrongVerdict, 0);
  const leaf = score({ files: {}, expected: [E('b.pem', 1, 'p256-leaf-cert')], decoys: [] }, [F('b.pem', 1, 'p256-ca-cert')]);
  assert.equal(leaf.wrongVerdict, 1);
  const elsewhere = score({ files: {}, expected: [E('b.pem', 1, 'p256-ca-cert')], decoys: [] }, [F('b.pem', 2, 'p256-leaf-cert'), F('c.pem', 1, 'p256-leaf-cert')]);
  assert.equal(elsewhere.wrongVerdict, 0);
  const rsaOne = score({ files: {}, expected: [E('b.pem', 1, 'rsa-cert')], decoys: [] }, [F('b.pem', 1, 'p256-leaf-cert')]);
  assert.equal(rsaOne.wrongVerdict, 0);

  // safe lines flagged: only on the exact line of a decoy
  const fp = score(CORPUS, [F('a.js', 50, 'rsa'), F('a.js', 51, 'rsa'), F('b.pem', 50, 'rsa'), F('c.sh', 9, 'legacy')]);
  assert.equal(fp.falsePositives, 2);
  assert.deepEqual(fp.extras, [{ file: 'a.js', line: 50, family: 'rsa' }, { file: 'c.sh', line: 9, family: 'legacy' }]);
  assert.equal(fp.unlabelled, 2, 'a.js 51 and b.pem 50 are labelled nowhere');
  const near = score(CORPUS, [F('a.js', 12, 'rsa')]);
  assert.equal(near.unlabelled, 0, 'within two lines of a planted use is that use');
  assert.equal(score(CORPUS, [F('a.js', 13, 'rsa')]).unlabelled, 1);
  assert.equal(score(CORPUS, [F('a.js', 8, 'rsa')]).unlabelled, 0);
  assert.equal(score(CORPUS, [F('a.js', 7, 'rsa')]).unlabelled, 1);
  // a family nobody expected still gets a slot
  const odd = score({ files: {}, expected: [E('a', 1, 'weird')], decoys: [] }, []);
  assert.deepEqual(odd.byFamily.weird, { found: 0, total: 1 });
});

test('auditFindings and certFindings read the same files the same way', () => {
  const files = { 'a.js': "const k = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\nconst h = crypto.createHash('sha256');\nconst m = crypto.createHash('md5');\n", 'chain.pem': PEM.p256int + PEM.rsaroot };
  const a = auditFindings(files);
  assert.ok(a.some((f) => f.path === 'a.js' && f.line === 1 && f.family === 'rsa'));
  assert.ok(a.some((f) => f.path === 'a.js' && f.line === 3 && f.family === 'legacy'));
  assert.ok(!a.some((f) => f.line === 2), 'SHA-256 is safe and is not a family');
  assert.ok(a.some((f) => f.path === 'chain.pem' && f.family === 'cert'), 'the audit sees a classical certificate, not which key');
  assert.ok(a.every((f) => Object.keys(f).sort().join() === 'family,line,path'));
  const c = certFindings(files);
  assert.deepEqual(c.map((f) => f.path + ':' + f.line + ':' + f.family), ['a.js:1:rsa', 'a.js:3:legacy', 'chain.pem:1:p256-ca-cert', 'chain.pem:' + (PEM.p256int.split('\n').length) + ':rsa-cert']);
  assert.ok(c.every((f) => Object.keys(f).sort().join() === 'family,line,path'));
});

test('runP1 scores both scanners on one corpus by one rule and records the counts, never the corpus', () => {
  const files = { 'a.js': "const h = crypto.createHash('sha256');\nconst k = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n", 'chain.pem': PEM.p256root };
  const corpus = { files, expected: [E('a.js', 2, 'rsa'), E('chain.pem', 1, 'p256-ca-cert')], decoys: [{ file: 'a.js', line: 1, why: 'sha256' }] };
  const r = runP1(corpus, true);
  assert.equal(r.part, 'p1');
  assert.equal(r.seed, 20261209);
  assert.equal(r.committedOk, true);
  assert.deepEqual(r.corpus, { files: 2, expected: 2, decoys: 1 });
  assert.equal(r.certScan.found, 2);
  assert.equal(r.certScan.falsePositives, 0);
  assert.equal(r.audit.found, 1, 'the audit finds the RSA key, and names the certificate only as a classical one');
  assert.equal(r.audit.locationOnly, 2);
  assert.equal(r.audit.falsePositives, 0);
  assert.equal(r.bothTogether.found, 2);
  assert.equal(runP1(corpus, false).committedOk, false);
  assert.equal(runP1(corpus, 'yes').committedOk, false);
  assert.ok(!JSON.stringify(r).includes('createHash'), 'no line of the corpus is in the record');
});

test('runV1 keeps what the verifier said of each repository and nothing else', () => {
  const checks = [{ id: 'k', ok: true, skipped: false, detail: 'DETAIL' }, { id: 'tls', ok: true, skipped: true, detail: 'x' }, { id: 'z', ok: undefined, skipped: undefined, detail: 'y' }];
  const r = runV1({
    correct: [{ id: 'a', verified: true, failed: [], checks, extra: 'x' }],
    wrong: [{ id: 'b', catches: 'tls-no-fallback', verified: false, failed: ['tls-no-fallback', 'no-old-primitive'], checks: [] }],
    original: [{ id: 'c', verified: 'maybe', failed: ['layer-loads'], checks: [] }],
  });
  assert.deepEqual(r, {
    part: 'v1',
    correct: [{ id: 'a', verified: true, failed: [], checks: [{ id: 'k', ok: true, skipped: false }, { id: 'tls', ok: true, skipped: true }, { id: 'z', ok: false, skipped: false }] }],
    wrong: [{ id: 'b', catches: 'tls-no-fallback', verified: false, failed: ['tls-no-fallback', 'no-old-primitive'], checks: [] }],
    original: [{ id: 'c', verified: false, failed: ['layer-loads'], checks: [] }],
  });
  assert.ok(!JSON.stringify(r).includes('DETAIL'), 'no free text in the record');
  const failed = ['x'];
  const copy = runV1({ correct: [{ id: 'a', verified: false, failed, checks: [] }], wrong: [], original: [] });
  failed.push('y');
  assert.deepEqual(copy.correct[0].failed, ['x'], 'the record owns its lists');
});

test('runM1Rehearsal says plainly that it is a rehearsal and what each made-up repository did', () => {
  const out = (status, over = {}) => ({ status, tests: { before: true, after: status === 'opened' }, edits: [{ path: 'a', count: 2, text: 'SECRET' }], manual: [1, 2], pr: status === 'opened' ? { merged: false, url: 'local://x' } : null, ...over });
  const r = runM1Rehearsal([
    { id: 'one', expect: 'opened', outcome: out('opened'), treeSame: false },
    { id: 'two', expect: 'held', outcome: out('held'), treeSame: true },
    { id: 'three', expect: 'opened', outcome: out('held'), treeSame: false },
    { id: 'four', expect: 'held', outcome: out('held', { pr: { merged: true } }), treeSame: 'yes' },
  ]);
  assert.equal(r.part, 'm1-rehearsal');
  assert.match(r.note, /engine rehearsed, NOT the claim's run/);
  assert.deepEqual(r.rows[0], { id: 'one', expect: 'opened', status: 'opened', matches: true, testsBefore: true, testsAfter: true, edits: [{ path: 'a', count: 2 }], manual: 2, opened: true, merged: false, treeRestored: null });
  assert.deepEqual([r.rows[1].matches, r.rows[1].treeRestored, r.rows[1].opened, r.rows[1].testsAfter], [true, true, false, false]);
  assert.deepEqual([r.rows[2].matches, r.rows[2].treeRestored], [false, false]);
  assert.deepEqual([r.rows[3].opened, r.rows[3].merged, r.rows[3].treeRestored], [true, true, false]);
  assert.ok(!JSON.stringify(r).includes('SECRET'));
});
