import { test } from 'node:test';
import assert from 'node:assert/strict';
import V, { CHECKS, verify } from '../src/migrate-verify.mjs';

const GOOD_KEM = { roundtrip: true, secretLength: 32, pq: 'changed', classical: 'changed', brokenPq: 'threw', error: null };
const GOOD_TLS = { hybrid: { ok: true, group: null, error: null }, oldOnly: { ok: false, group: null, error: 'ERR_SSL' }, newOnly: { ok: true, group: 'X25519', error: null }, error: null };
const hands = (o = {}) => ({
  files: async () => o.files || { 'server.mjs': 'const x = 1;\n', 'pq-agility/index.mjs': "createECDH('prime256v1')", 'test/a.test.mjs': "'prime256v1'" },
  probe: async () => (o.probeThrows ? Promise.reject(new Error('probe died')) : o.probe || { layer: true, kem: GOOD_KEM, tls: GOOD_TLS }),
  test: async () => o.test || { ok: true },
});
const run = (o) => verify('repo', hands(o));
const failed = async (o) => (await run(o)).failed;

test('the checks are named and explained', () => {
  assert.deepEqual(Object.keys(CHECKS), ['no-old-primitive', 'layer-loads', 'kem-roundtrip', 'kem-needs-pq', 'kem-needs-classical', 'kem-fails-closed', 'tls-hybrid', 'tls-no-fallback', 'repo-tests']);
  assert.ok(Object.values(CHECKS).every((t) => t.length > 20));
  assert.equal(V.verify, verify);
});

test('a correct migration verifies, and says what was measured', async () => {
  const v = await run({});
  assert.equal(v.verified, true);
  assert.deepEqual(v.failed, []);
  assert.deepEqual(v.checks.map((c) => c.id), ['no-old-primitive', 'layer-loads', 'kem-roundtrip', 'kem-needs-pq', 'kem-needs-classical', 'kem-fails-closed', 'tls-hybrid', 'tls-no-fallback', 'repo-tests']);
  assert.ok(v.checks.every((c) => c.ok === true && c.skipped === false && typeof c.detail === 'string'));
  assert.deepEqual(v.covered, ['kem-roundtrip', 'kem-needs-pq', 'kem-needs-classical', 'kem-fails-closed', 'tls-hybrid', 'tls-no-fallback']);
  assert.match(v.checks[0].detail, /no P-256/);
  assert.match(v.checks[6].detail, /hybrid group/);
  assert.match(v.checks[7].detail, /refused/);
});

test('the text search ignores tests and the layer, and names the places it finds', async () => {
  assert.deepEqual(await failed({ files: { 'a/server.mjs': "x({ ecdhCurve: 'prime256v1' })", 'pq-agility/x.mjs': 'prime256v1', 'test/t.mjs': 'prime256v1', 'tests/t.mjs': 'prime256v1', '__tests__/t.mjs': 'prime256v1', 'a.test.mjs': 'prime256v1', 'b.spec.js': 'prime256v1', 'note.md': 'prime256v1 is gone' } }), ['no-old-primitive']);
  const v = await run({ files: { 'a/server.mjs': "x({ ecdhCurve: 'prime256v1' })\ny('P-256')", 'b.mjs': 'ES256' } });
  assert.match(v.checks[0].detail, /3 places still name P-256 \(a\/server.mjs:1, a\/server.mjs:2, b.mjs:1\)/);
  assert.match((await run({ files: { 'a.mjs': 'prime256v1' } })).checks[0].detail, /1 place still name P-256 \(a.mjs:1\)/);
  assert.equal((await failed({ files: { 'a.mjs': 'RSA and secp384r1 and sha1' } })).length, 0, 'only P-256 key agreement counts here');
  assert.deepEqual(await failed({ files: { 'a.mjs': 5, 'b.mjs': 'ok' } }), []);
  assert.deepEqual(await failed({ files: { 'Test/x.mjs': 'prime256v1' } }), ['no-old-primitive'], 'a folder is a test folder only in lower case');
});

test('a file counts as a test by its folder or by its name, and either is enough', async () => {
  for (const p of ['test/t.mjs', 'tests/t.mjs', '__tests__/t.mjs', 'a/test/t.mjs', 'a.test.mjs', 'b.spec.js', 'x/y.test.ts', 'x/y.spec.mjs']) assert.deepEqual(await failed({ files: { [p]: "x({ ecdhCurve: 'prime256v1' })" } }), [], p);
  for (const p of ['atest/t.mjs', 'test.mjs', 'contest/t.mjs', 'a.testing.mjs', 'a.test', 'tests.mjs']) assert.deepEqual(await failed({ files: { [p]: "x({ ecdhCurve: 'prime256v1' })" } }), ['no-old-primitive'], p);
});

test('a repository with no layer fails, and is told so', async () => {
  const v = await run({ probe: { layer: false, kem: null, tls: null } });
  assert.equal(v.verified, false);
  assert.deepEqual(v.failed, ['layer-loads']);
  assert.match(v.checks[1].detail, /no agility layer/);
  assert.equal(v.checks.length, 5);
  assert.deepEqual(v.covered, []);
});

test('each measurement of the layer decides its own check', async () => {
  const kem = (o) => ({ layer: true, kem: { ...GOOD_KEM, ...o }, tls: null });
  assert.deepEqual(await failed({ probe: kem({ roundtrip: false }) }), ['kem-roundtrip']);
  assert.deepEqual(await failed({ probe: kem({ secretLength: 16 }) }), ['kem-roundtrip']);
  assert.deepEqual(await failed({ probe: kem({ secretLength: 33 }) }), ['kem-roundtrip']);
  assert.deepEqual(await failed({ probe: kem({ pq: 'same' }) }), ['kem-needs-pq']);
  assert.deepEqual(await failed({ probe: kem({ pq: 'threw' }) }), []);
  assert.deepEqual(await failed({ probe: kem({ pq: null }) }), ['kem-needs-pq']);
  assert.deepEqual(await failed({ probe: kem({ classical: 'same' }) }), ['kem-needs-classical']);
  assert.deepEqual(await failed({ probe: kem({ classical: 'threw' }) }), []);
  assert.deepEqual(await failed({ probe: kem({ brokenPq: 'accepted' }) }), ['kem-fails-closed']);
  assert.deepEqual(await failed({ probe: kem({ brokenPq: null }) }), ['kem-fails-closed']);
  const bad = await run({ probe: kem({ error: 'the layer failed to load', roundtrip: false, secretLength: 0, pq: null, classical: null, brokenPq: null }) });
  assert.deepEqual(bad.failed, ['layer-loads', 'kem-roundtrip', 'kem-needs-pq', 'kem-needs-classical', 'kem-fails-closed']);
  assert.match(bad.checks[1].detail, /the layer failed: the layer failed to load/);
  assert.deepEqual((await run({ probe: { layer: true, kem: {}, tls: null } })).failed.includes('layer-loads'), true);
  assert.equal((await run({ probe: { layer: true, kem: null, tls: null } })).failed.includes('layer-loads'), true);
  assert.match((await run({ probe: kem({ pq: 'same' }) })).checks[3].detail, /not hybrid/);
  assert.match((await run({ probe: kem({ classical: 'same' }) })).checks[4].detail, /classical half did/);
  assert.match((await run({ probe: kem({ brokenPq: 'accepted' }) })).checks[5].detail, /falls back to one primitive/);
  assert.match((await run({ probe: kem({ roundtrip: false }) })).checks[2].detail, /do not agree/);
  assert.match((await run({})).checks[2].detail, /both sides agree, 32 bytes/);
});

test('the handshake measurements decide the two TLS checks', async () => {
  const t = (o) => ({ layer: true, kem: GOOD_KEM, tls: { ...GOOD_TLS, ...o } });
  assert.deepEqual(await failed({ probe: t({ hybrid: { ok: false, group: null, error: 'ECONNRESET' } }) }), ['tls-hybrid']);
  assert.match((await run({ probe: t({ hybrid: { ok: false, group: null, error: 'ECONNRESET' } }) })).checks[6].detail, /could not connect \(ECONNRESET\)/);
  assert.deepEqual(await failed({ probe: t({ hybrid: { ok: true, group: 'X25519', error: null } }) }), ['tls-hybrid']);
  assert.match((await run({ probe: t({ hybrid: { ok: true, group: 'X25519', error: null } }) })).checks[6].detail, /used X25519, not a hybrid/);
  assert.deepEqual(await failed({ probe: t({ oldOnly: { ok: true, group: 'p', error: null } }) }), ['tls-no-fallback']);
  assert.match((await run({ probe: t({ oldOnly: { ok: true, group: 'p', error: null } }) })).checks[7].detail, /still connected: the old primitive is still accepted/);
  assert.deepEqual(await failed({ probe: t({ oldOnly: { ok: undefined } }) }), ['tls-no-fallback']);
  assert.deepEqual(await failed({ probe: t({ hybrid: { ok: true, group: undefined, error: null } }) }), ['tls-hybrid']);
  const e = await run({ probe: t({ error: 'the repository\'s server did not start: nope' }) });
  assert.deepEqual(e.failed, ['tls-hybrid', 'tls-no-fallback']);
  assert.match(e.checks[6].detail, /did not start: nope/);
  const none = await run({ probe: { layer: true, kem: GOOD_KEM, tls: null } });
  assert.equal(none.verified, true);
  assert.deepEqual(none.checks.filter((c) => c.skipped).map((c) => c.id), ['tls-hybrid', 'tls-no-fallback']);
  assert.ok(none.checks.filter((c) => c.skipped).every((c) => c.ok === true && /not measured/.test(c.detail)));
  assert.deepEqual(none.covered, ['kem-roundtrip', 'kem-needs-pq', 'kem-needs-classical', 'kem-fails-closed']);
  const undef = await run({ probe: { layer: true, kem: GOOD_KEM } });
  assert.deepEqual(undef.checks.filter((c) => c.skipped).length, 2);
});

test('a server with no layer is measured on the handshake alone and still fails for the missing layer', async () => {
  const v = await run({ probe: { layer: false, kem: null, tls: GOOD_TLS } });
  assert.equal(v.verified, false);
  assert.deepEqual(v.failed, ['layer-loads']);
  assert.deepEqual(v.covered, ['tls-hybrid', 'tls-no-fallback']);
});

test('the repository\'s own tests are part of the verdict', async () => {
  const v = await run({ test: { ok: false } });
  assert.deepEqual(v.failed, ['repo-tests']);
  assert.equal(v.verified, false);
  assert.match(v.checks.at(-1).detail, /tests fail/);
  assert.deepEqual(await failed({ test: { ok: 'yes' } }), ['repo-tests']);
  assert.match((await run({})).checks.at(-1).detail, /tests pass/);
});

test('verify never throws: a probe that dies is one failed check with the reason', async () => {
  const v = await run({ probeThrows: true });
  assert.equal(v.verified, false);
  assert.deepEqual(v.failed, ['error']);
  assert.match(v.checks.at(-1).detail, /stopped by an error: probe died/);
  const w = await verify('r', { files: async () => { throw 'plain'; } });
  assert.deepEqual(w.failed, ['error']);
  assert.match(w.checks[0].detail, /plain/);
  assert.equal(w.verified, false);
});
