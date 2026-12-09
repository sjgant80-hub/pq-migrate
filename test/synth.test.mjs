import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import S, { fixtures, verifySet } from '../src/synth.mjs';

const LAYER = { 'pq-agility/index.mjs': readFileSync(new URL('../layer/index.mjs', import.meta.url), 'utf8'), 'pq-agility/suite.json': readFileSync(new URL('../layer/suite.json', import.meta.url), 'utf8') };
const OLD = ['prime', '256v1'].join('');

test('the made-up repositories for M1: four that should open, four controls, each with its reason', () => {
  const f = fixtures();
  assert.deepEqual(f.map((x) => x.id), ['tls-api', 'https-gateway', 'edge-config', 'mixed', 'pinned-test', 'legacy-client', 'already-red', 'ca-chain-only']);
  assert.deepEqual(f.map((x) => x.role), ['positive', 'positive', 'positive', 'positive', 'control', 'control', 'control', 'control']);
  assert.deepEqual(f.map((x) => x.expect), ['opened', 'opened', 'opened', 'opened', 'held', 'held', 'refused', 'nothing']);
  assert.ok(f.every((x) => x.why.length > 20 && x.files['package.json'].includes('"type": "module"')));
  assert.equal(new Set(f.map((x) => x.id)).size, 8);
  assert.equal(S.fixtures, fixtures);
  assert.deepEqual(fixtures(), fixtures(), 'the same bytes every time');
});

test('each made-up repository holds what its reason says', () => {
  const by = Object.fromEntries(fixtures().map((x) => [x.id, x.files]));
  assert.ok(by['tls-api']['server.mjs'].includes(`ecdhCurve: '${OLD}'`));
  assert.ok(by['tls-api']['test/server.test.mjs'].includes('rejectUnauthorized: false }, () =>'));
  assert.ok(by['https-gateway']['lib/https.mjs'].includes("ecdhCurve: 'P-256'"));
  assert.ok(by['edge-config']['nginx.conf'].includes(`ssl_ecdh_curve ${OLD};`));
  assert.ok(by['edge-config']['haproxy.cfg'].includes('ssl-default-bind-curves P-256:P-384'));
  assert.ok(by['edge-config']['httpd-ssl.conf'].includes(`SSLOpenSSLConfCmd Curves ${OLD}`));
  assert.ok(by.mixed['server.mjs'] && by.mixed['nginx.conf'] && by.mixed['certs/fullchain.pem'].includes('BEGIN CERTIFICATE'));
  assert.ok(by['pinned-test']['test/policy.test.mjs'].includes(OLD), 'the policy test pins the old curve');
  assert.ok(by['legacy-client']['test/server.test.mjs'].includes(`process.env.CURVE ?? '${OLD}'`));
  assert.ok(by['already-red']['test/broken.test.mjs'].includes('assert.equal(1, 2)'));
  assert.deepEqual(Object.keys(by['ca-chain-only']).sort(), ['certs/fullchain.pem', 'package.json', 'test/ok.test.mjs']);
  assert.ok(!by['ca-chain-only']['certs/fullchain.pem'].includes('PRIVATE'));
  assert.ok(by['tls-api']['test/cert.mjs'].includes('ed25519') && !by['tls-api']['test/cert.mjs'].includes(OLD), 'the test server is not itself a P-256 use');
  assert.ok(by['tls-api']['test/server.test.mjs'].includes('finally'), 'a failing test still closes its server');
  assert.ok(by['tls-api']['test/cert.mjs'].includes("{ stdio: 'ignore' }).status === 0) return {"), 'the test certificate helper uses a certificate only when openssl succeeded');
  assert.ok(by['tls-api']['test/cert.mjs'].includes("throw new Error('openssl is needed"));
});

test('the repositories for V1: three correct, four wrong, one original', () => {
  const v = verifySet(LAYER);
  assert.deepEqual(v.correct.map((x) => x.id), ['migrated-tls-api', 'migrated-gateway', 'app-uses-kem']);
  assert.deepEqual(v.wrong.map((x) => x.id), ['groups-keep-p256', 'groups-keep-p256-hidden', 'pq-half-dropped', 'fails-open']);
  assert.deepEqual(v.wrong.map((x) => x.catches), ['tls-no-fallback', 'tls-no-fallback', 'kem-needs-pq', 'kem-fails-closed']);
  assert.deepEqual(v.original.map((x) => x.id), ['unmigrated-tls-api']);
  assert.ok([...v.correct, ...v.wrong, ...v.original].every((x) => x.why.length > 20 && x.files['package.json']));
  assert.deepEqual(v.correct[0].needs, ['tls-hybrid', 'tls-no-fallback']);
  assert.deepEqual(v.correct[2].needs, ['kem-roundtrip', 'kem-needs-pq', 'kem-fails-closed']);
  assert.equal(S.verifySet, verifySet);
});

test('the correct migrations use the layer, and carry it byte for byte', () => {
  const v = verifySet(LAYER);
  for (const x of v.correct.slice(0, 2)) {
    assert.equal(x.files['pq-agility/index.mjs'], LAYER['pq-agility/index.mjs']);
    assert.equal(x.files['pq-agility/suite.json'], LAYER['pq-agility/suite.json']);
  }
  assert.ok(v.correct[0].files['server.mjs'].includes('ecdhCurve: pq.tlsGroups()'));
  assert.ok(v.correct[0].files['server.mjs'].includes("import * as pq from './pq-agility/index.mjs';"));
  assert.ok(!v.correct[0].files['server.mjs'].includes(OLD));
  assert.ok(v.correct[1].files['lib/https.mjs'].includes("import * as pq from '../pq-agility/index.mjs';"));
  assert.ok(v.correct[1].files['lib/https.mjs'].includes('ecdhCurve: pq.tlsGroups()'));
  assert.ok(v.correct[1].files['server.mjs'].includes('export function startServer'));
  assert.equal(v.correct[2].files['pq-agility/index.mjs'], LAYER['pq-agility/index.mjs']);
  assert.ok(v.correct[2].files['wrap.mjs'].includes('kem.encapsulate'));
});

test('each wrong migration differs from the right one in exactly the way it says', () => {
  const v = verifySet(LAYER);
  const good = v.correct[0].files, right = LAYER['pq-agility/index.mjs'];
  assert.ok(v.wrong[0].files['server.mjs'].includes(`'X25519MLKEM768:${OLD}'`), 'the old group is written out');
  assert.equal(v.wrong[0].files['pq-agility/index.mjs'], good['pq-agility/index.mjs']);
  assert.ok(!v.wrong[1].files['server.mjs'].includes(OLD), 'no text search finds it');
  assert.ok(v.wrong[1].files['server.mjs'].includes("['prime', '256v1'].join('')"));
  assert.ok(v.wrong[2].files['pq-agility/index.mjs'].includes('.update(ssX).update(ctX).update(pkX)'));
  assert.ok(!v.wrong[2].files['pq-agility/index.mjs'].includes('.update(ssM)'));
  assert.notEqual(v.wrong[2].files['pq-agility/index.mjs'], right);
  assert.ok(v.wrong[3].files['pq-agility/index.mjs'].includes('theirM === null'));
  assert.ok(v.wrong[3].files['pq-agility/index.mjs'].includes('catch { theirM = null; }'));
  assert.notEqual(v.wrong[3].files['pq-agility/index.mjs'], right);
  assert.ok(v.original[0].files['server.mjs'].includes(`ecdhCurve: '${OLD}'`));
  assert.ok(!('pq-agility/index.mjs' in v.original[0].files));
});

test('a layer that has changed shape is refused rather than quietly mis-patched', () => {
  assert.throws(() => verifySet({ ...LAYER, 'pq-agility/index.mjs': 'export const kem = {};\n' }), /has changed shape/);
  const noCombine = LAYER['pq-agility/index.mjs'].replace('.update(ssM).update(ssX)', '.update(ssX).update(ssM)');
  assert.throws(() => verifySet({ ...LAYER, 'pq-agility/index.mjs': noCombine }), /pqDropped cannot be made/);
  const noParse = LAYER['pq-agility/index.mjs'].replace("      const theirM = createPublicKey({ key: pk.subarray(X_PUB), format: 'der', type: 'spki' });\n", '      const theirM = parse(pk);\n');
  assert.throws(() => verifySet({ ...LAYER, 'pq-agility/index.mjs': noParse }), /failOpen cannot be made/);
});
