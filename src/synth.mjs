// synth.mjs — made-up repositories for the rehearsal of M1 and for V1. Nothing here is a real repository: each is a small
// set of files written for this test, with the repository's own tests inside it. The controls are real shapes of trouble:
// a test that pins the old setting, a client that only speaks the old group, tests that already fail, and a repository
// whose only problem is a certificate authority, which no code change can fix.
//
//   fixtures()                   → [{ id, role, expect, why, files }]    the repositories M1 is rehearsed on
//   verifySet(layerFiles)        → { correct: [...], wrong: [...], original: [...] }   the repositories V1 rules on
// Pure: every file is a string; the same call gives the same bytes.
import { PEM } from '../test/fixtures/certs.mjs';

const PKG = JSON.stringify({ name: 'fixture', private: true, type: 'module', scripts: { test: 'node --test' } }, null, 1) + '\n';
// a throwaway certificate for the test server: made by openssl at test time, never kept
const CERT = `import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
export function testCert() {
  const dir = mkdtempSync(join(tmpdir(), 'fx-'));
  const args = ['req', '-x509', '-newkey', 'ed25519', '-nodes', '-keyout', join(dir, 'k.pem'), '-out', join(dir, 'c.pem'), '-subj', '/CN=localhost', '-days', '2'];
  for (const exe of ['openssl', 'C:/Program Files/Git/mingw64/bin/openssl.exe']) {
    if (spawnSync(exe, args, { stdio: 'ignore' }).status === 0) return { key: readFileSync(join(dir, 'k.pem')), cert: readFileSync(join(dir, 'c.pem')) };
  }
  throw new Error('openssl is needed to make a test certificate');
}
`;
const server = (curve) => `import tls from 'node:tls';
export function startServer({ key, cert }) {
  const server = tls.createServer({ key, cert, minVersion: 'TLSv1.3', ecdhCurve: '${curve}' }, (socket) => {
    socket.once('data', () => socket.end('pong'));
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port, close: () => new Promise((r) => server.close(r)) })));
}
`;
const clientTest = (clientOpts) => `import { test } from 'node:test';
import assert from 'node:assert/strict';
import tls from 'node:tls';
import { startServer } from '../server.mjs';
import { testCert } from './cert.mjs';

test('the server answers a ping', async () => {
  const s = await startServer(testCert());
  try {
    const got = await new Promise((resolve, reject) => {
      const c = tls.connect({ port: s.port, host: '127.0.0.1', rejectUnauthorized: false${clientOpts} }, () => c.write('ping'));
      let data = '';
      c.on('data', (d) => { data += d; });
      c.on('end', () => resolve(data));
      c.on('error', reject);
    });
    assert.equal(got, 'pong');
  } finally {
    await s.close();
  }
});
`;
const httpsLib = `import https from 'node:https';
export function makeServer({ key, cert }, handler) {
  return https.createServer({ key, cert, minVersion: 'TLSv1.3', ecdhCurve: 'P-256' }, handler);
}
`;
const gatewayTest = `import { test } from 'node:test';
import assert from 'node:assert/strict';
import https from 'node:https';
import { makeServer } from '../lib/https.mjs';
import { testCert } from './cert.mjs';

test('the gateway serves a request', async () => {
  const server = makeServer(testCert(), (req, res) => res.end('ok'));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const body = await new Promise((resolve, reject) => https.get({ host: '127.0.0.1', port: server.address().port, rejectUnauthorized: false }, (res) => { let d = ''; res.on('data', (c) => { d += c; }); res.on('end', () => resolve(d)); }).on('error', reject));
  await new Promise((r) => server.close(r));
  assert.equal(body, 'ok');
});
`;
const NGINX = `server {
  listen 443 ssl;
  ssl_protocols TLSv1.3;
  ssl_ecdh_curve prime256v1;
}
`;
const HAPROXY = `global
  ssl-default-bind-curves P-256:P-384
  ssl-default-bind-options ssl-min-ver TLSv1.3
`;
const APACHE = `SSLProtocol -all +TLSv1.3
SSLOpenSSLConfCmd Curves prime256v1
`;
const configTest = (extra) => `import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

test('each edge config states a curve setting and TLS 1.3', () => {
  const nginx = readFileSync(new URL('../nginx.conf', import.meta.url), 'utf8');
  const haproxy = readFileSync(new URL('../haproxy.cfg', import.meta.url), 'utf8');
  const apache = readFileSync(new URL('../httpd-ssl.conf', import.meta.url), 'utf8');
  assert.match(nginx, /^\\s*ssl_ecdh_curve\\s+\\S+;/m);
  assert.match(nginx, /ssl_protocols TLSv1\\.3;/);
  assert.match(haproxy, /^\\s*ssl-default-bind-curves\\s+\\S+/m);
  assert.match(apache, /^SSLOpenSSLConfCmd Curves \\S+/m);
${extra}});
`;

export function fixtures() {
  const tlsApi = { 'package.json': PKG, 'server.mjs': server('prime256v1'), 'test/cert.mjs': CERT, 'test/server.test.mjs': clientTest('') };
  return [
    { id: 'tls-api', role: 'positive', expect: 'opened', why: 'a TLS server pinned to P-256; its test connects with an ordinary client', files: tlsApi },
    { id: 'https-gateway', role: 'positive', expect: 'opened', why: 'an HTTPS server in a sub-folder pinned to P-256, with a request test', files: { 'package.json': PKG, 'lib/https.mjs': httpsLib, 'test/cert.mjs': CERT, 'test/gateway.test.mjs': gatewayTest } },
    { id: 'edge-config', role: 'positive', expect: 'opened', why: 'nginx, HAProxy and Apache configs pinned to P-256, with a test that reads them', files: { 'package.json': PKG, 'nginx.conf': NGINX, 'haproxy.cfg': HAPROXY, 'httpd-ssl.conf': APACHE, 'test/config.test.mjs': configTest('') } },
    { id: 'mixed', role: 'positive', expect: 'opened', why: 'a Node server and an nginx config together, plus a certificate authority only a person can fix', files: { ...tlsApi, 'nginx.conf': NGINX, 'certs/fullchain.pem': PEM.p256leafUnderP256 + PEM.p256int + PEM.rsaroot } },
    { id: 'pinned-test', role: 'control', expect: 'held', why: 'a policy test asserts the old curve is still written in the server: the change breaks it', files: { ...tlsApi, 'test/policy.test.mjs': "import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { readFileSync } from 'node:fs';\ntest('policy: the server pins prime256v1', () => {\n  assert.match(readFileSync(new URL('../server.mjs', import.meta.url), 'utf8'), /prime256v1/);\n});\n" } },
    { id: 'legacy-client', role: 'control', expect: 'held', why: 'the test client only speaks the old group (set through an environment default): the migrated server refuses it', files: { ...tlsApi, 'test/server.test.mjs': clientTest(", ecdhCurve: process.env.CURVE ?? 'prime256v1'") } },
    { id: 'already-red', role: 'control', expect: 'refused', why: 'its own tests already fail before any change', files: { ...tlsApi, 'test/broken.test.mjs': "import { test } from 'node:test';\nimport assert from 'node:assert/strict';\ntest('already broken', () => assert.equal(1, 2));\n" } },
    { id: 'ca-chain-only', role: 'control', expect: 'nothing', why: 'its only finding is a P-256 certificate authority: only the CA can fix it, so no code change is made', files: { 'package.json': PKG, 'certs/fullchain.pem': PEM.p256leafUnderP256 + PEM.p256int + PEM.rsaroot, 'test/ok.test.mjs': "import { test } from 'node:test';\ntest('ok', () => {});\n" } },
  ];
}

// ---- V1: repositories that have been migrated, rightly and wrongly ----
const SUITE = (layer) => layer['pq-agility/suite.json'];
const useKem = `import { kem } from './pq-agility/index.mjs';
export function wrapKey(theirPublicKey) { return kem.encapsulate(theirPublicKey); }
export function unwrapKey(mySecretKey, ciphertext) { return kem.decapsulate(mySecretKey, ciphertext); }
`;
const migratedServer = (layer) => ({ 'package.json': PKG, 'server.mjs': server('prime256v1').replace("import tls from 'node:tls';", "import tls from 'node:tls';\nimport * as pq from './pq-agility/index.mjs';").replace("ecdhCurve: 'prime256v1'", 'ecdhCurve: pq.tlsGroups()'), 'pq-agility/index.mjs': layer['pq-agility/index.mjs'], 'pq-agility/suite.json': SUITE(layer), 'test/cert.mjs': CERT, 'test/server.test.mjs': clientTest('') });

// the layer with the post-quantum half left out of the key: it looks hybrid, and the key is X25519 only
function pqDropped(text) {
  const out = text.replace('.update(ssM).update(ssX).update(ctX).update(pkX).update(ctM)', '.update(ssX).update(ctX).update(pkX)');
  if (out === text) throw new Error('the layer has changed shape: pqDropped cannot be made');
  return out;
}
// a layer that quietly falls back to X25519 alone when the post-quantum half will not parse
function failOpen(text) {
  const a = text.replace("      const theirM = createPublicKey({ key: pk.subarray(X_PUB), format: 'der', type: 'spki' });\n", "      let theirM = null;\n      try { theirM = createPublicKey({ key: pk.subarray(X_PUB), format: 'der', type: 'spki' }); } catch { theirM = null; }\n");
  const b = a.replace("      if (theirX.asymmetricKeyType !== 'x25519' || theirM.asymmetricKeyType !== alg) throw new Error('public key is not ' + id);\n      if (!der(theirM, 'spki').equals(pk.subarray(X_PUB))) throw new Error('public key is not in its canonical form');\n      const eph = generateKeyPairSync('x25519');\n      const ssX = diffieHellman({ privateKey: eph.privateKey, publicKey: theirX });\n",
    "      const eph = generateKeyPairSync('x25519');\n      const ssX = diffieHellman({ privateKey: eph.privateKey, publicKey: theirX });\n      if (theirM === null) { const ctX0 = der(eph.publicKey, 'spki'); return { ciphertext: ctX0, sharedSecret: createHash('sha3-256').update(ssX).digest() }; }\n");
  if (a === text || b === a) throw new Error('the layer has changed shape: failOpen cannot be made');
  return b;
}

export function verifySet(layer) {
  const good = migratedServer(layer);
  const kemRepo = (l) => ({ 'package.json': PKG, 'wrap.mjs': useKem, 'pq-agility/index.mjs': l, 'pq-agility/suite.json': SUITE(layer), 'test/wrap.test.mjs': "import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { kem } from '../pq-agility/index.mjs';\nimport { wrapKey, unwrapKey } from '../wrap.mjs';\ntest('a wrapped key unwraps', () => {\n  const k = kem.generate();\n  const w = wrapKey(k.publicKey);\n  assert.deepEqual(unwrapKey(k.secretKey, w.ciphertext), w.sharedSecret);\n});\n" });
  const sneaky = ['prime', '256v1'].join('');
  return {
    correct: [
      { id: 'migrated-tls-api', why: 'the tls-api fixture after M1: hybrid groups from the layer', needs: ['tls-hybrid', 'tls-no-fallback'], files: good },
      { id: 'migrated-gateway', why: 'the https-gateway fixture after M1, in a sub-folder', needs: ['tls-hybrid', 'tls-no-fallback'], files: { 'package.json': PKG, 'lib/https.mjs': httpsLib.replace("import https from 'node:https';", "import https from 'node:https';\nimport * as pq from '../pq-agility/index.mjs';").replace("ecdhCurve: 'P-256'", 'ecdhCurve: pq.tlsGroups()'), 'pq-agility/index.mjs': layer['pq-agility/index.mjs'], 'pq-agility/suite.json': SUITE(layer), 'test/cert.mjs': CERT, 'test/gateway.test.mjs': gatewayTest, 'server.mjs': "import { makeServer } from './lib/https.mjs';\nexport function startServer(creds) {\n  const server = makeServer(creds, (req, res) => res.end('ok'));\n  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ port: server.address().port, close: () => new Promise((r) => server.close(r)) })));\n}\n" } },
      { id: 'app-uses-kem', why: 'an application that wraps a key with the layer\'s KEM, as written', needs: ['kem-roundtrip', 'kem-needs-pq', 'kem-fails-closed'], files: kemRepo(layer['pq-agility/index.mjs']) },
    ],
    wrong: [
      { id: 'groups-keep-p256', catches: 'tls-no-fallback', why: 'hybrid first, but P-256 still listed: a client that only speaks P-256 still gets in', files: { ...good, 'server.mjs': good['server.mjs'].replace('pq.tlsGroups()', "'X25519MLKEM768:prime256v1'") } },
      { id: 'groups-keep-p256-hidden', catches: 'tls-no-fallback', why: 'the same fallback, with the name built in pieces so no text search finds it', files: { ...good, 'server.mjs': good['server.mjs'].replace('pq.tlsGroups()', `['X25519MLKEM768', ['prime', '256v1'].join('')].join(':')`) } },
      { id: 'pq-half-dropped', catches: 'kem-needs-pq', why: 'the layer computes the post-quantum half and then leaves it out of the key', files: kemRepo(pqDropped(layer['pq-agility/index.mjs'])) },
      { id: 'fails-open', catches: 'kem-fails-closed', why: 'the layer falls back to X25519 alone when the post-quantum key is broken', files: kemRepo(failOpen(layer['pq-agility/index.mjs'])) },
    ],
    original: [
      { id: 'unmigrated-tls-api', why: 'the tls-api fixture before M1: P-256 still in use', files: { 'package.json': PKG, 'server.mjs': server('prime256v1'), 'test/cert.mjs': CERT, 'test/server.test.mjs': clientTest('') } },
    ],
    sneaky,
  };
}

export default Object.freeze({ fixtures, verifySet });
