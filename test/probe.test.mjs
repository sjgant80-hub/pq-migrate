import { test } from 'node:test';
import assert from 'node:assert/strict';
import tls from 'node:tls';
import net from 'node:net';
import * as layer from '../layer/index.mjs';
import { probeKem, probeTls, flip } from '../src/probe.mjs';
import { testCert } from '../src/testcert.mjs';

const OLD = ['prime', '256v1'].join('');

test('flip changes one bit of a copy', () => {
  const a = Buffer.from([1, 2, 3]);
  const b = flip(a, 1);
  assert.deepEqual([...b], [1, 3, 3]);
  assert.deepEqual([...a], [1, 2, 3]);
  assert.deepEqual([...flip(new Uint8Array([0]), 0)], [1]);
});

test('probeKem on the real layer: both halves matter, a broken post-quantum key is refused', () => {
  const m = probeKem(layer);
  assert.deepEqual(m, { roundtrip: true, secretLength: 32, pq: m.pq, classical: m.classical, brokenPq: 'threw', error: null });
  assert.ok(['changed', 'threw'].includes(m.pq));
  assert.ok(['changed', 'threw'].includes(m.classical));
});

// a stand-in for a layer: encapsulate and decapsulate over a 50-byte key, secrets the test controls
function stand({ same = true, ignoreCt = false, acceptBroken = false, tamperThrows = false, keyLen = 100, genThrows = false } = {}) {
  const seen = { broken: null };
  const kem = {
    generate() { if (genThrows) throw new Error('no keys'); return { publicKey: Buffer.alloc(keyLen, 1), secretKey: Buffer.alloc(8, 2) }; },
    encapsulate(pk) {
      if (!Buffer.from(pk).equals(Buffer.alloc(keyLen, 1))) { seen.broken = Buffer.from(pk); if (!acceptBroken) throw new Error('refused'); }
      return { ciphertext: Buffer.alloc(60, 3), sharedSecret: Buffer.alloc(32, 9) };
    },
    decapsulate(sk, ct) {
      if (tamperThrows && !Buffer.from(ct).equals(Buffer.alloc(60, 3))) throw new Error('bad ct');
      if (ignoreCt) return Buffer.alloc(32, 9);
      return same && Buffer.from(ct).equals(Buffer.alloc(60, 3)) ? Buffer.alloc(32, 9) : Buffer.alloc(32, same ? 8 : 7);
    },
  };
  return { mod: { kem }, seen };
}

test('probeKem reads each reaction: changed, same, threw, and the roundtrip', () => {
  const ok = probeKem(stand().mod);
  assert.deepEqual(ok, { roundtrip: true, secretLength: 32, pq: 'changed', classical: 'changed', brokenPq: 'threw', error: null });
  const dropped = probeKem(stand({ ignoreCt: true }).mod);
  assert.equal(dropped.pq, 'same');
  assert.equal(dropped.classical, 'same');
  assert.equal(dropped.roundtrip, true);
  const loud = probeKem(stand({ tamperThrows: true }).mod);
  assert.equal(loud.pq, 'threw');
  assert.equal(loud.classical, 'threw');
  const open = probeKem(stand({ acceptBroken: true }).mod);
  assert.equal(open.brokenPq, 'accepted');
});

test('probeKem: the broken key keeps the first 44 bytes and breaks the rest, at any key length', () => {
  const a = stand({ keyLen: 100 });
  probeKem(a.mod);
  assert.equal(a.seen.broken.length, 100);
  assert.deepEqual([...a.seen.broken.subarray(0, 44)], new Array(44).fill(1));
  assert.deepEqual([...a.seen.broken.subarray(44)], new Array(56).fill(7));
  const tiny = stand({ keyLen: 44 });
  probeKem(tiny.mod);
  assert.equal(tiny.seen.broken.length, 45, 'at least one broken byte');
  assert.equal(tiny.seen.broken[44], 7);
});

test('probeKem: a layer that cannot make keys, or is not a layer, is a measurement with the reason', () => {
  const a = probeKem(stand({ genThrows: true }).mod);
  assert.equal(a.error, 'no keys');
  assert.equal(a.roundtrip, false);
  assert.equal(a.pq, null);
  assert.match(probeKem({}).error, /generate/);
  assert.match(probeKem(null).error, /null|undefined|kem/);
  const sepSecret = probeKem({ kem: { generate: () => ({ publicKey: Buffer.alloc(60), secretKey: Buffer.alloc(8) }), encapsulate: () => ({ ciphertext: Buffer.alloc(60), sharedSecret: Buffer.alloc(16, 1) }), decapsulate: () => Buffer.alloc(16, 1) } });
  assert.equal(sepSecret.secretLength, 16);
  assert.equal(probeKem({ kem: { generate: () => { throw 'plain'; } } }).error, 'plain');
  assert.equal(probeKem({ kem: { generate: () => { throw new Error('x'.repeat(300)); } } }).error.length, 160);
});

// real TLS servers, with the groups each is told to accept
async function server(creds, ecdhCurve) {
  const s = tls.createServer({ ...creds, minVersion: 'TLSv1.3', ecdhCurve }, (c) => { c.on('error', () => {}); c.end('x'); });
  s.on('tlsClientError', () => {});
  await new Promise((r) => s.listen(0, '127.0.0.1', r));
  return { port: s.address().port, close: () => new Promise((r) => s.close(r)) };
}
const T = { timeoutMs: 3000 };

test('probeTls: a hybrid server with X25519 behind it takes the hybrid client, refuses the old group, takes X25519', async () => {
  const creds = testCert();
  const m = await probeTls((c) => server(c, 'X25519MLKEM768:X25519'), creds, T);
  assert.equal(m.error, null);
  assert.deepEqual(m.hybrid, { ok: true, group: null, error: null });
  assert.equal(m.oldOnly.ok, false);
  assert.equal(m.oldOnly.group, null);
  assert.match(m.oldOnly.error, /ALERT|HANDSHAKE|ERR_SSL/);
  assert.deepEqual(m.newOnly, { ok: true, group: 'X25519', error: null });
});

test('probeTls: a server that still lists the old group lets the old-group client in, and says which group it used', async () => {
  const creds = testCert();
  const m = await probeTls((c) => server(c, 'X25519MLKEM768:' + OLD), creds, T);
  assert.deepEqual(m.hybrid, { ok: true, group: null, error: null });
  assert.deepEqual(m.oldOnly, { ok: true, group: OLD, error: null });
  assert.equal(m.newOnly.ok, false);
});

test('probeTls: a server pinned to the old group refuses the hybrid client', async () => {
  const creds = testCert();
  const m = await probeTls((c) => server(c, OLD), creds, T);
  assert.equal(m.hybrid.ok, false);
  assert.deepEqual(m.oldOnly, { ok: true, group: OLD, error: null });
});

test('probeTls: a server that does not start, a server that never answers, and a close that fails', async () => {
  const bad = await probeTls(async () => { throw new Error('port in use'); }, {}, T);
  assert.match(bad.error, /did not start: port in use/);
  assert.equal(bad.hybrid, undefined);
  const socks = new Set();
  const silent = net.createServer((s) => { socks.add(s); });
  await new Promise((r) => silent.listen(0, '127.0.0.1', r));
  const t0 = Date.now();
  const m = await probeTls(async () => ({ port: silent.address().port, close: async () => { throw new Error('already closed'); } }), {}, { timeoutMs: 150 });
  silent.close();
  for (const s of socks) s.destroy();
  assert.equal(m.hybrid.ok, false);
  assert.equal(m.hybrid.error, 'timeout');
  assert.equal(m.error, null);
  assert.ok(Date.now() - t0 >= 400 && Date.now() - t0 < 3000, 'three timeouts of 150 ms');
  const dflt = await probeTls(async () => { throw new Error('x'); }, {}, { timeoutMs: 'soon' });
  assert.match(dflt.error, /x/);
});

test('probeTls: a connection that is refused outright is an error code, not an exception', async () => {
  const closed = net.createServer();
  await new Promise((r) => closed.listen(0, '127.0.0.1', r));
  const port = closed.address().port;
  await new Promise((r) => closed.close(r));
  const m = await probeTls(async () => ({ port, close: async () => {} }), {}, T);
  assert.equal(m.hybrid.ok, false);
  assert.match(m.hybrid.error, /ECONNREFUSED/);
  assert.equal(m.oldOnly.ok, false);
});

test('probeTls takes no options at all, and says what any kind of failure was', async () => {
  const none = await probeTls(async () => { throw new Error('refused'); }, {});
  assert.match(none.error, /did not start: refused/);
  const nul = await probeTls(async () => { throw new Error('x'); }, {}, null);
  assert.match(nul.error, /x/);
  assert.match((await probeTls(async () => { throw 'plain text'; }, {}, T)).error, /did not start: plain text/);
  assert.match((await probeTls(async () => { throw undefined; }, {}, T)).error, /did not start: undefined/);
  assert.match((await probeTls(async () => { throw null; }, {}, T)).error, /did not start: null/);
  assert.match((await probeTls(async () => { throw new Error('y'.repeat(300)); }, {}, T)).error, /start: y{120}$/, 'the reason is cut at 120 characters');
});

test('a port that cannot be connected to is reported by its code', async () => {
  const m = await probeTls(async () => ({ port: 'not-a-port', close: async () => {} }), {}, T);
  assert.equal(m.hybrid.ok, false);
  assert.equal(m.hybrid.error, 'ERR_SOCKET_BAD_PORT');
  assert.equal(m.oldOnly.error, 'ERR_SOCKET_BAD_PORT');
  assert.equal(m.newOnly.error, 'ERR_SOCKET_BAD_PORT');
  assert.equal(m.hybrid.group, null);
});
