import { test } from 'node:test';
import assert from 'node:assert/strict';
import L, { HYBRID, CLASSICAL_OK, KEMS, suite, tlsGroups, makeKem, kem } from '../layer/index.mjs';

const same = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
const flip = (b, i) => { const c = Buffer.from(b); c[i] ^= 1; return c; };
const S = (groups, classicUntil) => ({ tls: { groups, ...(classicUntil === undefined ? {} : { classicUntil }) } });

test('the shipped suite is a hybrid with a dated classical fallback and one hybrid kem', () => {
  assert.deepEqual(suite.tls.groups, ['X25519MLKEM768', 'X25519']);
  assert.equal(suite.tls.classicUntil, '2030-01-01');
  assert.equal(suite.kem.id, 'x25519-mlkem768');
  assert.equal(kem.id, 'x25519-mlkem768');
  assert.deepEqual([...HYBRID], ['X25519MLKEM768', 'SecP384r1MLKEM1024']);
  assert.deepEqual([...CLASSICAL_OK], ['X25519']);
  assert.deepEqual(Object.keys(KEMS), ['x25519-mlkem768', 'x25519-mlkem1024']);
  assert.equal(L.tlsGroups, tlsGroups);
  assert.ok(Object.isFrozen(kem) && Object.isFrozen(HYBRID));
});

test('tlsGroups hands TLS the groups joined with a colon, a hybrid first', () => {
  assert.equal(tlsGroups(), 'X25519MLKEM768:X25519');
  assert.equal(tlsGroups(S(['X25519MLKEM768'])), 'X25519MLKEM768');
  assert.equal(tlsGroups(S(['SecP384r1MLKEM1024', 'X25519MLKEM768'])), 'SecP384r1MLKEM1024:X25519MLKEM768');
  assert.equal(tlsGroups(S(['X25519MLKEM768', 'X25519'], '2031-06-30'), '2026-12-09'), 'X25519MLKEM768:X25519');
});

test('tlsGroups refuses a suite that would let the old primitive back in', () => {
  const bad = (s, today, re) => assert.throws(() => tlsGroups(s, today), re);
  bad(null, undefined, /at least one group/);
  bad({}, undefined, /at least one group/);
  bad(S([]), undefined, /at least one group/);
  bad(S('X25519MLKEM768'), undefined, /at least one group/);
  bad(S([5]), undefined, /at least one group/);
  bad(S(['X25519', 'X25519MLKEM768'], '2030-01-01'), '2026-12-09', /first TLS group must be a hybrid/);
  bad(S(['X25519MLKEM768', 'prime256v1'], '2030-01-01'), '2026-12-09', /prime256v1 is not allowed/);
  bad(S(['X25519MLKEM768', 'P-256'], '2030-01-01'), '2026-12-09', /not allowed/);
  bad(S(['X25519MLKEM768', 'secp384r1'], '2030-01-01'), '2026-12-09', /not allowed/);
  bad(S(['X25519MLKEM768', 'X25519']), '2026-12-09', /classicUntil/);
  bad(S(['X25519MLKEM768', 'X25519'], 'someday'), '2026-12-09', /classicUntil/);
  bad(S(['X25519MLKEM768', 'X25519'], '2026-12-09'), '2026-12-09', /not passed/);
  bad(S(['X25519MLKEM768', 'X25519'], '2026-12-08'), '2026-12-09', /not passed/);
});

test('tlsGroups takes today from the clock when it is not given', () => {
  assert.equal(tlsGroups(S(['X25519MLKEM768', 'X25519'], '2999-01-01')), 'X25519MLKEM768:X25519');
  assert.throws(() => tlsGroups(S(['X25519MLKEM768', 'X25519'], '2000-01-01')), /not passed/);
});

for (const id of Object.keys(KEMS)) {
  test(`${id}: both sides get the same 32-byte secret, and a new run gives a new one`, () => {
    const k = makeKem({ kem: { id } });
    assert.equal(k.id, id);
    const a = k.generate();
    const e = k.encapsulate(a.publicKey);
    assert.equal(e.sharedSecret.length, 32);
    assert.ok(same(e.sharedSecret, k.decapsulate(a.secretKey, e.ciphertext)));
    const e2 = k.encapsulate(a.publicKey);
    assert.ok(!same(e.sharedSecret, e2.sharedSecret));
    assert.ok(!same(e.ciphertext, e2.ciphertext));
    const b = k.generate();
    assert.ok(!same(a.publicKey, b.publicKey));
    assert.ok(!same(e.sharedSecret, k.decapsulate(b.secretKey, e.ciphertext)));
  });

  test(`${id}: the secret depends on BOTH halves; changing either one changes it`, () => {
    const k = makeKem({ kem: { id } });
    const a = k.generate();
    const e = k.encapsulate(a.publicKey);
    const X = 44;
    // the post-quantum half of the ciphertext
    for (const at of [X, X + 40, e.ciphertext.length - 1]) assert.ok(!same(e.sharedSecret, k.decapsulate(a.secretKey, flip(e.ciphertext, at))), 'pq byte ' + at);
    // the classical half: a changed X25519 public value in the ciphertext
    let moved = 0;
    for (const at of [X - 1, X - 5, X - 20]) {
      try { if (!same(e.sharedSecret, k.decapsulate(a.secretKey, flip(e.ciphertext, at)))) moved++; } catch { moved++; }
    }
    assert.equal(moved, 3);
  });
}

test('it fails closed: malformed keys, ciphertexts and the wrong kind of key throw, never fall back', () => {
  const k = makeKem();
  const a = k.generate(), e = k.encapsulate(a.publicKey);
  const X_PUB = 44, X_SEC = 48;
  assert.throws(() => k.encapsulate(Buffer.alloc(0)), /too short/);
  assert.throws(() => k.encapsulate(Buffer.alloc(X_PUB)), /too short/);
  assert.throws(() => k.encapsulate(a.publicKey.subarray(0, X_PUB + 10)));
  assert.throws(() => k.encapsulate(a.publicKey.subarray(0, a.publicKey.length - 1)));
  assert.throws(() => k.encapsulate(Buffer.concat([a.publicKey, Buffer.from([0])])));
  assert.throws(() => k.encapsulate(Buffer.alloc(a.publicKey.length, 7)));
  assert.throws(() => k.encapsulate('not bytes'), /must be bytes/);
  assert.throws(() => k.encapsulate(null), /must be bytes/);
  assert.throws(() => k.decapsulate(a.secretKey, 'x'), /must be bytes/);
  assert.throws(() => k.decapsulate(5, e.ciphertext), /must be bytes/);
  assert.throws(() => k.decapsulate(Buffer.alloc(X_SEC), e.ciphertext), /too short/);
  assert.throws(() => k.decapsulate(a.secretKey, Buffer.alloc(X_PUB)), /too short/);
  assert.throws(() => k.decapsulate(a.secretKey, Buffer.alloc(e.ciphertext.length, 3)));
  assert.throws(() => k.decapsulate(Buffer.alloc(a.secretKey.length, 1), e.ciphertext));
  // a key made for the larger kem is not accepted by the smaller one
  const big = makeKem({ kem: { id: 'x25519-mlkem1024' } }), bk = big.generate();
  assert.throws(() => k.encapsulate(bk.publicKey), /not x25519-mlkem768/);
  assert.throws(() => k.decapsulate(bk.secretKey, e.ciphertext), /not x25519-mlkem768/);
  // an X25519 half in the wrong place
  const swapped = Buffer.concat([a.publicKey.subarray(X_PUB), a.publicKey.subarray(0, X_PUB)]);
  assert.throws(() => k.encapsulate(swapped));
  // a ciphertext whose first 44 bytes are not an X25519 key
  const badCt = Buffer.from(e.ciphertext);
  badCt.set(a.publicKey.subarray(X_PUB, X_PUB + X_PUB));
  assert.throws(() => k.decapsulate(a.secretKey, badCt));
});

test('the secret keys of one pair never open another pair, and decapsulate is stable', () => {
  const k = makeKem();
  const a = k.generate(), e = k.encapsulate(a.publicKey);
  assert.ok(same(k.decapsulate(a.secretKey, e.ciphertext), k.decapsulate(a.secretKey, e.ciphertext)));
  assert.ok(same(k.decapsulate(new Uint8Array(a.secretKey), new Uint8Array(e.ciphertext)), e.sharedSecret));
});

test('the next upgrade is a config change: the same code, another id', () => {
  const small = makeKem({ kem: { id: 'x25519-mlkem768' } }), big = makeKem({ kem: { id: 'x25519-mlkem1024' } });
  const a = small.generate(), b = big.generate();
  assert.ok(b.publicKey.length > a.publicKey.length);
  assert.ok(big.encapsulate(b.publicKey).ciphertext.length > small.encapsulate(a.publicKey).ciphertext.length);
  assert.ok(Object.isFrozen(big));
});

test('a suite that names no kem we hold is refused', () => {
  for (const s of [null, {}, { kem: {} }, { kem: { id: 5 } }, { kem: { id: 'ecdh-p256' } }, { kem: { id: 'rsa-oaep' } }, { kem: { id: 'x25519' } }, { kem: { id: 'toString' } }]) {
    assert.throws(() => makeKem(s), /suite.kem.id must be one of/);
  }
});
