// The DER reader, the PEM walker and the comment stripper, one boundary at a time. Every certificate here is built byte by
// byte so that a test can sit exactly on the edge a mutation would move.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { tlv, kids, seq, oid, intBits, u32, opensshType, pemBlocks, sameBytes, kindOf, codePart, stripBlocks, sizeFamily, lineHits, parseCert, scanText, fromBase64, keyFamily } from '../src/cert-scan.mjs';

const u8 = (a) => Uint8Array.from(a);
const lenOf = (n) => (n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 255]);
const T = (tag, ...parts) => { const body = parts.flat(); return [tag, ...lenOf(body.length), ...body]; };
const SEQ = (...p) => T(0x30, ...p);
const INT = (...bytes) => T(2, bytes);
const BOOL = (v) => T(1, [v ? 255 : 0]);
const BITS = (...bytes) => T(3, [0, ...bytes.flat()]);
const OCT = (...bytes) => T(4, bytes.flat());
const OID = (dotted) => {
  const n = dotted.split('.').map(Number);
  const enc = (v) => { const out = [v & 127]; for (v = Math.floor(v / 128); v > 0; v = Math.floor(v / 128)) out.unshift((v & 127) | 128); return out; };
  return T(6, [...enc(n[0] * 40 + n[1]), ...n.slice(2).flatMap(enc)]);
};
const O = { ec: '1.2.840.10045.2.1', p256: '1.2.840.10045.3.1.7', p384: '1.3.132.0.34', rsa: '1.2.840.113549.1.1.1', ed: '1.3.101.112', dsa: '1.2.840.10040.4.1', bc: '2.5.29.19', ku: '2.5.29.15' };
const spki = (alg, key) => SEQ(alg, key);
const SP256 = spki(SEQ(OID(O.ec), OID(O.p256)), BITS(new Array(65).fill(4)));
const rsaKey = (modulus) => spki(SEQ(OID(O.rsa), T(5, [])), BITS(SEQ(INT(...modulus), INT(1, 0, 1))));
const NAME = (cn) => SEQ(T(0x31, SEQ(OID('2.5.4.3'), T(0x0c, [...cn].map((c) => c.charCodeAt(0))))));
// a certificate: version? serial, sigalg, issuer, validity, subject, spki, extensions?
const cert = ({ version = true, spkiBytes = SP256, issuer = 'ca', subject = 'site', exts = null } = {}) => u8(SEQ(
  SEQ(...(version ? [T(0xa0, INT(2))] : []), INT(1), SEQ(OID('1.2.840.10045.4.3.2')), NAME(issuer), SEQ(T(0x17, [49, 50]), T(0x17, [49, 50])), NAME(subject), spkiBytes, ...(exts === null ? [] : [T(0xa3, exts)])),
  SEQ(OID('1.2.840.10045.4.3.2')), BITS([1, 2, 3])));
const ext = (...parts) => SEQ(...parts);
const bcExt = (...inside) => SEQ(OID(O.bc), BOOL(true), OCT(SEQ(...inside)));
const pem = (type, bytes) => `-----BEGIN ${type}-----\n${btoa(String.fromCharCode(...bytes))}\n-----END ${type}-----\n`;
const fam = (path, text) => scanText(path, text).map((f) => f.line + ':' + f.family);

test('tlv: a short length, a long length, and every edge of both', () => {
  assert.deepEqual(tlv(u8([5, 0]), 0, 2), { tag: 5, start: 2, end: 2 });
  assert.equal(tlv(u8([5]), 0, 1), null);
  assert.equal(tlv(u8([5, 1]), 0, 2), null);
  assert.deepEqual(tlv(u8([5, 1, 9]), 0, 3), { tag: 5, start: 2, end: 3 });
  assert.equal(tlv(u8([5, 1, 9]), 0, 2), null);
  assert.deepEqual(tlv(u8([9, 5, 0, 7, 0]), 3, 5), { tag: 7, start: 5, end: 5 });
  assert.deepEqual(tlv(u8([1, 0x7f, ...new Array(127).fill(0)]), 0, 129), { tag: 1, start: 2, end: 129 });
  assert.deepEqual(tlv(u8([1, 0x81, 0x80, ...new Array(128).fill(0)]), 0, 131), { tag: 1, start: 3, end: 131 });
  assert.equal(tlv(u8([1, 0x81, 0x80, ...new Array(127).fill(0)]), 0, 130), null);
  assert.deepEqual(tlv(u8([1, 0x82, 1, 0, ...new Array(256).fill(0)]), 0, 260), { tag: 1, start: 4, end: 260 });
  assert.deepEqual(tlv(u8([1, 0x84, 0, 0, 0, 2, 7, 7]), 0, 8), { tag: 1, start: 6, end: 8 });
  assert.equal(tlv(u8([1, 0x85, 0, 0, 0, 0, 2, 7, 7]), 0, 9), null, 'five length bytes is too many');
  assert.equal(tlv(u8([1, 0x80, 7, 7]), 0, 4), null, 'an indefinite length is refused');
  assert.equal(tlv(u8([1, 0x82, 1]), 0, 3), null, 'the length bytes must be there');
  assert.deepEqual(tlv(u8([1, 0x82, 0, 1, 7]), 0, 5), { tag: 1, start: 4, end: 5 });
  assert.equal(tlv(u8([1, 0x82, 0, 1, 7]), 0, 3), null);
});

test('kids and seq: children in order, nothing for what is missing or malformed', () => {
  const b = u8(SEQ(INT(1), INT(2, 3)));
  const top = tlv(b, 0, b.length);
  assert.deepEqual(kids(b, top).map((n) => [n.tag, n.start, n.end]), [[2, 4, 5], [2, 7, 9]]);
  assert.deepEqual(seq(b, top).length, 2);
  assert.deepEqual(kids(b, null), []);
  assert.deepEqual(seq(b, null), []);
  assert.deepEqual(seq(b, undefined), []);
  assert.deepEqual(seq(u8(INT(1)), tlv(u8(INT(1)), 0, 3)), [], 'an INTEGER is not a sequence');
  const cut = u8([0x30, 4, 2, 1, 1, 9]);
  assert.deepEqual(kids(cut, tlv(cut, 0, 6)), [], 'a child that does not fit drops them all');
  assert.deepEqual(kids(u8([0x30, 0]), tlv(u8([0x30, 0]), 0, 2)), []);
  const exact = u8([0x30, 4, 5, 0, 5, 0]);
  assert.equal(kids(exact, tlv(exact, 0, 6)).length, 2);
});

test('oid: arcs, multi-byte arcs, the first two arcs either side of 80, and what is not an OID', () => {
  const o = (bytes, tag = 6) => oid(u8([...bytes, 0xff, 0x01]), { tag, start: 0, end: bytes.length });
  assert.equal(o([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]), '1.2.840.10045.3.1.7');
  assert.equal(o([0x55, 0x1d, 0x13]), '2.5.29.19');
  assert.equal(o([0x4f]), '1.39');
  assert.equal(o([0x50]), '2.0');
  assert.equal(o([0x88, 0x37, 0x03]), '2.999.3');
  assert.equal(o([0x2b, 0x65, 0x70]), '1.3.101.112');
  assert.equal(o([0x2a]), '1.2');
  assert.equal(o([0x2a], 4), null);
  assert.equal(o([]), null);
  assert.equal(oid(u8([]), null), null);
  assert.equal(oid(u8([]), undefined), null);
});

test('intBits counts bits without the leading zero bytes', () => {
  const b = (bytes) => { const x = u8(bytes); return intBits(x, { tag: 2, start: 0, end: x.length }); };
  assert.equal(b([5]), 3);
  assert.equal(b([0, 5]), 3);
  assert.equal(b([0, 0, 5]), 3);
  assert.equal(b([0]), 0);
  assert.equal(b([0, 0]), 0);
  assert.equal(b([1, 0]), 9);
  assert.equal(b([0x80, 0]), 16);
  assert.equal(b([0, 0x80, 0]), 16);
  assert.equal(b([0xff, 0xff]), 16);
  assert.equal(intBits(u8([9, 9]), { tag: 2, start: 1, end: 1 }), 0);
});

test('parseCert on certificates built byte by byte: key types, sizes, versions and every extension shape', () => {
  const c = parseCert(cert());
  assert.deepEqual(c.key, { type: 'ec', curve: 'p256', bits: 0 });
  assert.equal(c.ca, false);
  assert.equal(c.hasBasicConstraints, false);
  assert.deepEqual([...c.issuer].slice(0, 2), [0x31, c.issuer.length - 2]);
  assert.notDeepEqual([...c.issuer], [...c.subject]);
  assert.deepEqual([...parseCert(cert({ issuer: 'x', subject: 'x' })).issuer], [...parseCert(cert({ issuer: 'x', subject: 'x' })).subject]);
  // a version 1 certificate has exactly six fields, a version 3 one without extensions has seven in all
  assert.equal(parseCert(cert({ version: false })).key.curve, 'p256');
  assert.equal(parseCert(cert({ version: true })).key.curve, 'p256');
  assert.equal(parseCert(u8(SEQ(SEQ(INT(1), SEQ(), NAME('a'), SEQ(), NAME('b')), SEQ(), BITS([1])))), null, 'five fields: no key');
  assert.equal(parseCert(u8(SEQ(SEQ(), SEQ(), BITS([1])))), null, 'an empty to-be-signed part');
  assert.equal(parseCert(u8(SEQ(SEQ(T(0xa0, INT(2))), SEQ(), BITS([1])))), null);
  assert.equal(parseCert(u8(SEQ(INT(1), SEQ(), BITS([1])))), null, 'the first part is not a sequence');
  // key types
  assert.deepEqual(parseCert(cert({ spkiBytes: spki(SEQ(OID(O.ec), OID(O.p384)), BITS([4])) })).key, { type: 'ec', curve: 'p384', bits: 0 });
  assert.deepEqual(parseCert(cert({ spkiBytes: spki(SEQ(OID(O.ec)), BITS([4])) })).key, { type: 'ec', curve: 'other', bits: 0 });
  assert.deepEqual(parseCert(cert({ spkiBytes: spki(SEQ(OID(O.ec), OID('1.2.3.4')), BITS([4])) })).key, { type: 'ec', curve: 'other', bits: 0 });
  assert.deepEqual(parseCert(cert({ spkiBytes: spki(SEQ(OID(O.ed)), BITS([4])) })).key, { type: 'ed25519', curve: null, bits: 0 });
  assert.deepEqual(parseCert(cert({ spkiBytes: spki(SEQ(OID(O.dsa)), BITS([4])) })).key, { type: 'dsa', curve: null, bits: 0 });
  assert.equal(parseCert(cert({ spkiBytes: spki(SEQ(OID('1.2.3.4')), BITS([4])) })), null, 'an unknown key type');
  assert.equal(parseCert(cert({ spkiBytes: spki(SEQ(), BITS([4])) })), null, 'an empty algorithm');
  assert.equal(parseCert(cert({ spkiBytes: SEQ(OID(O.ec)) })), null, 'a key that is not an algorithm and a key');
  assert.equal(parseCert(cert({ spkiBytes: T(0x31, OID(O.ec)) })), null);
  // RSA sizes
  const big = [0, 0xc5, ...new Array(255).fill(0x11)];
  assert.deepEqual(parseCert(cert({ spkiBytes: rsaKey(big) })).key, { type: 'rsa', curve: null, bits: 2048 });
  assert.equal(parseCert(cert({ spkiBytes: rsaKey([0x80, 0, 0]) })).key.bits, 24);
  assert.equal(parseCert(cert({ spkiBytes: rsaKey([0, 0, 0x05]) })).key.bits, 3);
  assert.equal(parseCert(cert({ spkiBytes: spki(SEQ(OID(O.rsa)), BITS(SEQ(INT(0x90)))) })).key.bits, 8, 'a key with only a modulus');
  assert.equal(parseCert(cert({ spkiBytes: spki(SEQ(OID(O.rsa)), BITS(SEQ())) })).key.bits, 0, 'an empty RSA key');
  assert.equal(parseCert(cert({ spkiBytes: spki(SEQ(OID(O.rsa)), BITS(SEQ(T(4, [1, 2])))) })).key.bits, 0, 'the first number is not an INTEGER');
  assert.equal(parseCert(cert({ spkiBytes: spki(SEQ(OID(O.rsa)), BITS(INT(0x90))) })).key.bits, 0, 'not a sequence inside');
  assert.equal(parseCert(cert({ spkiBytes: spki(SEQ(OID(O.rsa)), T(3, [])) })).key.bits, 0, 'an empty bit string');
  assert.equal(parseCert(cert({ spkiBytes: spki(SEQ(OID(O.rsa)), T(3, [0])) })).key.bits, 0, 'a bit string of the unused-bits byte only');
  assert.equal(parseCert(cert({ spkiBytes: spki(SEQ(OID(O.rsa)), OCT(SEQ(INT(0x90)))) })).key.bits, 0, 'the key is not a bit string');
  assert.equal(parseCert(cert({ spkiBytes: SEQ(SEQ(OID(O.rsa))) })).key.bits, 0, 'no key at all');
});

test('parseCert: the authority flag in every shape an extension can take', () => {
  const ca = (exts) => parseCert(cert({ exts }));
  assert.equal(ca(SEQ(bcExt(BOOL(true)))).ca, true);
  assert.equal(ca(SEQ(bcExt(BOOL(true)))).hasBasicConstraints, true);
  assert.equal(ca(SEQ(bcExt(BOOL(false)))).ca, false);
  assert.equal(ca(SEQ(bcExt(BOOL(false)))).hasBasicConstraints, true);
  assert.equal(ca(SEQ(bcExt(BOOL(true), INT(0)))).ca, true);
  assert.equal(ca(SEQ(bcExt(INT(3)))).ca, false, 'a path length alone is not an authority');
  assert.equal(ca(SEQ(bcExt(INT(0)))).ca, false);
  assert.equal(ca(SEQ(bcExt())).ca, false);
  assert.equal(ca(SEQ(bcExt())).hasBasicConstraints, true);
  assert.equal(ca(SEQ(SEQ(OID(O.bc), OCT(SEQ(BOOL(true)))))).ca, true, 'not marked critical: two fields');
  assert.equal(ca(SEQ(SEQ(OID(O.bc), OCT(SEQ(BOOL(true)))))).hasBasicConstraints, true);
  assert.equal(ca(SEQ(SEQ(OID(O.bc)))).hasBasicConstraints, true, 'an extension with no value');
  assert.equal(ca(SEQ(SEQ(OID(O.bc)))).ca, false);
  assert.equal(ca(SEQ(SEQ(OID(O.bc), BOOL(true), T(5, [])))).ca, false, 'the value is not an OCTET STRING');
  assert.equal(ca(SEQ(SEQ(OID(O.bc), BOOL(true), OCT(BOOL(true))))).ca, false, 'the value holds no sequence');
  assert.equal(ca(SEQ(SEQ(OID(O.ku), BOOL(true), OCT(SEQ(BOOL(true)))))).hasBasicConstraints, false, 'another extension');
  assert.equal(ca(SEQ(INT(1), SEQ(OID(O.ku), OCT(BITS([5]))), bcExt(BOOL(true)))).ca, true, 'junk and other extensions before it');
  assert.equal(ca(SEQ(T(0x31, OID(O.bc)), bcExt(BOOL(true)))).ca, true);
  assert.equal(ca(T(0x31, bcExt(BOOL(true)))).hasBasicConstraints, false, 'the list is not a sequence');
  assert.equal(ca(SEQ()).hasBasicConstraints, false);
  assert.equal(ca([]).hasBasicConstraints, false, 'an empty extensions wrapper');
  assert.equal(parseCert(cert({ exts: [] })).key.curve, 'p256');
});

test('keys and requests in PEM: every missing part is a finding of nothing, never an exception', () => {
  const none = (type, bytes) => assert.deepEqual(fam('k.pem', pem(type, bytes)), [], type + ' ' + bytes.join(','));
  for (const type of ['PRIVATE KEY', 'PUBLIC KEY', 'CERTIFICATE REQUEST', 'NEW CERTIFICATE REQUEST', 'EC PARAMETERS']) {
    none(type, [0xff]);
    none(type, [0x30, 0]);
    none(type, [0x02, 1, 1]);
  }
  none('PRIVATE KEY', SEQ(INT(0)));
  none('PRIVATE KEY', SEQ(INT(0), INT(1)));
  none('PRIVATE KEY', SEQ(INT(0), SEQ()));
  none('PRIVATE KEY', SEQ(INT(0), SEQ(OID('1.2.3.4'))));
  none('CERTIFICATE REQUEST', SEQ(SEQ(INT(0), NAME('a'))));
  none('CERTIFICATE REQUEST', SEQ(SEQ()));
  none('CERTIFICATE REQUEST', SEQ(INT(1)));
  none('PUBLIC KEY', SEQ(SEQ(OID('1.2.3.4')), BITS([1])));
  assert.deepEqual(fam('k.pem', pem('PRIVATE KEY', SEQ(INT(0), SEQ(OID(O.ec), OID(O.p256)), OCT()))), ['1:p256']);
  assert.deepEqual(fam('k.pem', pem('PRIVATE KEY', SEQ(INT(0), SEQ(OID(O.ec), OID(O.p384)), OCT()))), ['1:ecc']);
  assert.deepEqual(fam('k.pem', pem('PRIVATE KEY', SEQ(INT(0), SEQ(OID(O.ec)), OCT()))), ['1:ecc']);
  assert.deepEqual(fam('k.pem', pem('PRIVATE KEY', SEQ(INT(0), SEQ(OID(O.rsa), T(5, [])), OCT()))), ['1:rsa']);
  assert.deepEqual(fam('k.pem', pem('PRIVATE KEY', SEQ(INT(0), SEQ(OID(O.dsa)), OCT()))), ['1:legacy']);
  assert.deepEqual(fam('k.pem', pem('PRIVATE KEY', SEQ(INT(0), SEQ(OID(O.ed)), OCT()))), ['1:ecc']);
  assert.deepEqual(fam('k.pem', pem('CERTIFICATE REQUEST', SEQ(SEQ(INT(0), NAME('a'), SP256), SEQ(), BITS([1])))), ['1:p256']);
  assert.deepEqual(fam('k.pem', pem('CERTIFICATE REQUEST', SEQ(SEQ(INT(0), NAME('a'))))), []);
  assert.deepEqual(fam('k.pem', pem('PUBLIC KEY', SP256)), ['1:p256']);
  assert.deepEqual(fam('k.pem', pem('EC PARAMETERS', OID(O.p256))), ['1:p256']);
  assert.deepEqual(fam('k.pem', pem('EC PARAMETERS', OID(O.p384))), ['1:ecc']);
  // SEC1: a [0] with the curve, a [0] with nothing, none at all
  assert.deepEqual(fam('k.pem', pem('EC PRIVATE KEY', SEQ(INT(1), OCT(1, 2), T(0xa0, OID(O.p256))))), ['1:p256']);
  assert.deepEqual(fam('k.pem', pem('EC PRIVATE KEY', SEQ(INT(1), OCT(1, 2), T(0xa0, OID(O.p384))))), ['1:ecc']);
  assert.deepEqual(fam('k.pem', pem('EC PRIVATE KEY', SEQ(INT(1), OCT(1, 2), T(0xa0)))), ['1:ecc']);
  assert.deepEqual(fam('k.pem', pem('EC PRIVATE KEY', SEQ(INT(1), OCT(1, 2)))), ['1:ecc']);
  assert.deepEqual(fam('k.pem', pem('EC PRIVATE KEY', [0xff])), ['1:ecc']);
  assert.equal(keyFamily(null), null);
  assert.equal(keyFamily({ type: 'ed25519' }), 'ecc');
  assert.equal(keyFamily({ type: 'ec', curve: 'p256' }), 'p256');
});

test('base64, u32 and the OpenSSH key header, byte by byte', () => {
  assert.deepEqual([...fromBase64('aGk=')], [104, 105]);
  assert.deepEqual([...fromBase64('aGk')], [104, 105]);
  assert.deepEqual([...fromBase64('a G\nk')], [104, 105]);
  assert.equal(fromBase64(''), null);
  assert.equal(fromBase64(' \n '), null);
  assert.equal(fromBase64('a'), null);
  assert.equal(fromBase64('a$b$'), null);
  assert.equal(u32(u8([1, 2, 3, 4]), 0), 16909060);
  assert.equal(u32(u8([0, 0, 0, 0]), 0), 0);
  assert.equal(u32(u8([0, 0, 1, 0]), 0), 256);
  assert.equal(u32(u8([0, 1, 0, 0]), 0), 65536);
  assert.equal(u32(u8([255, 255, 255, 255]), 0), 4294967295);
  assert.equal(u32(u8([9, 0, 0, 0, 5]), 1), 5);
  assert.equal(u32(u8([1, 2, 3]), 0), -1);
  assert.equal(u32(u8([1, 2, 3, 4]), 1), -1);
  assert.equal(u32(u8([]), 0), -1);

  const str = (s) => [0, 0, 0, s.length, ...[...s].map((c) => c.charCodeAt(0))];
  const head = (kdfopts = '') => [...[...'openssh-key-v1\0'].map((c) => c.charCodeAt(0)), ...str('none'), ...str('none'), ...str(kdfopts)];
  const key = (type, o = {}) => u8([...head(o.kdfopts), ...[0, 0, 0, o.nkeys ?? 1], ...[0, 0, 0, 99], ...str(type)]);
  assert.equal(opensshType(key('ssh-rsa')), 'ssh-rsa');
  assert.equal(opensshType(key('ecdsa-sha2-nistp256')), 'ecdsa-sha2-nistp256');
  assert.equal(opensshType(key('ssh-rsa', { kdfopts: 'abc' })), 'ssh-rsa', 'key derivation options, not empty');
  assert.equal(opensshType(key('', {})), '');
  assert.equal(opensshType(key('ssh-rsa', { nkeys: 2 })), null);
  assert.equal(opensshType(key('ssh-rsa', { nkeys: 0 })), null);
  const exact = key('ssh-ed25519');
  assert.equal(opensshType(exact), 'ssh-ed25519', 'the type string is the last thing in the file');
  assert.equal(opensshType(exact.slice(0, exact.length - 1)), null, 'one byte short');
  assert.equal(opensshType(u8([...exact.slice(0, 15)])), null);
  assert.equal(opensshType(u8([...[...'openssh-key-v0\0'].map((c) => c.charCodeAt(0)), ...exact.slice(15)])), null);
  assert.equal(opensshType(u8([...exact.slice(0, 15), 0, 0, 0xff, 0xff])), null);
  assert.equal(opensshType(u8([...exact.slice(0, 15), ...str('none'), ...str('none')])), null);
  assert.equal(opensshType(u8([...head(), 0, 0, 0, 1])), null);
  assert.equal(opensshType(u8([...head(), 0, 0, 0, 1, 0, 0, 0, 99, 0xff, 0xff, 0xff, 0xff])), null);
  assert.equal(opensshType(u8([])), null);
});

test('pemBlocks: where each block begins and ends, back to back, nested, and cut off', () => {
  const lines = (t) => t.split('\n');
  const a = pemBlocks(lines('-----BEGIN A-----\nQUJD\n-----END A-----\n-----BEGIN B-----\nREVG\n-----END B-----'));
  assert.deepEqual(a.map((b) => [b.type, b.line, b.last, b.body]), [['A', 1, 3, 'QUJD'], ['B', 4, 6, 'REVG']]);
  const cut = pemBlocks(lines('x\n-----BEGIN A-----\nQUJD\nREVG'));
  assert.deepEqual(cut.map((b) => [b.type, b.line, b.last, b.body]), [['A', 2, 4, 'QUJDREVG']]);
  const nested = pemBlocks(lines('-----BEGIN A-----\nQUJD\n-----BEGIN B-----\nREVG\n-----END B-----'));
  assert.deepEqual(nested.map((b) => [b.type, b.line, b.body]), [['A', 1, 'QUJD'], ['B', 3, 'REVG']]);
  assert.deepEqual(pemBlocks(lines('no blocks here')).length, 0);
  assert.deepEqual(pemBlocks(lines('-----BEGIN A-----\n-----END A-----')).map((b) => [b.line, b.last, b.body]), [[1, 2, '']]);
  assert.deepEqual(pemBlocks(lines('  -----BEGIN A-----  \n  QUJD  \n  -----END A-----')).map((b) => b.body), ['QUJD']);
  assert.equal(pemBlocks(lines('x -----BEGIN A-----')).length, 0);
  assert.equal(pemBlocks(lines('-----BEGIN a-----')).length, 0, 'the type is in capitals');
  // back to back, no blank line between: the second still starts at its own line
  const two = pemBlocks(lines('-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nREVG\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nR0hJ\n-----END CERTIFICATE-----'));
  assert.deepEqual(two.map((b) => b.line), [1, 4, 7]);
  const got = scanText('chain.pem', ['-----BEGIN RSA PRIVATE KEY-----', 'QUJD', '-----END RSA PRIVATE KEY-----', '-----BEGIN RSA PRIVATE KEY-----', 'QUJD', '-----END RSA PRIVATE KEY-----'].join('\n'));
  assert.deepEqual(got.map((f) => f.line), [1, 4]);
});

test('sameBytes compares every byte and the length', () => {
  assert.equal(sameBytes(u8([1, 2]), u8([1, 2])), true);
  assert.equal(sameBytes(u8([1, 2]), u8([1, 3])), false);
  assert.equal(sameBytes(u8([1, 2]), u8([1, 2, 3])), false);
  assert.equal(sameBytes(u8([1, 2, 3]), u8([1, 2])), false);
  assert.equal(sameBytes(u8([]), u8([])), true);
});

test('a certificate that issues another in the bundle is an authority even when it says nothing about it', () => {
  const root = cert({ issuer: 'root', subject: 'root', exts: SEQ() });
  const leaf = cert({ issuer: 'root', subject: 'site', exts: SEQ() });
  const text = pem('CERTIFICATE', leaf) + pem('CERTIFICATE', root);
  const got = scanText('chain.pem', text);
  assert.deepEqual(got.map((f) => f.family), ['p256-leaf-cert', 'p256-ca-cert']);
  assert.deepEqual(got.map((f) => f.deadline), [false, true]);
  assert.deepEqual(scanText('alone.pem', pem('CERTIFICATE', root)).map((f) => f.family), ['p256-leaf-cert'], 'a certificate alone, saying nothing, is not called an authority');
  const twin = scanText('twins.pem', pem('CERTIFICATE', cert({ issuer: 'a', subject: 'b' })) + pem('CERTIFICATE', cert({ issuer: 'a', subject: 'c' })));
  assert.deepEqual(twin.map((f) => f.family), ['p256-leaf-cert', 'p256-leaf-cert']);
  // a bundle where each is the other's issuer by name length only
  const shortName = scanText('x.pem', pem('CERTIFICATE', cert({ issuer: 'ab', subject: 'a' })) + pem('CERTIFICATE', cert({ issuer: 'q', subject: 'abc' })));
  assert.deepEqual(shortName.map((f) => f.family), ['p256-leaf-cert', 'p256-leaf-cert']);
});

test('comments: where a line stops being code', () => {
  assert.equal(codePart('a # b', false), 'a ');
  assert.equal(codePart('#b', false), '');
  assert.equal(codePart('a#b', false), 'a#b');
  assert.equal(codePart('x# b', false), 'x# b');
  assert.equal(codePart('a // b', false), 'a ');
  assert.equal(codePart('//b', false), '');
  assert.equal(codePart('http://b', false), 'http://b');
  assert.equal(codePart('a / b', false), 'a / b');
  assert.equal(codePart('a /b', false), 'a /b');
  assert.equal(codePart('a -- b', true), 'a ');
  assert.equal(codePart('--b', true), '');
  assert.equal(codePart('a --b', true), 'a ');
  assert.equal(codePart('a-- b', true), 'a-- b');
  assert.equal(codePart('a - b', true), 'a - b');
  assert.equal(codePart('a -- b', false), 'a -- b');
  assert.equal(codePart('a --b', false), 'a --b');
  assert.equal(codePart('x = "a # b" # c', false), 'x = "a # b" ');
  assert.equal(codePart("x = 'a // b' // c", false), "x = 'a // b' ");
  assert.equal(codePart('x = `a # b` # c', false), 'x = `a # b` ');
  assert.equal(codePart('x = "a\\" # b"', false), 'x = "a\\" # b"');
  assert.equal(codePart('x = "a\\\\" # c', false), 'x = "a\\\\" ');
  assert.equal(codePart("x = 'a' # c", false), "x = 'a' ");
  assert.equal(codePart('x = "a" # c', false), 'x = "a" ');
  assert.equal(codePart('', false), '');
});

test('block comments: opened, closed, on one line, across lines, back to back', () => {
  assert.deepEqual(stripBlocks('a', false), { text: 'a', open: false });
  assert.deepEqual(stripBlocks('a /* b */ c', false), { text: 'a  c', open: false });
  assert.deepEqual(stripBlocks('a /* b', false), { text: 'a ', open: true });
  assert.deepEqual(stripBlocks('b */ c', true), { text: ' c', open: false });
  assert.deepEqual(stripBlocks('*/ c', true), { text: ' c', open: false });
  assert.deepEqual(stripBlocks('b', true), { text: '', open: true });
  assert.deepEqual(stripBlocks('/**/ c', false), { text: ' c', open: false });
  assert.deepEqual(stripBlocks('/* a */ x /* b */ y', false), { text: ' x  y', open: false });
  assert.deepEqual(stripBlocks('<!-- a --> c', false), { text: ' c', open: false });
  assert.deepEqual(stripBlocks('x <!-- a', false), { text: 'x ', open: true });
  assert.deepEqual(stripBlocks('/* a */', false), { text: '', open: false });
  assert.deepEqual(stripBlocks('/*', false), { text: '', open: true });
  assert.deepEqual(fam('a.js', '/*\n*/ prime256v1\n'), ['2:p256']);
  assert.deepEqual(fam('a.js', '/**/ prime256v1\nprime256v1\n'), ['1:p256', '2:p256']);
  assert.deepEqual(fam('a.js', '/* RSA\nstill RSA\n*/ x\nRSA\n'), ['4:rsa']);
});

test('the multi-line size is looked for in the next three lines and no further', () => {
  const l = (n) => ['algorithm: ECDSA', ...new Array(n).fill('x: 1'), 'size: 256'];
  assert.equal(sizeFamily(l(0), 0), 'p256');
  assert.equal(sizeFamily(l(2), 0), 'p256');
  assert.equal(sizeFamily(l(3), 0), null);
  assert.equal(sizeFamily(['size: 256', 'algorithm: ECDSA'], 1), null);
  assert.equal(sizeFamily(['x', 'algorithm: ECDSA', 'size: 384'], 1), 'ecc');
  assert.equal(sizeFamily(['algorithm: ECDSA'], 0), null);
  assert.equal(sizeFamily(['algorithm: ECDSA', 'size: "256"'], 0), 'p256');
  assert.equal(sizeFamily(['algorithm: ECDSA', 'keySize: 521'], 0), 'ecc');
});

test('lineHits: a named curve wins over the generic word; a hybrid group silences X25519 beside it', () => {
  const ids = (l, s = null) => lineHits(l, s).map((h) => h.join('/'));
  assert.deepEqual(ids('createECDH(c)'), ['ecc/ecc-generic']);
  assert.deepEqual(ids('createECDH("prime256v1")'), ['p256/p256-name']);
  assert.deepEqual(ids('createECDH("secp384r1")'), ['ecc/ecc-curve']);
  assert.deepEqual(ids('ed25519 ECDSA'), ['ecc/ecc-ed']);
  assert.deepEqual(ids('x25519 ECDSA'), ['ecc/ecc-x']);
  assert.deepEqual(ids('X25519MLKEM768:X25519'), []);
  assert.deepEqual(ids('X25519'), ['ecc/ecc-x']);
  assert.deepEqual(ids('algorithm: ECDSA', 'p256'), ['p256/cert-manager-key']);
  assert.deepEqual(ids('algorithm: ECDSA', 'ecc'), ['ecc/ecc-generic', 'ecc/cert-manager-key']);
  assert.deepEqual(ids('nothing here'), []);
});

test('kindOf, and the length of a line a rule will read', () => {
  assert.equal(kindOf('a/README.md'), 'prose');
  assert.equal(kindOf('A.MD'), 'prose');
  assert.equal(kindOf('notes.txt'), 'prose');
  assert.equal(kindOf('x.rst'), 'prose');
  assert.equal(kindOf('k.json'), 'json');
  assert.equal(kindOf('x.js'), 'code');
  assert.equal(kindOf('Makefile'), 'code');
  assert.equal(kindOf('mdx'), 'code');
  assert.equal(kindOf('x.md.bak'), 'code');
  assert.equal(kindOf(5), 'code');
  const pad = (n) => ' '.repeat(n - 10) + 'prime256v1';
  assert.equal(pad(2000).length, 2000);
  assert.deepEqual(fam('a.sh', pad(2000)), ['1:p256']);
  assert.deepEqual(fam('a.sh', pad(2001)), []);
  assert.deepEqual(fam('a.sh', pad(1999)), ['1:p256']);
});

test('a certificate inside a base64 value, and an SSH key beside a skipped line', () => {
  const inner = pem('CERTIFICATE', cert({ issuer: 'r', subject: 'r', exts: SEQ(bcExt(BOOL(true))) }));
  const b64 = btoa(inner);
  assert.deepEqual(fam('s.yaml', `data:\n  tls.crt: ${b64}\n`), ['2:p256-ca-cert']);
  assert.deepEqual(fam('s.yaml', `  "tls.crt": '${b64}'\n`), ['1:p256-ca-cert']);
  assert.deepEqual(fam('s.yaml', `tls.crt: ${b64} trailing\n`), []);
  assert.deepEqual(fam('s.yaml', `tls.crt: ${b64.slice(0, 119)}\n`), []);
  assert.deepEqual(fam('s.yaml', `tls.crt: ${btoa('-----BEGIN '.padEnd(200, 'x'))}\n`), []);
  assert.deepEqual(fam('s.yaml', `tls.crt: ${btoa('x-----BEGIN '.padEnd(200, 'x'))}\n`), []);
  assert.deepEqual(fam('s.yaml', `tls.crt: ${btoa('-----BEGIN'.padEnd(200, 'x'))}\n`), []);
  const blk = '-----BEGIN RSA PRIVATE KEY-----\nQUJD\n-----END RSA PRIVATE KEY-----\nssh-rsa AAAAB3NzaC1yc2EAAAAAAAAAAAAAAAAAAAAA me\n';
  assert.deepEqual(fam('x', blk), ['1:rsa', '4:rsa']);
  assert.deepEqual(fam('x', ' ssh-rsa AAAAB3NzaC1yc2EAAAAAAAAAAAAAAAAAAAAA\n'), ['1:rsa']);
  assert.deepEqual(fam('x', 'xssh-rsa AAAAB3NzaC1yc2EAAAAAAAAAAAAAAAAAAAAA\n').length, 1, 'the word rsa is still a word in code');
});

test('the edges the first mutation run found: length 128, a long length with no content, lines inside a block', () => {
  assert.equal(tlv(u8([1, 0x80, ...new Array(130).fill(0)]), 0, 132), null, '0x80 is the indefinite form, not a short length of 128');
  assert.deepEqual(tlv(u8([1, 0x81, 0]), 0, 3), { tag: 1, start: 3, end: 3 }, 'a long length whose bytes end exactly at the end');
  assert.equal(tlv(u8([1, 0x82, 0]), 0, 3), null);
  const o = (bytes) => oid(u8(bytes), { tag: 6, start: 0, end: bytes.length });
  assert.equal(o([0x50]), '2.0');
  assert.equal(o([0x51]), '2.1');
  assert.equal(o([0x4f]), '1.39');
  assert.equal(o([0x28]), '1.0');
  assert.equal(o([0x27]), '0.39');
  assert.equal(o([0x81, 0x00]), '2.48');
  // a line inside a PEM block is never read as code or as a key, whatever it says
  assert.deepEqual(fam('x.pem', '-----BEGIN CERTIFICATE-----\nprime256v1 here\n-----END CERTIFICATE-----\n'), []);
  assert.deepEqual(fam('x.pem', '-----BEGIN CERTIFICATE-----\nssh-rsa AAAAB3NzaC1yc2EAAAAAAAAAAAAAAAAAAAAA me\n-----END CERTIFICATE-----\n'), []);
  // a certificate hidden in a base64 value: the line is the certificate's, and is not also read as code
  const text = '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n';
  const bytes = [...text].map((c) => c.charCodeAt(0));
  while (bytes.length % 3 !== 0 || bytes.length < 96) bytes.push(0x20);
  bytes.push(0xf9, 0x14, 0x80, 0xfc, 0x00, 0x00);
  const value = btoa(String.fromCharCode(...bytes));
  assert.ok(value.includes('+RSA/'), 'the value holds a word that would be read as RSA if the line were read as code');
  assert.ok(value.length >= 120);
  assert.deepEqual(fam('s.yaml', `data:\n  tls.crt: ${value}\n`), []);
});
