// Key objects from the real pool, plus SPKI, private-key, CSR and OpenSSH encodings.
import { P256_POINTS, P384_POINTS, RSA_MODULI } from './pool.mjs';
import { seq, set, ctx, octet, bitstr, int, oid, NULL, EMPTY, tlv, ascii, hexToBytes, concat, printable, utf8str, pemLines, u8 } from './der.mjs';

export const OID = {
  ecPub: '1.2.840.10045.2.1', p256: '1.2.840.10045.3.1.7', p384: '1.3.132.0.34',
  rsaEnc: '1.2.840.113549.1.1.1', sha256Rsa: '1.2.840.113549.1.1.11',
  ecdsaSha256: '1.2.840.10045.4.3.2', ecdsaSha384: '1.2.840.10045.4.3.3',
};
const E65537 = Uint8Array.of(1, 0, 1);

// key = { kind: 'p256'|'p384'|'rsa', pt?: hex, n?: hex, bits? }
export function pickKey(rng, kind) {
  if (kind === 'p256') return { kind, pt: rng.pick(P256_POINTS) };
  if (kind === 'p384') return { kind, pt: rng.pick(P384_POINTS) };
  const m = rng.pick(RSA_MODULI);
  return { kind: 'rsa', n: m.n, bits: m.bits };
}

export function spki(key) {
  if (key.kind === 'rsa') {
    return seq(seq(oid(OID.rsaEnc), NULL),
      tlv(0x03, concat(Uint8Array.of(0), seq(int(hexToBytes(key.n)), int(E65537)))));
  }
  const curve = key.kind === 'p256' ? OID.p256 : OID.p384;
  return seq(seq(oid(OID.ecPub), oid(curve)), tlv(0x03, concat(Uint8Array.of(0), hexToBytes(key.pt))));
}

export function sigOidFor(issuerKey) {
  if (issuerKey.kind === 'p256') return [OID.ecdsaSha256, false];
  if (issuerKey.kind === 'p384') return [OID.ecdsaSha384, false];
  return [OID.sha256Rsa, true];
}

export function sigAlg(issuerKey) {
  const [o, withNull] = sigOidFor(issuerKey);
  return seq(oid(o), withNull ? NULL : EMPTY);
}

export function fakeSignature(rng, issuerKey) {
  if (issuerKey.kind === 'rsa') return bitstr(rng.bytes(issuerKey.bits / 8));
  const n = issuerKey.kind === 'p256' ? 32 : 48;
  return bitstr(seq(int(rng.bytes(n)), int(rng.bytes(n))));
}

// Private-key PEMs. Returns { label, lines, family }.
export function privateKeyPem(rng, key, style) {
  const d = (n) => rng.bytes(n);
  if (key.kind === 'rsa') {
    const nb = hexToBytes(key.n);
    const half = nb.length / 2;
    const pk1 = seq(int(Uint8Array.of(0)), int(nb), int(E65537), int(d(nb.length)),
      int(d(half)), int(d(half)), int(d(half)), int(d(half)), int(d(half)));
    if (style === 'pkcs1') return { label: 'RSA PRIVATE KEY', lines: pemLines('RSA PRIVATE KEY', pk1), family: 'rsa' };
    const p8 = seq(int(Uint8Array.of(0)), seq(oid(OID.rsaEnc), NULL), octet(pk1));
    return { label: 'PRIVATE KEY', lines: pemLines('PRIVATE KEY', p8), family: 'rsa' };
  }
  const curve = key.kind === 'p256' ? OID.p256 : OID.p384;
  const n = key.kind === 'p256' ? 32 : 48;
  const pt = hexToBytes(key.pt);
  const sec1Core = [int(Uint8Array.of(1)), octet(d(n))];
  const fam = key.kind === 'p256' ? 'p256' : 'ecc';
  if (style === 'sec1') {
    const sec1 = seq(...sec1Core, ctx(0, oid(curve)), ctx(1, bitstr(pt)));
    return { label: 'EC PRIVATE KEY', lines: pemLines('EC PRIVATE KEY', sec1), family: fam };
  }
  const sec1NoParams = seq(...sec1Core, ctx(1, bitstr(pt)));
  const p8 = seq(int(Uint8Array.of(0)), seq(oid(OID.ecPub), oid(curve)), octet(sec1NoParams));
  return { label: 'PRIVATE KEY', lines: pemLines('PRIVATE KEY', p8), family: fam };
}

export function csrPem(rng, key, cn) {
  const info = seq(int(Uint8Array.of(0)),
    seq(set(seq(oid('2.5.4.3'), utf8str(cn)))), spki(key), tlv(0xa0, EMPTY));
  const sigOid = key.kind === 'rsa' ? OID.sha256Rsa : (key.kind === 'p256' ? OID.ecdsaSha256 : OID.ecdsaSha384);
  const alg = seq(oid(sigOid), key.kind === 'rsa' ? NULL : EMPTY);
  const sig = key.kind === 'rsa' ? bitstr(rng.bytes(key.bits / 8)) : bitstr(seq(int(rng.bytes(32)), int(rng.bytes(32))));
  return pemLines('CERTIFICATE REQUEST', seq(info, alg, sig));
}

function sshStr(bytes) {
  const n = bytes.length;
  return concat(Uint8Array.of((n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255), u8(bytes));
}

export function sshLine(rng, kind, comment) {
  const b64 = (x) => { let s = ''; for (const c of x) s += String.fromCharCode(c); return btoa(s); };
  if (kind === 'ecdsa256') {
    const pt = hexToBytes(rng.pick(P256_POINTS));
    const blob = concat(sshStr(ascii('ecdsa-sha2-nistp256')), sshStr(ascii('nistp256')), sshStr(pt));
    return `ecdsa-sha2-nistp256 ${b64(blob)} ${comment}`;
  }
  if (kind === 'rsa') {
    const m = rng.pick(RSA_MODULI);
    const nb = hexToBytes(m.n);
    const blob = concat(sshStr(ascii('ssh-rsa')), sshStr(E65537), sshStr(concat(Uint8Array.of(0), nb)));
    return `ssh-rsa ${b64(blob)} ${comment}`;
  }
  const blob = concat(sshStr(ascii('ssh-ed25519')), sshStr(rng.bytes(32)));
  return `ssh-ed25519 ${b64(blob)} ${comment}`;
}
