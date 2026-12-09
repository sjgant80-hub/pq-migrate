// Hand-built X.509 v3 certificates (DER) with real structure. Signatures are random bytes.
import { seq, set, ctx, octet, bitstr, int, oid, printable, utf8str, utctime, TRUE, EMPTY, pemLines, tlv } from './der.mjs';
import { spki, sigAlg, fakeSignature } from './keys.mjs';

function name(cn, org) {
  return seq(
    set(seq(oid('2.5.4.6'), printable('US'))),
    set(seq(oid('2.5.4.10'), utf8str(org))),
    set(seq(oid('2.5.4.3'), utf8str(cn))),
  );
}

// Validity strings (UTCTime, YYMMDDHHMMSSZ) drawn from the seed.
export function validity(rng) {
  const y = rng.range(25, 27);
  const pad = (n) => String(n).padStart(2, '0');
  const start = `${pad(y)}${pad(rng.range(1, 12))}${pad(rng.range(1, 28))}000000Z`;
  const end = `${pad(y + rng.range(1, 3))}${pad(rng.range(1, 12))}${pad(rng.range(1, 28))}235959Z`;
  return { nb: start, na: end };
}

// o = { key, issuerKey, cn, issuer, org, ca, nb, na }
export function buildCert(rng, o) {
  const serial = rng.bytes(16);
  serial[0] &= 0x7f;
  if (serial[0] === 0) serial[0] = 1;
  const bc = seq(oid('2.5.29.19'), TRUE, octet(seq(o.ca ? TRUE : EMPTY)));
  const ku = o.ca
    ? bitstr(Uint8Array.of(0x06), 1)
    : bitstr(Uint8Array.of(o.key.kind === 'rsa' ? 0xa0 : 0x80), o.key.kind === 'rsa' ? 5 : 7);
  const kuExt = seq(oid('2.5.29.15'), TRUE, octet(ku));
  const tbs = seq(
    ctx(0, int(Uint8Array.of(2))),
    tlv(0x02, serial),
    sigAlg(o.issuerKey),
    name(o.issuer, o.org),
    seq(utctime(o.nb), utctime(o.na)),
    name(o.cn, o.org),
    spki(o.key),
    ctx(3, seq(bc, kuExt)),
  );
  const der = seq(tbs, sigAlg(o.issuerKey), fakeSignature(rng, o.issuerKey));
  return { der, lines: pemLines('CERTIFICATE', der), key: o.key, ca: o.ca };
}

// Family for a certificate: key type + CA flag.
export function certFamily(key, ca) {
  if (key.kind === 'rsa') return 'rsa-cert';
  if (key.kind === 'p384') return 'ecc-cert';
  return ca ? 'p256-ca-cert' : 'p256-leaf-cert';
}
