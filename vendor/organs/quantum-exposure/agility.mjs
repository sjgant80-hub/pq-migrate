// agility.mjs — crypto-agility as an organ: every crypto call goes through one suite of named genes, so moving from a
// broken primitive to a safe one is a gene flip, not surgery.
//
// A suite names one primitive per gene. The code that does the crypto reads the suite and never names an algorithm
// itself (the tools/agility.mjs hands do the work with node:crypto). So when a primitive falls, one gene changes and
// every caller moves with it.
//   GENES                      hash · aead · kem · sig · kdf · tls
//   FIT                        which primitives each gene may hold
//   SAFE_SUITE                 the post-quantum suite: SHA-256, AES-256-GCM, ML-KEM-768, ML-DSA-65, HKDF-SHA256, X25519MLKEM768
//   flip(suite, gene, id, opts) → { ok, suite, why }   refuses a primitive that does not fit the gene, and a RED one
//                                                      unless opts.legacyUntil names a date before the deadline (2030)
//   audit(suite, today)        → [{ gene, id, bucket, ok, why }]   what each gene stands on, and whether it may
//   plan(from, to)             → [{ gene, from, to }]   the flips that take one suite to another
// Pure and total.
import { classify } from './primitives.mjs';

const f = Object.freeze;
export const GENES = f(['hash', 'aead', 'kem', 'sig', 'kdf', 'tls']);
export const FIT = f({
  hash: f(['sha-256', 'sha-384', 'sha-512', 'sha3', 'blake2', 'blake3', 'sha1', 'md5']),
  aead: f(['aes-256', 'chacha20-poly1305', 'xsalsa20-poly1305', 'aes-128', 'aes-192', '3des', 'rc4']),
  kem: f(['ml-kem', 'x25519', 'x448', 'ecdh', 'dh', 'rsa-oaep', 'nacl-box']),
  sig: f(['ml-dsa', 'slh-dsa', 'ed25519', 'ed448', 'ecdsa', 'rsa-pss', 'rsa-pkcs1', 'dsa']),
  kdf: f(['hkdf-sha256', 'pbkdf2-sha256', 'scrypt', 'argon2', 'pbkdf2-sha1']),
  tls: f(['tls-pq-hybrid', 'tls-classic']),
});
export const SAFE_SUITE = f({ hash: 'sha-256', aead: 'aes-256', kem: 'ml-kem', sig: 'ml-dsa', kdf: 'hkdf-sha256', tls: 'tls-pq-hybrid' });
export const LEGACY_LIMIT = '2030-01-01';   // after this a RED primitive may not be held even as legacy (NIST deprecation)

const isObj = (x) => x !== null && typeof x === 'object' && !Array.isArray(x);
const DATE = /^\d{4}-\d{2}-\d{2}$/;

/** flip(suite, gene, id, opts) → a new suite with one gene changed, or the reason it may not change. */
export function flip(suite, gene, id, opts) {
  if (!isObj(suite)) return { ok: false, suite: null, why: 'a suite is an object of genes' };
  if (!GENES.includes(gene)) return { ok: false, suite, why: 'no gene called ' + String(gene).slice(0, 40) };
  if (typeof id !== 'string' || !FIT[gene].includes(id)) return { ok: false, suite, why: String(id).slice(0, 40) + ' does not fit the ' + gene + ' gene' };
  const c = classify(id), until = isObj(opts) && typeof opts.legacyUntil === 'string' && DATE.test(opts.legacyUntil) ? opts.legacyUntil : null;
  if (c.bucket === 'RED' && !(until && until < LEGACY_LIMIT)) return { ok: false, suite, why: id + ' is RED (' + c.why + '): held only as legacy, with an end date before ' + LEGACY_LIMIT };
  const next = { ...suite, [gene]: id };
  if (c.bucket === 'RED') next['legacy.' + gene] = until; else delete next['legacy.' + gene];
  return { ok: true, suite: next, why: c.bucket === 'RED' ? id + ' held as legacy until ' + until : id + ' is ' + c.bucket };
}

/** audit(suite, today) → each gene's primitive and whether it may stand today. */
export function audit(suite, today) {
  const s = isObj(suite) ? suite : {}, day = typeof today === 'string' && DATE.test(today) ? today : null;
  return GENES.map((gene) => {
    const id = typeof s[gene] === 'string' ? s[gene] : null, c = classify(id), legacy = s['legacy.' + gene];
    if (!id || !FIT[gene].includes(id)) return { gene, id, bucket: 'AMBER', ok: false, why: 'no primitive that fits this gene' };
    if (c.bucket !== 'RED') return { gene, id, bucket: c.bucket, ok: c.bucket === 'GREEN', why: c.why };
    const live = typeof legacy === 'string' && DATE.test(legacy) && legacy < LEGACY_LIMIT && day !== null && day < legacy;
    return { gene, id, bucket: 'RED', ok: live, why: live ? 'legacy until ' + legacy + ': ' + c.why : 'RED with no live legacy date: ' + c.why };
  });
}

/** plan(from, to) → the gene flips that take one suite to the other. */
export function plan(from, to) {
  const a = isObj(from) ? from : {}, b = isObj(to) ? to : {};
  return GENES.filter((g) => a[g] !== b[g] && typeof b[g] === 'string').map((g) => ({ gene: g, from: typeof a[g] === 'string' ? a[g] : null, to: b[g] }));
}

export default f({ GENES, FIT, SAFE_SUITE, LEGACY_LIMIT, flip, audit, plan });
