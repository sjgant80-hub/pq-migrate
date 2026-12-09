// pq-agility — the one place a program says which key agreement it uses. A migration installs this folder; the program
// asks it for TLS groups and for a key-establishment (generate, encapsulate, decapsulate), and suite.json says which
// primitive stands behind them. The next upgrade is a change to suite.json, not to the program.
//
// What it holds (Node's own OpenSSL, nothing downloaded):
//   x25519-mlkem768   X25519 and ML-KEM-768 together; the key is made from BOTH secrets, so it falls only if both do
//   x25519-mlkem1024  the same with ML-KEM-1024
// The combiner is SHA3-256 over a label, both secrets, both ciphertexts and the X25519 public key, in the manner of the
// X-Wing proposal. It is modelled on X-Wing, not X-Wing: do not expect it to interoperate with another library.
//
// It fails closed: a malformed key or ciphertext throws. It never falls back to a single primitive, and it has no
// classical-only key agreement to fall back to. Pure of the network; reads suite.json once.
import { createHash, createPublicKey, createPrivateKey, diffieHellman, encapsulate, decapsulate, generateKeyPairSync } from 'node:crypto';
import { readFileSync } from 'node:fs';

export const HYBRID = Object.freeze(['X25519MLKEM768', 'SecP384r1MLKEM1024']);
export const CLASSICAL_OK = Object.freeze(['X25519']);
export const KEMS = Object.freeze({ 'x25519-mlkem768': 'ml-kem-768', 'x25519-mlkem1024': 'ml-kem-1024' });
const DATE = /^\d{4}-\d{2}-\d{2}$/;
const X_PUB = 44, X_SEC = 48;   // an X25519 key in DER: the public (SPKI) and the private (PKCS#8) are this long
const LABEL = 'pq-agility/hybrid-kem/1';

/** the suite as written in suite.json */
export const suite = JSON.parse(readFileSync(new URL('./suite.json', import.meta.url), 'utf8'));

/** tlsGroups(s, today) → the group list to hand to TLS ("X25519MLKEM768:X25519"), or a throw saying what is wrong with the suite */
export function tlsGroups(s = suite, today = new Date().toISOString().slice(0, 10)) {
  const g = s && s.tls && s.tls.groups;
  if (!Array.isArray(g) || g.length === 0 || !g.every((x) => typeof x === 'string')) throw new Error('suite.tls.groups must list at least one group');
  if (!HYBRID.includes(g[0])) throw new Error('the first TLS group must be a hybrid: ' + HYBRID.join(', '));
  for (const x of g) {
    if (HYBRID.includes(x)) continue;
    if (!CLASSICAL_OK.includes(x)) throw new Error(x + ' is not allowed in suite.tls.groups: a hybrid, or ' + CLASSICAL_OK.join(', ') + ' with an end date');
    const until = s.tls.classicUntil;
    if (typeof until !== 'string' || !DATE.test(until) || !(today < until)) throw new Error('a classical group needs suite.tls.classicUntil, a date that has not passed');
  }
  return g.join(':');
}

const combine = (ssM, ssX, ctX, pkX, ctM) => createHash('sha3-256').update(LABEL).update(ssM).update(ssX).update(ctX).update(pkX).update(ctM).digest();
const buf = (x, what) => { if (!(x instanceof Uint8Array)) throw new Error(what + ' must be bytes'); return Buffer.from(x); };
const der = (key, type) => key.export({ format: 'der', type });

/** makeKem(s) → { id, generate, encapsulate, decapsulate } for the suite's kem, or a throw if the suite names none we hold */
export function makeKem(s = suite) {
  const id = s && s.kem && s.kem.id;
  const alg = typeof id === 'string' && Object.hasOwn(KEMS, id) ? KEMS[id] : undefined;
  if (alg === undefined) throw new Error('suite.kem.id must be one of ' + Object.keys(KEMS).join(', '));
  return Object.freeze({
    id,
    generate() {
      const x = generateKeyPairSync('x25519'), k = generateKeyPairSync(alg);
      return { publicKey: Buffer.concat([der(x.publicKey, 'spki'), der(k.publicKey, 'spki')]), secretKey: Buffer.concat([der(x.privateKey, 'pkcs8'), der(k.privateKey, 'pkcs8')]) };
    },
    encapsulate(publicKey) {
      const pk = buf(publicKey, 'the public key');
      if (pk.length <= X_PUB) throw new Error('public key too short');
      const pkX = pk.subarray(0, X_PUB);
      const theirX = createPublicKey({ key: pkX, format: 'der', type: 'spki' });
      const theirM = createPublicKey({ key: pk.subarray(X_PUB), format: 'der', type: 'spki' });
      if (theirX.asymmetricKeyType !== 'x25519' || theirM.asymmetricKeyType !== alg) throw new Error('public key is not ' + id);
      if (!der(theirM, 'spki').equals(pk.subarray(X_PUB))) throw new Error('public key is not in its canonical form');
      const eph = generateKeyPairSync('x25519');
      const ssX = diffieHellman({ privateKey: eph.privateKey, publicKey: theirX });
      const sealed = encapsulate(theirM);
      const ctX = der(eph.publicKey, 'spki');
      return { ciphertext: Buffer.concat([ctX, sealed.ciphertext]), sharedSecret: combine(sealed.sharedKey, ssX, ctX, pkX, sealed.ciphertext) };
    },
    decapsulate(secretKey, ciphertext) {
      const sk = buf(secretKey, 'the secret key'), ct = buf(ciphertext, 'the ciphertext');
      if (sk.length <= X_SEC || ct.length <= X_PUB) throw new Error('key or ciphertext too short');
      const mine = createPrivateKey({ key: sk.subarray(0, X_SEC), format: 'der', type: 'pkcs8' });
      const mineM = createPrivateKey({ key: sk.subarray(X_SEC), format: 'der', type: 'pkcs8' });
      if (mine.asymmetricKeyType !== 'x25519' || mineM.asymmetricKeyType !== alg) throw new Error('secret key is not ' + id);
      const ctX = ct.subarray(0, X_PUB), ctM = ct.subarray(X_PUB);
      const theirX = createPublicKey({ key: ctX, format: 'der', type: 'spki' });
      if (theirX.asymmetricKeyType !== 'x25519') throw new Error('ciphertext does not start with an X25519 key');
      const ssX = diffieHellman({ privateKey: mine, publicKey: theirX });
      const pkX = der(createPublicKey(mine), 'spki');
      return combine(decapsulate(mineM, ctM), ssX, ctX, pkX, ctM);
    },
  });
}

/** the kem the suite names */
export const kem = makeKem(suite);
export default Object.freeze({ HYBRID, CLASSICAL_OK, KEMS, suite, tlsGroups, makeKem, kem });
