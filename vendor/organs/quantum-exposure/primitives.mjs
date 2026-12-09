// primitives.mjs — what a quantum computer breaks, and what it does not. One table, one ruling per primitive.
//
// A quantum computer breaks ONE thing: public-key cryptography built on factoring or the discrete logarithm (Shor's
// algorithm). That is RSA, DSA, Diffie-Hellman and every elliptic curve, Ed25519 and X25519 included: modern is not
// post-quantum. Hashes, AES and secrets that never leave are not broken (Grover's algorithm gives little real advantage
// against AES, NIST says). So every primitive is one of three:
//   RED    rests on what Shor breaks, or is already broken without any quantum computer (SHA-1, MD5, DES, RC4)
//   GREEN  survives: hashes from SHA-256 up, AES-256, HMAC with a strong hash, password hashing, ML-KEM, ML-DSA,
//          SLH-DSA, a TLS handshake that mixes in ML-KEM
//   AMBER  verify before trusting: AES-128 (secure per NIST; held back by policy for secrets meant to last), a size the
//          code does not show, anything not
//          positively identified, a private key committed to a repository, the one-way seam
//   classify(id) → { id, bucket, family, why, migrate }      an id it does not know is AMBER, never GREEN
//   BUCKETS, AXES, PRIMITIVES (frozen)
// Pure, frozen, and total: nothing here throws.

const f = Object.freeze;
export const BUCKETS = f(['GREEN', 'AMBER', 'RED']);
// integrity: is it tamper-evident · identity: who signed, who is talking · confidentiality: is it secret
export const AXES = f(['integrity', 'identity', 'confidentiality']);

const KEX = 'ML-KEM-768 (in TLS: the X25519MLKEM768 hybrid)';
const SIG = 'ML-DSA-65, or SLH-DSA where a signature must outlive every assumption';
const shor = (why, migrate) => ({ bucket: 'RED', family: 'shor', why, migrate });
const broken = (why, migrate) => ({ bucket: 'RED', family: 'classical', why, migrate });
const safe = (why, family = 'symmetric-or-hash') => ({ bucket: 'GREEN', family, why, migrate: null });
const check = (why, migrate) => ({ bucket: 'AMBER', family: 'verify', why, migrate });

export const PRIMITIVES = f(Object.fromEntries(Object.entries({
  rsa: shor('factoring: Shor breaks it', SIG + ' for signatures; ' + KEX + ' for encryption'),
  'rsa-oaep': shor('RSA encryption: Shor breaks it, and what it locked can be read later', KEX),
  'rsa-pss': shor('RSA signature: Shor breaks it', SIG),
  'rsa-pkcs1': shor('RSA signature or encryption: Shor breaks it', SIG + ' / ' + KEX),
  dsa: shor('discrete logarithm: Shor breaks it', SIG),
  dh: shor('finite-field Diffie-Hellman: Shor breaks it, and recorded sessions can be read later', KEX),
  ecdh: shor('elliptic-curve key exchange: Shor breaks it, and recorded sessions can be read later', KEX),
  ecdsa: shor('elliptic-curve signature: Shor breaks it', SIG),
  'p-256': shor('NIST curve P-256: Shor breaks every elliptic curve', SIG + ' / ' + KEX),
  'p-384': shor('NIST curve P-384: Shor breaks every elliptic curve', SIG + ' / ' + KEX),
  'p-521': shor('NIST curve P-521: Shor breaks every elliptic curve', SIG + ' / ' + KEX),
  secp256k1: shor('the Bitcoin curve: Shor breaks every elliptic curve', SIG),
  ed25519: shor('Ed25519 is a discrete-log signature: modern, and Shor still breaks it', SIG),
  ed448: shor('Ed448 is a discrete-log signature: Shor breaks it', SIG),
  x25519: shor('X25519 is a discrete-log key exchange: modern, and Shor still breaks it', KEX),
  x448: shor('X448 is a discrete-log key exchange: Shor breaks it', KEX),
  'bls12-381': shor('a pairing curve (BLS signatures): Shor breaks it', SIG),
  pgp: shor('PGP keys are RSA or elliptic-curve: Shor breaks them', SIG + ' / ' + KEX),
  'x509-classic': shor('a certificate signed with RSA or ECDSA: Shor breaks the signature', SIG),
  'jwt-rs': shor('a JWT signed RS256/RS384/RS512: RSA, Shor breaks it', SIG + ', or HS256 with a strong shared key'),
  'jwt-es': shor('a JWT signed ES256/ES384: ECDSA, Shor breaks it', SIG + ', or HS256 with a strong shared key'),
  'jwt-ps': shor('a JWT signed PS256: RSA-PSS, Shor breaks it', SIG + ', or HS256 with a strong shared key'),
  'jwt-eddsa': shor('a JWT signed EdDSA: Ed25519, Shor breaks it', SIG + ', or HS256 with a strong shared key'),
  'ssh-rsa': shor('an RSA SSH key: Shor breaks it', 'an SSH key with a post-quantum key exchange (sntrup761 or mlkem768 hybrid)'),
  'ssh-ed25519': shor('an Ed25519 SSH key: Shor breaks it', 'an SSH key with a post-quantum key exchange (sntrup761 or mlkem768 hybrid)'),
  'ssh-ecdsa': shor('an ECDSA SSH key: Shor breaks it', 'an SSH key with a post-quantum key exchange (sntrup761 or mlkem768 hybrid)'),
  'tls-classic': shor('a TLS handshake on X25519, P-256 or RSA alone: recorded today, readable once Shor runs', 'a TLS stack and server that agree on X25519MLKEM768'),
  'dtls-webrtc': shor('WebRTC agrees its keys with elliptic-curve DTLS: recorded calls can be read later', KEX + ' around the media keys, when browsers offer it'),
  'nacl-box': shor('NaCl box is X25519 key exchange: Shor breaks it', KEX),
  'nacl-sign': shor('NaCl sign is Ed25519: Shor breaks it', SIG),
  sha1: broken('SHA-1: collisions are already practical (2017), no quantum computer needed', 'SHA-256 or SHA-3'),
  md5: broken('MD5: broken for decades, no quantum computer needed', 'SHA-256 or SHA-3'),
  des: broken('DES: a 56-bit key, broken by brute force today', 'AES-256'),
  '3des': broken('3DES: retired, 64-bit blocks', 'AES-256'),
  rc4: broken('RC4: broken, biased output', 'AES-256-GCM or ChaCha20-Poly1305'),
  'git-sha1': broken('git names commits by SHA-1 (hardened with collision detection); a commit id is not a strong seal', 'seal on SHA-256 of the content (as SEAL.json does); git\'s SHA-256 object format when the host supports it'),
  'sha-256': safe('SHA-256: Grover leaves about 128 bits, which is safe'),
  'sha-384': safe('SHA-384: safe'),
  'sha-512': safe('SHA-512: safe'),
  sha3: safe('SHA-3: safe'),
  blake2: safe('BLAKE2: safe'),
  blake3: safe('BLAKE3: safe'),
  'aes-256': safe('AES-256: Grover leaves about 128 bits, which is safe'),
  'aes-192': safe('AES-192: NIST rates it security category 3, safe'),
  'chacha20-poly1305': safe('ChaCha20-Poly1305 with a 256-bit key: safe'),
  'xsalsa20-poly1305': safe('XSalsa20-Poly1305 (NaCl secretbox) with a 256-bit key: safe'),
  'hmac-sha256': safe('HMAC-SHA256 with a strong key: safe'),
  'hmac-sha384': safe('HMAC-SHA384: safe'),
  'hmac-sha512': safe('HMAC-SHA512: safe'),
  'hkdf-sha256': safe('HKDF-SHA256: safe'),
  'pbkdf2-sha256': safe('PBKDF2-SHA256: safe against quantum; only as strong as the password'),
  scrypt: safe('scrypt: safe against quantum; only as strong as the password'),
  argon2: safe('Argon2: safe against quantum; only as strong as the password'),
  bcrypt: safe('bcrypt: safe against quantum; only as strong as the password'),
  'sri-sha256': safe('a subresource integrity hash (SHA-256): the file is checked by its hash'),
  'sri-sha384': safe('a subresource integrity hash (SHA-384): the file is checked by its hash'),
  'sri-sha512': safe('a subresource integrity hash (SHA-512): the file is checked by its hash'),
  'jwt-hs': safe('a JWT signed HS256 (HMAC): a shared key, nothing Shor breaks; only as strong as the key'),
  'ml-kem': safe('ML-KEM (FIPS 203): built to survive a quantum computer', 'post-quantum'),
  'ml-dsa': safe('ML-DSA (FIPS 204): built to survive a quantum computer', 'post-quantum'),
  'slh-dsa': safe('SLH-DSA (FIPS 205): hash-based, built to survive a quantum computer', 'post-quantum'),
  'tls-pq-hybrid': safe('a TLS handshake on X25519MLKEM768: a recorded session stays secret unless both halves fall', 'post-quantum'),
  'aes-128': check('AES-128: NIST says it stays secure for decades (Grover gives little real advantage); held AMBER by policy, so secrets meant to last move to AES-256', 'AES-256'),
  'hmac-md5': check('HMAC-MD5 is not practically broken as a MAC (RFC 6151), but it carries MD5: retire it', 'HMAC-SHA256'),
  'aes-unknown': check('AES, but the key length is not shown where it is used: verify it is 256', 'AES-256, stated where the key is made'),
  'hmac-sha1': check('HMAC-SHA1 is not broken as a MAC, but it carries SHA-1: retire it', 'HMAC-SHA256'),
  'pbkdf2-sha1': check('PBKDF2 over SHA-1: not broken as a KDF, but move to SHA-256', 'PBKDF2-SHA256'),
  'private-key-file': check('a private key is committed to a repository: whatever it is, it is no longer private', 'revoke it, remove it from the history, and keep keys outside every repository'),
  seam: check('the one-way seam: zero bits leave by construction, so no hardness assumption is involved (information-theoretic in kind); that it holds end to end is not proven until its sealed run passes', 'run the seam\'s sealed test (the planted leaks); GREEN when it passes'),
  unknown: check('not positively identified: verify what it is before trusting it', 'name the primitive'),
}).map(([id, v]) => [id, f({ id, ...v })])));

/** classify(id) → the ruling for a primitive id. An id not in the table is AMBER: unknown is never safe. */
export function classify(id) {
  return typeof id === 'string' && Object.hasOwn(PRIMITIVES, id) ? PRIMITIVES[id] : f({ ...PRIMITIVES.unknown, id: typeof id === 'string' ? id.slice(0, 80) : 'unknown' });
}

export default f({ BUCKETS, AXES, PRIMITIVES, classify });
