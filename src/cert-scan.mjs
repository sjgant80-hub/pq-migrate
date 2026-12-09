// cert-scan.mjs — the P-256 and certificate-chain lens. Reads a file as text and says where a lock a quantum computer
// breaks is held, with extra care for certificates: it opens the certificate (DER), says which key it holds, and says
// whether the certificate is a certificate authority, because that is what Chrome's 15 March 2027 rule turns on.
//
//   scanText(path, text)     → [{ path, line, family, id, via, deadline }]   one finding per (line, family), never the raw line
//   scanFiles(files)         → the findings of { path: text }, in path then line order
//   parseCert(bytes)         → { key, ca, hasBasicConstraints, issuer, subject } | null     the certificate's own facts
//   chains(findings)         → per file: the certificates found, and whether the file's chain trips the deadline
//   DEADLINE                 → what Chrome said, who said it, and what it does not say
//   RULES                    → the line rules, each with a line it must find and a line it must leave alone
//
// Families: p256-ca-cert (a certificate authority holding a P-256 key: the deadline), p256-leaf-cert (a site
// certificate with a P-256 key: not touched by the deadline, still breakable), rsa-cert, ecc-cert; and, for everything
// that is not a certificate: p256, rsa, ecc, legacy. A SAFE primitive (SHA-256, AES-256, a post-quantum hybrid) has no
// rule, so it is never flagged. Pure and total: any text in, findings out, never a throw. No imports: runs in a page.

export const DEADLINE = Object.freeze({
  date: '2027-03-15',
  rule: 'Chrome intends to stop trusting certificate authority keys that use ECDSA P-256 (secp256r1)',
  scope: 'a CA certificate (root or subordinate) with a P-256 key anywhere in the chain; a site certificate with a P-256 key is not affected at this time',
  announced: '2026-12-03',
});

export const FAMILY_LIST = Object.freeze(['p256-ca-cert', 'p256-leaf-cert', 'rsa-cert', 'ecc-cert', 'p256', 'rsa', 'ecc', 'legacy']);

// ---------- DER, read so that anything missing is simply absent ----------
/** tlv(b, o, end) → the tag-length-value at offset o inside [o, end) as { tag, start, end }, or null when it does not fit */
export function tlv(b, o, end) {
  if (o + 2 > end) return null;
  let len = b[o + 1], p = o + 2;
  if (len >= 128) {
    const n = len - 128;
    if (n < 1 || n > 4 || p + n > end) return null;
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + b[p + i];
    p += n;
  }
  return p + len > end ? null : { tag: b[o], start: p, end: p + len };
}
/** kids(b, node) → the nodes inside node, or [] when node is missing or does not parse cleanly */
export function kids(b, n) {
  const out = [];
  const end = n ? n.end : 0;
  for (let o = n ? n.start : 0; o < end;) {
    const t = tlv(b, o, end);
    if (t === null) return [];
    out.push(t);
    o = t.end;
  }
  return out;
}
/** seq(b, node) → the children of node when it is a SEQUENCE, else [] */
export const seq = (b, n) => (n && n.tag === 0x30 ? kids(b, n) : []);
/** oid(b, node) → '1.2.840.10045.3.1.7' for an OBJECT IDENTIFIER node, else null */
export function oid(b, n) {
  if (!n || n.tag !== 6 || n.end === n.start) return null;
  const parts = [];
  let v = 0;
  for (let i = n.start; i < n.end; i++) {
    v = v * 128 + (b[i] & 127);
    if ((b[i] & 128) === 0) { parts.push(v); v = 0; }
  }
  // the first byte holds the first two arcs: 40 * first + second, with the first arc at most 2
  const arc = Math.min(Math.floor(parts[0] / 40), 2);
  return [arc, parts[0] - 40 * arc].concat(parts.slice(1)).join('.');
}
/** intBits(b, node) → the size in bits of an INTEGER node, leading zero bytes not counted */
export function intBits(b, n) {
  let s = n.start;
  while (s < n.end - 1 && b[s] === 0) s++;
  return n.end === n.start ? 0 : (n.end - s - 1) * 8 + (32 - Math.clz32(b[s]));
}

const KEYS = Object.freeze({
  '1.2.840.10045.2.1': 'ec', '1.2.840.113549.1.1.1': 'rsa', '1.2.840.113549.1.1.10': 'rsa', '1.2.840.10040.4.1': 'dsa',
  '1.3.101.112': 'ed25519', '1.3.101.113': 'ed448', '1.3.101.110': 'x25519', '1.3.101.111': 'x448',
});
const CURVES = Object.freeze({ '1.2.840.10045.3.1.7': 'p256', '1.3.132.0.34': 'p384', '1.3.132.0.35': 'p521', '1.3.132.0.10': 'secp256k1' });

// an AlgorithmIdentifier { oid, params }: { type, curve, bits: 0 } or null when it names no key type we know
function algKey(b, alg) {
  const [algId, params] = seq(b, alg || null);
  const type = KEYS[oid(b, algId)];
  return type === undefined ? null : { type, curve: type === 'ec' ? CURVES[oid(b, params)] || 'other' : null, bits: 0 };
}
// a SubjectPublicKeyInfo { AlgorithmIdentifier, BIT STRING }; an RSA key is opened for its size
function spkiKey(b, n) {
  const [alg, key] = seq(b, n);
  const k = algKey(b, alg);
  if (k === null || k.type !== 'rsa') return k;
  const [modulus] = seq(b, key && key.tag === 3 ? tlv(b, key.start + 1, key.end) : null);
  return { ...k, bits: modulus && modulus.tag === 2 ? intBits(b, modulus) : 0 };
}
const publicKeyOf = (b) => spkiKey(b, tlv(b, 0, b.length));
// a PKCS#10 request { info { version, subject, spki, ... }, ... }
const csrKey = (b) => spkiKey(b, seq(b, seq(b, tlv(b, 0, b.length))[0])[2]);
// a PKCS#8 private key { version, AlgorithmIdentifier, key }
const pkcs8Key = (b) => algKey(b, seq(b, tlv(b, 0, b.length))[1]);
// a SEC1 'EC PRIVATE KEY' { version, privateKey, [0] curve oid, [1] public key }
function sec1Key(b) {
  const params = seq(b, tlv(b, 0, b.length)).find((p) => p.tag === 0xa0);
  return { type: 'ec', curve: CURVES[oid(b, params ? tlv(b, params.start, params.end) : null)] || 'other', bits: 0 };
}

/** parseCert(bytes) → the certificate's key and whether it is a certificate authority; null if it cannot be read */
export function parseCert(b) {
  if (!(b instanceof Uint8Array)) return null;
  const tbs = seq(b, seq(b, tlv(b, 0, b.length))[0] || null);
  // [version], serial, signature, issuer, validity, subject, spki, ...
  const [, , issuer, , subject, spki] = tbs.slice((tbs[0] || {}).tag === 0xa0 ? 1 : 0);
  const key = spkiKey(b, spki || null);
  if (key === null) return null;
  let ca = false, hasBasicConstraints = false;
  const [list] = kids(b, tbs.find((t) => t.tag === 0xa3) || null);
  for (const e of seq(b, list || null)) {
    const [id, ...rest] = seq(b, e);
    if (oid(b, id) !== '2.5.29.19') continue;
    hasBasicConstraints = true;
    const value = rest[rest.length - 1];
    const [flag] = seq(b, value && value.tag === 4 ? tlv(b, value.start, value.end) : null);
    ca = !!flag && flag.tag === 1 && b[flag.start] !== 0;
  }
  return { key, ca, hasBasicConstraints, issuer: b.slice(issuer.start, issuer.end), subject: b.slice(subject.start, subject.end) };
}

// ---------- base64, PEM ----------
/** fromBase64(text) → the bytes, or null when it is not base64 (padding optional, white space ignored) */
export function fromBase64(s) {
  const clean = String(s).replace(/\s+/g, '');
  if (clean.length === 0) return null;
  try { return Uint8Array.from(atob(clean), (c) => c.charCodeAt(0)); } catch { return null; }
}
/** u32(b, o) → the big-endian unsigned integer at o, or -1 when it is not all there */
export function u32(b, o) {
  const v = b[o] * 16777216 + b[o + 1] * 65536 + b[o + 2] * 256 + b[o + 3];
  return v >= 0 ? v : -1;
}
const ascii = (b, s, e) => new TextDecoder('latin1').decode(b.subarray(s, e));
const MAGIC = 'openssh-key-v1\0';
// the key type an OpenSSH private key file names in the clear: 'ecdsa-sha2-nistp256', 'ssh-rsa', ...
export function opensshType(b) {
  if (ascii(b, 0, MAGIC.length) !== MAGIC) return null;
  let o = MAGIC.length;
  // cipher, kdf and kdf options, each a length and that many bytes
  for (let i = 0; i < 3; i++) {
    const n = u32(b, o);
    if (n < 0) return null;
    o += 4 + n;
  }
  // one key; then its public blob's length, then the blob, which starts with the type's length and the type
  if (u32(b, o) !== 1) return null;
  const n = u32(b, o + 8);
  const end = o + 12 + n;
  return n < 0 || end > b.length ? null : ascii(b, o + 12, end);
}
const SSH_TYPES = Object.freeze({
  'ecdsa-sha2-nistp256': 'p256', 'ecdsa-sha2-nistp384': 'ecc', 'ecdsa-sha2-nistp521': 'ecc', 'ssh-rsa': 'rsa', 'ssh-ed25519': 'ecc', 'ssh-dss': 'legacy',
});

// the family a bare key makes (anything that is not a certificate); null when the key could not be read
export function keyFamily(k) {
  if (k === null) return null;
  if (k.type === 'rsa') return 'rsa';
  if (k.type === 'ec') return k.curve === 'p256' ? 'p256' : 'ecc';
  return k.type === 'dsa' ? 'legacy' : 'ecc';
}
const KEY_WORDS = Object.freeze({ p256: 'a P-256 key', rsa: 'an RSA key', ecc: 'an elliptic-curve key', legacy: 'a DSA key' });
const request = (b) => keyFamily(csrKey(b));
const BLOCKS = Object.freeze({
  'RSA PRIVATE KEY': () => 'rsa', 'RSA PUBLIC KEY': () => 'rsa', 'DSA PRIVATE KEY': () => 'legacy',
  'EC PRIVATE KEY': (b) => keyFamily(sec1Key(b)), 'PRIVATE KEY': (b) => keyFamily(pkcs8Key(b)), 'PUBLIC KEY': (b) => keyFamily(publicKeyOf(b)),
  'CERTIFICATE REQUEST': request, 'NEW CERTIFICATE REQUEST': request,
  'EC PARAMETERS': (b) => { const name = oid(b, tlv(b, 0, b.length)); return name === null ? null : CURVES[name] === 'p256' ? 'p256' : 'ecc'; },
  'OPENSSH PRIVATE KEY': (b) => SSH_TYPES[opensshType(b)] || null,
});
const CERTS = Object.freeze(['CERTIFICATE', 'X509 CERTIFICATE', 'TRUSTED CERTIFICATE']);
const PEM_BEGIN = /^\s*-----BEGIN ([A-Z0-9 ]+)-----\s*$/;
const PEM_END = /^\s*-----END /;

/** pemBlocks(lines) → every PEM block: { type, line (1-based BEGIN line), body (base64), last (1-based END line) } */
export function pemBlocks(lines) {
  const out = [];
  let from = 0;
  lines.forEach((ln, i) => {
    const m = i < from ? null : PEM_BEGIN.exec(ln);
    if (m === null) return;
    let j = i + 1, body = '';
    while (j < lines.length && !PEM_END.test(lines[j]) && !PEM_BEGIN.test(lines[j])) { body += lines[j].trim(); j++; }
    // a block that ends on its END line owns that line; one that runs into another BEGIN, or the end of the file, does not
    const ended = PEM_END.test(lines[j] ?? '');
    out.push({ type: m[1], line: i + 1, body, last: ended ? j + 1 : j });
    from = j + Number(ended);
  });
  return out;
}

export const sameBytes = (x, y) => x.length === y.length && x.every((v, k) => v === y[k]);
const idOf = (family, via) => family + ':' + via;
function certFinding(path, line, c, issuesAnother) {
  const ca = c.ca || issuesAnother;
  const k = c.key;
  const base = k.type === 'ec' && k.curve === 'p256' ? 'p256' : k.type === 'rsa' ? 'rsa' : 'ecc';
  const family = base === 'p256' ? (ca ? 'p256-ca-cert' : 'p256-leaf-cert') : base + '-cert';
  const what = base === 'p256' ? 'ECDSA P-256' : base === 'rsa' ? 'RSA ' + k.bits + '-bit' : k.type === 'ec' ? 'elliptic-curve (' + k.curve + ')' : k.type;
  const via = what + (ca ? ' certificate authority certificate' : ' site certificate');
  return { path, line, family, id: idOf(family, via), via, deadline: family === 'p256-ca-cert' };
}

// ---------- the line rules ----------
// A rule names a family and the shape of a use. Each carries a line it must find and a line it must leave alone, and
// the tests run every pair, so a rule that drifts is caught. Words are not uses: comments and prose never reach a rule.
const R = (id, family, re, eg, no) => Object.freeze({ id, family, re, eg, no });
export const RULES = Object.freeze([
  R('p256-name', 'p256', /(?<![A-Za-z0-9])(?:prime256v1|secp256r1|nistp256|ecdsa_secp256r1\w*|ecdsa-sha2-nistp256|ECDSA_P256\w*)(?![A-Za-z0-9])|(?<![A-Za-z0-9])P-256(?![A-Za-z0-9])|(?<![A-Za-z0-9])(?:Curve|nist|elliptic\.)?P256(?![A-Za-z0-9])/i,
    ['openssl ecparam -name prime256v1 -genkey', 'ssl_ecdh_curve secp256r1;', 'curve := elliptic.P256()', '"crv": "P-256"', 'namedCurve: "P-256"', 'ec.SECP256R1()', 'ecdsa_curve = "P256"', 'HostKeyAlgorithms ecdsa-sha2-nistp256', 'ECCurve.NamedCurves.nistP256', 'ring::signature::ECDSA_P256_SHA256_ASN1', 'EC_KEY_new_by_curve_name(NID_X9_62_prime256v1)', 'use p256::ecdsa::SigningKey;', 'tls.CurveP256'],
    ['hash = sha256(data)', 'cipher = "aes-256-gcm"', 'groups = X25519MLKEM768:X25519', 'SecP256r1MLKEM768 is a hybrid group name']),
  R('p256-oid', 'p256', /\b1\.2\.840\.10045\.3\.1\.7\b/, ['curve oid 1.2.840.10045.3.1.7'], ['oid 1.2.840.10045.3.1.70']),
  R('p256-es256', 'p256', /\bES256\b/, ['alg: "ES256"', 'jwt.sign(p, k, { algorithm: \'ES256\' })'], ['alg: "HS256"', 'ES2560']),
  R('p256-certbot', 'p256', /--key-type[ =]ecdsa\b(?!.*--elliptic-curve[ =]secp(?:384|521))|--keylength[ =]ec-256\b|\bacme\.sh\b.*\bec-256\b/, ['certbot certonly --key-type ecdsa -d example.org', 'acme.sh --issue --keylength ec-256'], ['certbot certonly --key-type rsa', 'certbot --key-type ecdsa --elliptic-curve secp384r1']),
  R('p256-sshkeygen', 'p256', /\bssh-keygen\b(?=.*-t ecdsa\b)(?!.*-b (?:384|521)\b)/, ['ssh-keygen -t ecdsa -f ~/.ssh/id', 'ssh-keygen -t ecdsa -b 256'], ['ssh-keygen -t ecdsa -b 384', 'ssh-keygen -t ed25519']),
  R('p256-keysize', 'p256', /\b(?:ec_?key_?size|ecdsa_?(?:key_?)?size|ecdsaKeySize)\s*[:=]\s*["']?256\b/i, ['ecdsa_key_size = 256'], ['ecdsa_key_size = 384']),
  R('ecc-curve', 'ecc', /(?<![A-Za-z0-9])(?:secp384r1|secp521r1|secp256k1|nistp384|nistp521|brainpoolP\d+r1|ecdsa-sha2-nistp(?:384|521)|ECDSA_P(?:384|521)\w*)(?![A-Za-z0-9])|(?<![A-Za-z0-9])P-?(?:384|521)(?![A-Za-z0-9])/i, ['ecparam -name secp384r1', 'curve: "P-384"', 'new EC("secp256k1")', 'elliptic.P521()', 'NID_secp384r1'], ['let p = 3845', 'prime256v1']),
  R('ecc-ed', 'ecc', /(?<![A-Za-z0-9])(?:ed25519|ed448|Ed25519|Ed448|ED25519)(?![0-9])/, ['sign = crypto.sign(null, d, ed25519Key)', 'ssh-ed25519 AAAAC3', 'Ed25519PrivateKey.generate()'], ['red25519 value']),
  R('ecc-x', 'ecc', /(?<![A-Za-z0-9])(?:x25519|x448|curve25519|curve448)(?![A-Za-z0-9])/i, ['crypto.generateKeyPair("x25519")', 'KexAlgorithms curve25519-sha256@libssh.org', 'kex = x448'], ['groups = X25519MLKEM768', 'ax25519', 'KexAlgorithms mlkem768x25519-sha256']),
  R('ecc-generic', 'ecc', /\b(?:createECDH|ECDH(?!Curve)\w*|ECDSA\w*|EC_KEY\w*|EllipticCurve\w*|ec\.generate_private_key|ECParameterSpec|ECGenParameterSpec|EC(?:Private|Public)?Key|ES384|ES512)\b|\bSHA\d*with(?:ECDSA)\b|generateKeyPair(?:Sync)?\(\s*["']ec["']|getInstance\(\s*["']EC["']/i,
    ['const e = crypto.createECDH(c)', 'KeyFactory.getInstance("ECDSA")', 'ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256', 'key = ec.generate_private_key()', 'using var k = ECDsa.Create();', 'Signature.getInstance("SHA256withECDSA")', 'generateKeyPairSync("ec", opts)', 'KeyPairGenerator.getInstance("EC")', 'ECPublicKey pub = (ECPublicKey) k;'], ['echo hello', 'secdh value', 'const ec = 5', 'ecdhCurve: pq.tlsGroups()', "ecdhCurve: 'X25519MLKEM768'"]),
  R('rsa-name', 'rsa', /(?<![A-Za-z0-9])(?:RSA|rsa|Rsa)(?![a-z])|\bgenrsa\b|\bSHA\d*with(?:RSA|rsa)\b|\bsha\d*WithRSA\w*/, ['generateKeyPairSync("rsa", { modulusLength: 2048 })', 'ssh-rsa AAAAB3', 'key_type = "RSA"', 'Cipher.getInstance("RSA/ECB/OAEPPadding")', 'ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384', 'openssl genrsa -out k.pem 2048', 'rsa_keygen_bits: 3072', 'new RSACryptoServiceProvider()', 'Signature.getInstance("SHA256withRSA")', 'sigalg sha256WithRSAEncryption'], ['arsa value', 'rsapkg']),
  R('rsa-jws', 'rsa', /\b(?:RS|PS)(?:256|384|512)\b/, ['alg: "RS256"', 'algorithms=["PS384"]'], ['alg: "HS256"', 'RS2560']),
  R('legacy-md5', 'legacy', /(?<![A-Za-z0-9])(?:md5|MD5|Md5)(?:sum)?(?![A-Za-z0-9])/, ['crypto.createHash("md5")', 'hashlib.md5(data)', 'md5sum file', 'MessageDigest.getInstance("MD5")'], ['md5x value', 'smd5']),
  R('legacy-sha1', 'legacy', /(?<![A-Za-z0-9])(?:sha1|SHA1|Sha1|sha-1|SHA-1)(?:sum)?(?![A-Za-z0-9])/, ['crypto.createHash("sha1")', 'hashlib.sha1()', 'sha1sum file', 'MessageDigest.getInstance("SHA-1")'], ['sha1x value', 'sha256(x)', 'SHA-256']),
  R('legacy-sym', 'legacy', /\b(?:3DES|DES-EDE3\w*|DES3|DES-CBC\w*|des-ede3\w*|TripleDES\w*|RC4\w*|ARCFOUR)\b|(?<![A-Za-z0-9])DES(?![A-Za-z])/, ['cipher = "des-ede3-cbc"', 'Cipher.getInstance("DES/CBC/PKCS5Padding")', 'ssl_ciphers RC4-SHA', 'algo = "3DES"'], ['DESIGN notes', 'aes-256-gcm']),
  R('legacy-tls', 'legacy', /\b(?:SSLv2|SSLv3|TLSv1(?![.\d])|TLSv1\.[01]\b|VersionTLS1[01]|TLS1_[01]_VERSION|PROTOCOL_TLSv1(?:_1)?|PROTOCOL_SSLv[23])\b/, ['ssl_protocols TLSv1 TLSv1.1;', 'MinVersion: tls.VersionTLS10', 'ssl.PROTOCOL_TLSv1', 'SSLv3 on'], ['ssl_protocols TLSv1.2 TLSv1.3;', 'minVersion: "TLSv1.3"']),
]);
const HYBRID = /\b(?:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|MLKEM\d+)\b/;

// cert-manager and friends: 'algorithm: ECDSA' on one line, 'size: 256' on the next few
const ALGO = /^\s*(?:algorithm|keyAlgorithm|key_algorithm)\s*:\s*["']?ECDSA\b/;
const SIZE = /^\s*(?:size|keySize|key_size)\s*:\s*["']?(\d+)/;

// ---------- reading a file as lines of code ----------
const DASH = /\.(?:sql|lua|hs|adb|ads)$/i;
const FENCE = /^\s*(?:```|~~~)/;
/** kindOf(path) → 'prose' (only fenced lines count), 'json' (no comments) or 'code' */
export function kindOf(path) {
  const p = String(path).toLowerCase();
  if (/\.(?:md|markdown|rst|txt|adoc)$/.test(p)) return 'prose';
  return /\.(?:json|jsonc)$/.test(p) ? 'json' : 'code';
}
/** codePart(line, dash) → the line up to a comment that starts outside quotes ('--' only where the language has it) */
export function codePart(line, dash) {
  let q = '', esc = false;
  for (const [i, c] of line.split('').entries()) {
    if (esc) { esc = false; continue; }
    if (q !== '') { if (c === '\\') esc = true; else if (c === q) q = ''; continue; }
    if (c === '"' || c === "'" || c === '`') { q = c; continue; }
    const after = line[i + 1], before = line[i - 1];
    const spaced = i === 0 || /\s/.test(before);
    if (c === '#' && spaced) return line.slice(0, i);
    if (c === '/' && after === '/' && before !== ':') return line.slice(0, i);
    if (dash && c === '-' && after === '-' && spaced) return line.slice(0, i);
  }
  return line;
}
// stripBlocks(line, open) → { text, open }: the line without block comments (slash-star and html); open says a comment runs on past it
export function stripBlocks(line, open) {
  let out = '', rest = line, inside = open;
  for (;;) {
    const m = (inside ? /\*\/|-->/ : /\/\*|<!--/).exec(rest);
    if (m === null) return { text: inside ? out : out + rest, open: inside };
    if (!inside) out += rest.slice(0, m.index);
    rest = rest.slice(m.index + m[0].length);
    inside = !inside;
  }
}
// the size under an 'algorithm: ECDSA' line, within three lines: 256 is P-256, anything else is another curve
export function sizeFamily(lines, i) {
  const m = lines.slice(i + 1, i + 4).map((l) => SIZE.exec(l)).find((x) => x !== null);
  return m === undefined ? null : m[1] === '256' ? 'p256' : 'ecc';
}
// what the line rules find on one line of code: [[family, rule id]]; a named curve beats the generic EC word
export function lineHits(ln, size) {
  const hybrid = HYBRID.test(ln);
  const hit = RULES.filter((r) => !(hybrid && r.id === 'ecc-x') && r.re.test(ln));
  const named = size === 'p256' || hit.some((r) => r.family === 'p256' || r.id === 'ecc-curve' || r.id === 'ecc-ed' || r.id === 'ecc-x');
  const out = hit.filter((r) => r.id !== 'ecc-generic' || !named).map((r) => [r.family, r.id]);
  if (size !== null) out.push([size, 'cert-manager-key']);
  return out;
}

const SSH_LINE = /(?:^|[\s"',=])((?:sk-)?(?:ecdsa-sha2-nistp(?:256|384|521)|ssh-rsa|ssh-ed25519|ssh-dss))(?:@openssh\.com)?\s+AAAA[A-Za-z0-9+/=]{16,}/;
const B64_VALUE = /^\s*[\w.\-"']+\s*:\s*["']?([A-Za-z0-9+/]{120,}={0,2})["']?\s*$/;

/** scanText(path, text) → every lock the file holds, one finding per (line, family) */
export function scanText(path, text) {
  const t = typeof text === 'string' ? text : '';
  const p = typeof path === 'string' ? path : '';
  const lines = t.split(/\r?\n/);
  const found = [];
  const skip = new Set();
  const seen = new Set();
  const add = (line, family, via, deadline) => {
    const key = line + ':' + family;
    if (seen.has(key)) return;
    seen.add(key);
    found.push({ path: p, line, family, id: idOf(family, via), via, deadline: deadline === true });
  };
  // 1 — PEM blocks: certificates are opened; keys and requests are read for their algorithm
  const certs = [];
  for (const blk of pemBlocks(lines)) {
    for (let l = blk.line; l <= blk.last; l++) skip.add(l);
    const bytes = fromBase64(blk.body);
    if (bytes === null) continue;
    if (CERTS.includes(blk.type)) {
      const c = parseCert(bytes);
      if (c !== null) certs.push({ c, line: blk.line });
      continue;
    }
    const family = Object.hasOwn(BLOCKS, blk.type) ? BLOCKS[blk.type](bytes) : null;
    if (family !== null) add(blk.line, family, KEY_WORDS[family] + ' (PEM ' + blk.type + ')');
  }
  certs.forEach((x, i) => {
    const f = certFinding(p, x.line, x.c, certs.some((y, j) => j !== i && sameBytes(y.c.issuer, x.c.subject)));
    seen.add(f.line + ':' + f.family);
    found.push(f);
  });
  // 2 — a certificate hidden in a base64 value (a Kubernetes secret's tls.crt)
  lines.forEach((ln, i) => {
    const m = B64_VALUE.exec(ln);
    const inner = m === null ? null : fromBase64(m[1]);
    if (inner === null || !ascii(inner, 0, 11).startsWith('-----BEGIN ')) return;
    skip.add(i + 1);
    for (const f of scanText(p, ascii(inner, 0, inner.length))) add(i + 1, f.family, f.via, f.deadline);
  });
  // 3 — one-line SSH keys
  lines.forEach((ln, i) => {
    const m = skip.has(i + 1) ? null : SSH_LINE.exec(ln);
    if (m !== null) { const f = SSH_TYPES[m[1].replace(/^sk-/, '')]; add(i + 1, f, KEY_WORDS[f] + ' (SSH public key)'); }
  });
  // 4 — the line rules, on code only
  const kind = kindOf(p);
  let fence = false, open = false;
  lines.forEach((raw, i) => {
    if (skip.has(i + 1) || raw.length > 2000) return;
    let ln = raw;
    if (kind === 'prose') {
      if (FENCE.test(ln)) { fence = !fence; return; }
      if (!fence) return;
    }
    if (kind === 'code') {
      const s = stripBlocks(ln, open);
      open = s.open;
      ln = codePart(s.text, DASH.test(p));
      if (/^\s*\*(?!\/)/.test(raw)) return;
    }
    // multi-line: 'algorithm: ECDSA' with a 256 size just below is a P-256 key; any other size, another curve
    for (const [family, id] of lineHits(ln, ALGO.test(ln) ? sizeFamily(lines, i) : null)) add(i + 1, family, id);
  });
  return found.sort((a, b) => a.line - b.line);
}

/** scanFiles({ path: text }) → every finding, in path then line order */
export function scanFiles(files) {
  const out = [];
  if (files === null || typeof files !== 'object') return out;
  for (const path of Object.keys(files).sort()) out.push(...scanText(path, files[path]));
  return out;
}

/** chains(findings) → per file that holds certificates: how many, and whether a CA with a P-256 key is among them */
export function chains(findings) {
  const by = new Map();
  for (const f of Array.isArray(findings) ? findings : []) {
    if (!/-cert$/.test(f.family)) continue;
    const c = by.get(f.path) || { path: f.path, certs: 0, p256Ca: 0, p256Leaf: 0, deadline: false };
    c.certs++;
    if (f.family === 'p256-ca-cert') { c.p256Ca++; c.deadline = true; }
    if (f.family === 'p256-leaf-cert') c.p256Leaf++;
    by.set(f.path, c);
  }
  return [...by.keys()].sort().map((k) => by.get(k));
}

export default Object.freeze({ DEADLINE, FAMILY_LIST, RULES, scanText, scanFiles, parseCert, chains, fromBase64 });
