// rules-native.mjs — Go, Rust, Java and Kotlin (and Scala, Groovy), C# and .NET, Swift, C and C++ (and Objective-C).
//   { NAME, applies(kind, path), RULES: [[regex (global), fn(match, text, index, path) → [[primitive, axis, via], ...]], ...] }
// It reads what each ecosystem's crypto APIs are called with: a package call (Go), a crate path, type or constant (Rust),
// a getInstance, Create or fetch name (JCA, .NET, OpenSSL 3, Botan), a constructor or typed constant (BouncyCastle,
// CryptoKit, CommonCrypto, mbedTLS, wolfSSL), and the lists a TLS or SSH configuration takes. A name in a string counts
// only in such an algorithm-taking position, and a call written inside a string literal (help text, a log line, a doc
// string) is not a call. AES takes its size from the call when the call names it (a key size, a key buffer, a slice),
// else from the one key size the file shows, else it stays unknown; a size may be written through constants and simple
// expressions (const int KeyBytes = 16; KeySize = KeyBytes * 8; #define KEY_BITS 256; sizeof key). A name an API is
// given may be held in a constant (#define, static final, const val, const string, a Go var holding sha1.New), and a
// list of SSH or TLS key exchanges that offers an ML-KEM hybrid is one post-quantum offer, its classic fallbacks not
// counted. Pure and total: tables are words split when the module loads, and the regex sources are written so that this
// file, read by the scanner, shows nothing.
import { table, aesOf, around } from './lexicon.mjs';

export const NAME = 'native';
const C = 'confidentiality', I = 'integrity', ID = 'identity';

/** applies(kind, path) → Go, Rust, JVM (Java, Kotlin, Scala, Groovy), C#, Swift, C, C++ and Objective-C sources */
export function applies(kind, path) {
  return /^js [^]*\.(?:go|rs|java|kt|kts|scala|groovy|cs|swift|c|cc|cpp|cxx|h|hpp|m|mm)$/i.test(String(kind) + ' ' + String(path));
}

// ── reading helpers ──────────────────────────────────────────────────────────────────────────────────────────────────
/** get(o, k) → o's own value at k, never one inherited (a name like "constructor" is not a table entry) */
export const get = (o, k) => (Object.hasOwn(o, k) ? o[k] : undefined);
/** MEMO holds the facts of the last text read: every rule of one scan reads the same text, so a fact is worked out once */
export const MEMO = { t: null, f: null };
/** once(t, key, make) → make(), worked out once for this text */
export function once(t, key, make) {
  if (MEMO.t !== t) MEMO.f = new Map();
  MEMO.t = t;
  if (!MEMO.f.has(key)) MEMO.f.set(key, make());
  return MEMO.f.get(key);
}
/** look(t, key, make) → make(), worked out once for this text; a text gets at most 300 such lookups of a name (each reads the
 *  whole text), so a file of thousands of distinct names stays linear in practice */
export const look = (t, key, make) => once(t, key, () => (once(t, 'lookups', () => Array(300).fill(1)).pop() ? make() : undefined));
/** has(t, re) → whether the text matches re (a regex without the g flag), worked out once */
export const has = (t, re) => once(t, 'has ' + re.source, () => re.test(t));
/** the string literals of these languages: Go raw strings, text blocks, Rust raw strings, C# verbatim strings, quoted
 *  strings and character literals. Every form but the character literal runs on to the end of its line (a quoted string)
 *  or of the text when it is not closed, so the scan never backs up: a text of unclosed quotes is read in linear time */
export const STR = /`[^`]*(?:`|$)|"""(?:[^"]|"(?!""))*(?:"""|$)|\br(#+)"(?:[^"]|"(?!\1))*(?:"\1|$)|@"(?:[^"]|"")*(?:"|$)|"(?:[^"\\\n]|\\[^]?)*(?:"|(?=\n)|$)|'(?:[^'\\\n]|\\[^]){0,80}'/g;
/** masked(t) → the text with every string literal blanked, newlines kept */
export const masked = (t) => once(t, 'mask', () => t.replace(STR, (m) => m.replace(/[^\n]/g, ' ')));
/** inString(t, i) → whether index i sits inside a string literal: a call written in help text is not a call */
export const inString = (t, i) => masked(t)[i] !== t[i];
/** lineOf(t, i) → the line index i sits on */
export const lineOf = (t, i) => /[^\n]*$/.exec(t.slice(Math.max(0, i - 400), i))[0] + /^[^\n]*/.exec(t.slice(i, i + 400))[0];
/** args(t, j, o, c, n) → the arguments of a call whose "(" ends just before j: the text up to the bracket that closes it,
 *  within n characters (o and c: the brackets, "{" and "}" for the entries of an initializer) */
export function args(t, j, o = '(', c = ')', n = 800) {
  const w = t.slice(j, j + n);
  let d = 0, k = 0;
  for (const x of w) { d += x === o ? 1 : x === c ? -1 : 0; if (d < 0) break; k++; }
  return w.slice(0, k);
}
/** encl(t, i) → [the name of the call whose brackets index i sits in ('' when none), the index of its opening bracket] */
export function encl(t, i) {
  const from = Math.max(0, i - 400), w = t.slice(from, i);
  let d = 0, k = w.length;
  for (const c of [...w].reverse()) { d += c === ')' ? 1 : c === '(' ? -1 : 0; k--; if (d < 0) break; }
  return [(/([A-Za-z_][\w.:]*)\s*$/.exec(w.slice(0, k)) ?? ['', ''])[1], from + k];
}
/** callee(t, i) → the name of the call whose brackets index i sits in ('' when none) */
export const callee = (t, i) => encl(t, i)[0];
/** within(t, i, re) → [name, arguments] of the nearest call around index i (up to three calls out) whose name matches re,
 *  or undefined: CCCrypt(..., CCAlgorithm(kCCAlgorithmAES), ...) is inside CCCrypt */
export function within(t, i, re) {
  let at = i;
  for (const _ of [1, 2, 3]) { const [name, open] = encl(t, at); if (re.test(name)) return [name, args(t, open + 1)]; at = open; }
  return undefined;
}
/** strs(s) → the text of each string literal written in s */
export const strs = (s) => [...String(s).matchAll(/"((?:[^"\\\n]|\\.){0,300})"|'((?:[^'\\\n]|\\.){0,300})'/g)].map((m) => m[1] ?? m[2]);
/** bound(t, name) → the string this file binds a name to (a constant, a field, a val, a Go const, a C #define, a C#
 *  property initializer), or undefined */
export const bound = (t, name) => look(t, 'bind ' + name, () => { const b = new RegExp(`\\b${name}\\b[^=\\n;(){},]{0,80}=\\s*(?:"([^"\\n]{1,120})"|'([^'\\n]{1,120})')|#[ \\t]*define[ \\t]+${name}[ \\t]+"([^"\\n]{1,120})"|\\b${name}\\s*\\{\\s*get;[^}\\n]{0,20}\\}\\s*=\\s*"([^"\\n]{1,120})"`).exec(t); return b ? b[1] ?? b[2] ?? b[3] ?? b[4] : undefined; });
/** splitArgs(a) → the arguments of a call, split at its own commas (not those inside brackets or strings) */
export function splitArgs(a) {
  const s = String(a), m = s.replace(/\\[^]/g, '__').replace(/"[^"\n]*"|'[^'\n]*'/g, (x) => x.replace(/[^]/g, '_')), out = [];
  let d = 0, from = 0;
  m.split('').forEach((c, k) => { d += '([{'.includes(c) ? 1 : ')]}'.includes(c) ? -1 : 0; if (/^,0$/.test(c + d)) { out.push(s.slice(from, k).trim()); from = k + 1; } });
  return [...out, s.slice(from).trim()].filter(Boolean);
}
/** strsOf(t, a) → the algorithm names a call is given: each argument that is a string, or a name bound to one */
export const strsOf = (t, a) => splitArgs(a).flatMap((x) => (/^["']/.test(x) ? strs(x).slice(0, 1) : /^[A-Za-z_]\w*$/.test(x) ? [bound(t, x)].filter(Boolean) : []));
/** valueOf(t, e) → what an argument holds: the string written in it (a $NAME or ${A.NAME} in it read through its binding,
 *  else as that name), the parts of a concatenation each read so, else the string its last name is bound to in this file,
 *  else that name itself (a typed constant such as KEY_ALGORITHM_EC) */
export function valueOf(t, e) {
  const s = String(e).trim(), lit = /^["']/.test(s) ? strs(s) : [];
  if (/\+/.test(s.replace(/"[^"\n]*"|'[^'\n]*'/g, ''))) return s.split('+').map((p) => valueOf(t, p)).join('');
  if (lit.length) return lit[0].replace(/\$\{([\w.]+)\}|\$([A-Za-z_]\w*)/g, (x, d, n) => { const k = (d ?? n).split('.').pop(); return bound(t, k) ?? (/\./.test(d) ? k : x); });
  const id = /([A-Za-z_]\w*)\s*(?:\(\s*\))?\s*$/.exec(s);
  return (id ? bound(t, id[1]) ?? id[1] : s);
}

// ── names ────────────────────────────────────────────────────────────────────────────────────────────────────────────
const INTEG = /^(?:sha|md5|blake|hmac|git)/, CONF = /^(?:aes|chacha|xsalsa|nacl-box|x25519|x448|ml-kem|dh|ecdh|rc4|des|3des|tls|bcrypt|argon2|scrypt|pbkdf2|hkdf|rsa-oaep|private)/;
/** axisOf(p) → integrity for hashes and MACs, confidentiality for ciphers, agreement, KEMs, TLS, KDFs and key files, else identity */
export const axisOf = (p) => (INTEG.test(p) ? I : CONF.test(p) ? C : ID);
/** h(p, via, axis) → one hit; via never carries an opening bracket */
export const h = (p, via, axis) => [p, axis ?? axisOf(p), String(via).replace(/\(/g, ' ').slice(0, 80)];
export const hs = (ps, via, axis) => ps.map((p) => h(p, via, axis));
/** UP(s) → an algorithm name in capitals and digits only, without the prefix its constant carries */
export const UP = (s) => String(s).toUpperCase().replace(/[^A-Z0-9]/g, '').replace(/^(?:KEYALGORITHM|NID|NAMEDCURVES|CALG|BCRYPT(?=[A-Z0-9])|MBEDTLS(?:ECPDP|CIPHER|MD|PK)?|WC)/, '').replace(/^X962/, '').replace(/(?<=.)ALGORITHM$/, '');
export const CURVEN = table('P256:p-256 SECP256R1:p-256 PRIME256V1:p-256 NISTP256:p-256 CURVEP256:p-256 P384:p-384 SECP384R1:p-384 NISTP384:p-384 CURVEP384:p-384 P521:p-521 SECP521R1:p-521 NISTP521:p-521 CURVEP521:p-521 SECP256K1:secp256k1');
export const OIDS = table('1.2.840.10045.3.1.7:p-256 1.3.132.0.34:p-384 1.3.132.0.35:p-521 1.3.132.0.10:secp256k1');
export const HASHN = table('MD5:md5 SHA:sha1 SHA1:sha1 SHA224:sha-256 SHA256:sha-256 SHA384:sha-384 SHA512:sha-512 SHA512224:sha-512 SHA512256:sha-512 SHA2224:sha-256 SHA2256:sha-256 SHA2384:sha-384 SHA2512:sha-512 SHA3:sha3 SHA3224:sha3 SHA3256:sha3 SHA3384:sha3 SHA3512:sha3 KECCAK256:sha3 KECCAK512:sha3 SHAKE128:sha3 SHAKE256:sha3 BLAKE2B:blake2 BLAKE2S:blake2 BLAKE2B256:blake2 BLAKE2B512:blake2 BLAKE2S256:blake2 BLAKE2BVAR:blake2 BLAKE2SVAR:blake2 BLAKE3:blake3');
export const HMACN = table('MD5:hmac-md5 SHA:hmac-sha1 SHA1:hmac-sha1 SHA224:hmac-sha256 SHA256:hmac-sha256 SHA384:hmac-sha384 SHA512:hmac-sha512 SHA512256:hmac-sha512 SHA3256:hmac-sha256 SHA3384:hmac-sha384 SHA3512:hmac-sha512');
const SIGK = table('RSA:rsa-pkcs1 RSAPSS:rsa-pss RSAANDMGF1:rsa-pss ECDSA:ecdsa PLAINECDSA:ecdsa CVCECDSA:ecdsa ECDSAINP1363FORMAT:ecdsa DSA:dsa DSAINP1363FORMAT:dsa ECNR:ecdsa');
const WEAK = table('MD5:md5 SHA1:sha1 SHA:sha1');
const RSAPAD = table('OAEP:rsa-oaep PKCS1:rsa-pkcs1 NOPADDING:rsa');
const BARE = table('cipher:rsa-pkcs1'), AGREE = table('agree:ecdh');
/** pbk(digest) → PBKDF2 over that digest: SHA-1 (also MD5, and when none is named: the usual default), a SHA-2, else unknown */
export const pbk = (x) => (/^(?:SHA1?|MD5)?$/.test(x) ? 'pbkdf2-sha1' : /^SHA/.test(x) ? 'pbkdf2-sha256' : 'unknown');
// [name (capitals and digits), what it stands for]; the first that matches decides
export const NAMED = [
  [/^PBEWITH(HMAC)?(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA)AND(\w*)$/, (m) => [m[1] ? pbk(m[2]) : get(HASHN, m[2]), ...named(m[3], 'cipher')]],
  [/^PBKDF[2](?:WITH)?(?:HMAC)?(SHA1|SHA224|SHA256|SHA384|SHA512|SHA)?/, (m) => [pbk(m[1] ?? '')]],
  [/^HMAC(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3256|SHA3384|SHA3512|SHA)/, (m) => [get(HMACN, m[1])]],
  [/^HKDF(?:SHA)?(?:256|384|512)/, () => ['hkdf-sha256']],
  [/^(NONE|MD5|MD2|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3224|SHA3256|SHA3384|SHA3512|SHA)WITH(RSAANDMGF1|RSAPSS|RSA|PLAINECDSA|CVCECDSA|ECDSAINP1363FORMAT|ECDSA|DSAINP1363FORMAT|DSA|ECNR)/, (m) => [get(SIGK, m[2]), get(WEAK, m[1])]],
  [/^(?:RSASSAPSS|PSS|EMSA4|EMSAPSS|RSAPSS)/, () => ['rsa-pss']],
  [/^(?:RSASSAPKCS1|EMSA3|EMSAPKCS1|PKCS1V15|RSAPKCS1)/, () => ['rsa-pkcs1']],
  [/^(?:EMEOAEP|EME1|OAEP|RSAOAEP)/, () => ['rsa-oaep']],
  [/^RSA(?:ECB|NONE)?(OAEP|PKCS1|NOPADDING)/, (m) => [get(RSAPAD, m[1])]],
  [/^RSA/, (m, api) => [get(BARE, api) ?? 'rsa']],
  [/^(ECDSA|DSA)WITH(SHA\d*|MD5)/, (m) => [get(SIGK, m[1]), get(WEAK, m[2])]],
  [/^(?:PURE)?(?:ED25519|EDDSA)/, () => ['ed25519']],
  [/^ED448/, () => ['ed448']],
  [/^(?:X25519MLKEM|SECP256R1MLKEM|SECP384R1MLKEM|MLKEM|KYBER|XWING)/, () => ['ml-kem']],
  [/^(?:X25519|XDH|CURVE25519|DHKEMX25519)/, () => ['x25519']],
  [/^(?:X448|CURVE448)/, () => ['x448']],
  [/^(?:MLDSA|DILITHIUM)/, () => ['ml-dsa']],
  [/^(?:SLHDSA|SPHINCS)/, () => ['slh-dsa']],
  [/^(?:ECDSAP|ECDHP)(256|384|521)/, (m) => [get(CURVEN, 'P' + m[1])]],
  [/^(?:ECDH|ECMQV|ECIES)/, () => ['ecdh']],
  [/^(?:EC|ECDSA)$/, (m, api) => [get(AGREE, api) ?? 'ecdsa']],
  [/^ECDSA/, () => ['ecdsa']],
  [/^(?:DH|DHX|DIFFIEHELLMAN|DHEPHEM|DHSF|DH\d+\w*|DHGEX\w*)$/, () => ['dh']],
  [/^(?:FFDHE|MODP)\d+$/, () => ['dh']],
  [/^DSA/, () => ['dsa']],
  [/^(?:AES|RIJNDAEL)(128|192|256)?/, (m) => [aesOf(m[1])]],
  [/^(?:DESEDE|TRIPLEDES|3DES|DES3|TDEA)/, () => ['3des']],
  [/^DES/, () => ['des']],
  [/^(?:RC4|ARCFOUR|ARC4)/, () => ['rc4']],
  [/^X?CHACHA20/, () => ['chacha20-poly1305']],
  [/^XSALSA20/, () => ['xsalsa20-poly1305']],
  [/^ARGON2/, () => ['argon2']],
  [/^SCRYPT/, () => ['scrypt']],
  [/^BCRYPT/, () => ['bcrypt']],
  [/^(?:TLS|SSL|DTLS)(?:V\d*)?$/, () => ['tls-classic']],
  [/^(?:X509|X509V3|PKCS12|JKS|BKS)$/, () => ['x509-classic']],
  [/^BLAKE2/, () => ['blake2']],
  [/^(MD5|SHA1|SHA224|SHA256|SHA384|SHA512\d*|SHA2\d+|SHA3\d*|KECCAK\d+|SHAKE\d+|BLAKE3|SHA)$/, (m) => [get(HASHN, m[1])]],
];
/** named(s, api) → what an algorithm name stands for, in the spellings JCA, .NET, OpenSSL, Botan, Tink and NSec use; api
 *  ('cipher' | 'agree' | '') settles a bare RSA or EC */
export function named(s, api = '') {
  const n = UP(s), o = get(OIDS, String(s).trim()), c = get(CURVEN, n), hit = NAMED.find(([re]) => re.test(n));
  return (o ? [o] : c ? [c] : hit ? hit[1](hit[0].exec(n), api) : []).filter(Boolean);
}
// JOSE and JWT algorithm names, as the libraries spell their constants: [name, what it stands for]
export const JOSEN = [
  [/^(?:ES256K|ECDSA256K)$/, ['jwt-es', 'secp256k1']],
  [/^(?:PS\d+|PSS|RSAPSS|RSAPSSUSING\w*|RSASSAPSS\w*)$/, ['jwt-ps']],
  [/^(?:RS\d+|RSA|RSA(?:256|384|512)|RSAUSING\w*|RSASHA\d+\w*)$/, ['jwt-rs']],
  [/^(?:ES\d+|ECDSA|ECDSA\d+|ECDSAUSING\w*|ECDSASHA\d+\w*)$/, ['jwt-es']],
  [/^(?:HS\d+|HMAC|HMAC\d+|HMACSHA\d+\w*)$/, ['jwt-hs']],
  [/^(?:EDDSA|ED25519|ED448)$/, ['jwt-eddsa']],
  [/^RSAOAEP\w*$/, ['rsa-oaep']],
  [/^(?:RSA15|RSAPKCS1|RSAV15KEYWRAP)$/, ['rsa-pkcs1']],
  [/^ECDHES\w*$/, ['ecdh']],
  [/^A(?:ES)?128(?:GCM|KW|CBC)\w*$/, ['aes-128']],
  [/^A(?:ES)?192(?:GCM|KW|CBC)\w*$/, ['aes-192']],
  [/^A(?:ES)?256(?:GCM|KW|CBC)\w*$/, ['aes-256']],
];
/** joseOf(name) → what a JWS or JWE algorithm constant stands for */
export const joseOf = (name) => (JOSEN.find(([re]) => re.test(UP(name))) ?? [0, []])[1];
/** groupsOf(list) → the key exchange a TLS group list offers: tls-pq-hybrid when it offers an ML-KEM hybrid (a classic
 *  fallback beside it does not make it classic), else tls-classic for each classic group */
export const groupsOf = (list) => {
  const g = [...String(list).matchAll(/[A-Za-z][\w-]*/g)].flatMap(([x]) => (/mlkem|kyber/i.test(x) ? ['tls-pq-hybrid'] : /^(?:x25519|x448|secp\d+[rk]1|prime256v1|p-?(?:256|384|521)|curvep(?:256|384|521)|ffdhe\d+|brainpool\w+)$/i.test(x) ? ['tls-classic'] : []));
  return g.includes('tls-pq-hybrid') ? ['tls-pq-hybrid'] : g;
};
/** suitesOf(list) → a pinned TLS cipher-suite list: tls-classic, and each broken cipher it offers */
export const suitesOf = (list) => ['tls-classic', ...[[/3DES|DES[_-]EDE|DES-CBC3/i, '3des'], [/RC4/i, 'rc4'], [/(?:^|[_:\s'"-])DES[_-]CBC(?![3_-]*3)/i, 'des']].filter(([re]) => re.test(list)).map(([, p]) => p)];
// SSH algorithm names (RFC 4253 and OpenSSH), for key exchange, host keys, ciphers and MACs
export const SSHN = [
  [/mlkem|sntrup|kyber/, ['tls-pq-hybrid']], [/^curve25519/, ['x25519']], [/^curve448/, ['x448']], [/^ecdh-sha2-nistp256/, ['ecdh', 'p-256']], [/^ecdh-sha2-nistp384/, ['ecdh', 'p-384']],
  [/^ecdh-sha2-nistp521/, ['ecdh', 'p-521']], [/^diffie-hellman/, ['dh']],
  [/^(?:sk-)?ssh-ed25519/, ['ssh-ed25519']], [/^(?:ssh-rsa|rsa-sha2)/, ['ssh-rsa']], [/^(?:sk-)?ecdsa-sha2-nistp/, ['ssh-ecdsa']], [/^ssh-dss/, ['dsa']],
  [/^aes128-/, ['aes-128']], [/^aes192-/, ['aes-192']], [/^aes256-/, ['aes-256']], [/^chacha20-poly1305/, ['chacha20-poly1305']], [/^3des/, ['3des']], [/^arcfour/, ['rc4']],
  [/^hmac-sha2-256/, ['hmac-sha256']], [/^hmac-sha2-512/, ['hmac-sha512']], [/^hmac-sha1/, ['hmac-sha1']], [/^hmac-md5/, ['hmac-md5']],
];
const KEXP = /^(?:tls-pq-hybrid|x25519|x448|ecdh|dh|p-\d+)$/;
/** sshOf(list) → what an SSH algorithm list (comma separated, or the strings of a list literal) offers. A key exchange
 *  list that offers an ML-KEM hybrid is one post-quantum offer: the classic exchanges beside it are its fallbacks */
export const sshOf = (list) => {
  const ps = String(list).toLowerCase().split(/[\s,"'{}[\]()]+/).flatMap((n) => (SSHN.find(([re]) => re.test(n)) ?? [0, []])[1]);
  return ps.includes('tls-pq-hybrid') ? ['tls-pq-hybrid', ...ps.filter((p) => !KEXP.test(p))] : ps;
};
// Apache MINA SSHD factory names, written as the SSH names they stand for
const MINAN = [[/^(?:mlkem|sntrup)/i, 'mlkem'], [/^dhg/i, 'diffie-hellman'], [/^ecdhp(\d+)/i, 'ecdh-sha2-nistp$1'], [/^aes(\d+)/i, 'aes$1-'], [/^cc20p1305/i, 'chacha20-poly1305'],
  [/^tripledes/i, '3des'], [/^hmacsha(256|512)/i, 'hmac-sha2-$1'], [/^hmacsha1/i, 'hmac-sha1'], [/^hmacmd5/i, 'hmac-md5'], [/^rsa/i, 'ssh-rsa'], [/^nistp/i, 'ecdsa-sha2-nistp'], [/^ed25519/i, 'ssh-ed25519'], [/^dsa/i, 'ssh-dss']];
/** minaOf(n) → what a MINA SSHD built-in factory (BuiltinDHFactories.ecdhp256, BuiltinCiphers.aes128ctr, ...) offers */
export const minaOf = (n) => { const f = MINAN.find(([re]) => re.test(n)); return sshOf(f ? n.replace(f[0], f[1]) : n); };
/** sshHits(list, via) → the hits of an SSH list: a NIST curve it names is the curve of a key exchange */
export const sshHits = (list, via) => sshOf(list).map((p) => h(p, via, /^p-/.test(p) ? C : undefined));

// ── integer constants, and the AES key sizes they give ───────────────────────────────────────────────────────────────
/** EXPR: a size as code writes it: numbers and names (a constant, a field), sizeof a buffer, joined by * or / */
export const EXPR = String.raw`(?:sizeof\s*\(?\s*\w+\s*\)?|[\w.]+)(?:\s*[*/]\s*(?:sizeof\s*\(?\s*\w+\s*\)?|[\w.]+)){0,3}`;
// a definition of an integer name: #define NAME expr, or NAME (typed or not) = expr: const int KeyBytes = 16, static
// final int KEY_BITS = 256, const val SIZE = 32, const KEY_LEN: usize = 32, constexpr size_t kLen = 32, a Go const
// block, enum { KEY_BYTES = 24 }; a type or modifier word is never the name
const NOTNAME = 'int|uint|long|short|byte|char|var|let|val|const|static|final|readonly|unsigned|size_t|usize|u8|u16|u32|u64|i32|i64|constexpr|private|public|internal|protected';
const INTDEF = new RegExp(String.raw`^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)[ \t]+\(?[ \t]*(${EXPR})[ \t]*\)?[ \t]*$|\b(?!(?:${NOTNAME})\b)([A-Za-z_]\w*)(?:[ \t]*:[ \t]*[\w:<>]+|[ \t]+(?:u?int(?:8|16|32|64)?|usize|size_t))?[ \t]*=[ \t]*(${EXPR})[ \t]*(?=[;,)}\n]|$)`, 'gm');
/** ints(t) → each name the file defines as an integer expression (the first definition of a name counts) */
export const ints = (t) => once(t, 'ints', () => { const out = new Map(); for (const m of t.matchAll(INTDEF)) { const n = m[1] ?? m[3]; if (!out.has(n)) out.set(n, m[2] ?? m[4]); } return out; });
// sizes the libraries name for the code, in bytes: AES key sizes (wolfSSL, CommonCrypto), the AES block, and the digest
// lengths a key buffer is often declared with (unsigned char key[SHA256_DIGEST_LENGTH])
const KNOWN = table('AES_128_KEY_SIZE:16 AES_192_KEY_SIZE:24 AES_256_KEY_SIZE:32 kCCKeySizeAES128:16 kCCKeySizeAES192:24 kCCKeySizeAES256:32 AES_BLOCK_SIZE:16 kCCBlockSizeAES128:16 ' +
  'SHA256_DIGEST_LENGTH:32 CC_SHA256_DIGEST_LENGTH:32 WC_SHA256_DIGEST_SIZE:32 MD5_DIGEST_LENGTH:16 CC_MD5_DIGEST_LENGTH:16 crypto_aead_aes256gcm_KEYBYTES:32');
const OPS = { '': (a, b) => b, '*': (a, b) => a * b, '/': (a, b) => a / b };
/** declOf(t, name) → the length expression a byte buffer of that name is declared with (C and C++ arrays, std::array,
 *  a Rust [u8; N], a Go [N]byte), or undefined */
export const declOf = (t, name) => look(t, 'decl ' + name, () => (new RegExp(String.raw`(?:\b(?:unsigned\s+char|uint8_t|u8|byte|BYTE|uint8|UInt8)\s+|\bstd::array<\s*(?:std::)?(?:uint8_t|unsigned\s+char|byte)\s*,\s*(${EXPR})\s*>\s*)${name}\b\s*(?:\[\s*(${EXPR})\s*\])?|\b${name}\s*(?::\s*\[u8;\s*(${EXPR})\s*\]|\s+\[\s*(${EXPR})\s*\]byte)`).exec(t) ?? []).slice(1).find(Boolean));
/** term(t, w, seen) → the value of one term: a number (with _ separators or a type suffix), a size a library names, or
 *  a name the file defines (seen: the names already being read, so a definition that loops ends) */
export function term(t, w, seen) {
  const d = /^(?:0x[0-9a-f]+|\d[\d_]*)(?:[ul]+|usize|[ui]\d+)?$/i.exec(w);
  if (d) return Number(d[0].replace(/_|(?<=\d)(?:[ul]+|usize|[ui]\d+)$/gi, ''));
  const name = w.split('.').pop(), k = get(KNOWN, name), x = ints(t).get(name);
  return seen.has(name) ? NaN : k ? Number(k) : x ? num(t, x, new Set([...seen, name])) : NaN;
}
/** num(t, e) → the integer an expression stands for in this file (KeyBytes * 8, sizeof key, KEY_BITS / 8), or NaN */
export const num = (t, e, seen = new Set()) => once(t, 'num ' + e, () => [...String(e).matchAll(/([*/]?)\s*(?:sizeof\s*\(?\s*(\w+)\s*\)?|([\w.]+))/g)]
  .reduce((acc, [, op, sz, w]) => OPS[op](acc, sz ? (seen.has(sz) ? NaN : num(t, declOf(t, sz) ?? '', new Set([...seen, sz]))) : term(t, w, seen)), NaN));
const SIZES = { bits: table('128:128 192:192 256:256'), bytes: table('16:128 24:192 32:256'), either: table('16:128 24:192 32:256 128:128 192:192 256:256') };
const BYTES = SIZES.bytes;
/** bitsOf(t, e, unit) → the AES key bits ('128' | '192' | '256') an expression gives, read as bits, as bytes, or as either
 *  (16, 24 and 32 as bytes), or undefined */
export const bitsOf = (t, e, unit, seen) => get(SIZES[unit], String(num(t, e, seen)));
const by = (unit) => (m, t) => bitsOf(t, m.slice(1).find(Boolean), unit);
const argAt = (unit, n) => (m, t) => bitsOf(t, splitArgs(args(t, m.index + m[0].length))[n] ?? '', unit);
const tail = (m, t) => splitArgs(args(t, m.index + m[0].length)).slice(-2).map((x) => bitsOf(t, x, 'bytes')).find(Boolean);
const RX = (s) => new RegExp(s.replace(/EXPR/g, EXPR), 'g');
// a key size the file states: a key-size or key-length setting, KeyGenerator.init, setKeySize, a CommonCrypto or CryptoKit
// size, a key buffer, a KDF asked for that many bytes, a set-key call given the bits or bytes; each [regex, its bits]
export const KEYPOS = [
  [RX(String.raw`\b\w*(?:KEY|Key|key)_?(?:SIZE|Size|size|LENGTH|Length|length|LEN|Len|len|BITS|Bits|bits|BYTES|Bytes|bytes)\w*\s*(?::\s*\w+\s*)?(?::?=|:)\s*(EXPR)`), by('either')],
  [RX(String.raw`(?:\.|[{;]\s*)init\(\s*(EXPR)\s*[,)]|\bsetKeySize\(\s*(EXPR)\s*\)|\bkCCKeySizeAES(128|192|256)\b`), by('bits')],
  [RX(String.raw`\bSymmetricKey(?:Size)?\s*\(\s*(?:size\s*:\s*)?\.bits(128|192|256)\b|\bSymmetricKeySize\.bits(128|192|256)\b|\bSymmetricKeySize\s*\(\s*bitCount\s*:\s*(EXPR)`), by('bits')],
  [RX(String.raw`\b\w*[Kk]ey\w*\s*(?::\s*[\w<>\[\]]+\s*)?:?=\s*(?:new\s+byte\s*\[\s*|make\(\s*\[\]byte\s*,\s*|ByteArray\(\s*|vec!\[\s*0u8\s*;\s*|\[\s*0u8\s*;\s*|\w+\.GetBytes\(\s*)(EXPR)|\b\w*[Kk]ey\w*\s*:\s*\[u8;\s*(EXPR)\s*\]|\b\w*[Kk]ey\w*\s+\[\s*(EXPR)\s*\]byte|\b(?:unsigned\s+char|uint8_t|u8|byte|BYTE|uint8|UInt8)\s+\w*[Kk]ey\w*\s*\[\s*(EXPR)\s*\]|\bstd::array<\s*(?:std::)?(?:uint8_t|unsigned\s+char|byte)\s*,\s*(EXPR)\s*>\s*\w*[Kk]ey|\boutput(?:Length|ByteCount)\s*:\s*(EXPR)`), by('bytes')],
  [/\b\w*[Kk]ey\w*\s*=\s*[\w.]*GetBytes\(\s*(?:"([^"\n]*)"|([A-Za-z_]\w*))\s*\)/g, (m, t) => get(BYTES, String((m[1] ?? bound(t, m[2]) ?? '').length))],
  [/\bPBEKeySpec\s*\(/g, argAt('bits', 3)],
  [/\b(?:pbkdf2|argon2|scrypt)\.(?:Key|IDKey)\s*\(|\b\w*[Kk]ey\w*\s*=\s*(?:Rfc2898DeriveBytes|KeyDerivation)\.Pbkdf2\s*\(/g, tail],
  [/\bmbedtls_aes_setkey_(?:enc|dec)\s*\(|\bmbedtls_cipher_setkey\s*\(/g, argAt('bits', 2)],
  [/\bmbedtls_(?:gcm|ccm)_setkey\s*\(/g, argAt('bits', 3)],
  [/\bAES_set_(?:en|de)crypt_key\s*\(/g, argAt('bits', 1)],
  [/\bwc_Aes(?:Gcm|Ccm|Ctr|Cbc|Xts)?SetKey\w*\s*\(/g, argAt('bytes', 2)],
  [/\bEVP_CIPHER_CTX_set_key_length\s*\(/g, argAt('bytes', 1)],
  [/\bCCCrypt\s*\(|\bCCCryptorCreate\s*\(/g, argAt('bytes', 4)],
  [/\bCCCryptorCreateWithMode\s*\(/g, argAt('bytes', 6)],
];
/** fileAes(t) → the AES the file's keys are made at: one size stated, that size; none or two, aes-unknown */
export function fileAes(t) {
  return once(t, 'aes', () => {
    const sizes = new Set(KEYPOS.flatMap(([re, fn]) => [...t.matchAll(re)].map((m) => fn(m, t))).filter(Boolean));
    return sizes.size === 1 ? aesOf([...sizes][0]) : 'aes-unknown';
  });
}
/** sized(t) → a mapper that gives an unsized AES the size the file shows */
export const sized = (t) => (p) => (/^aes-unknown$/.test(p) ? fileAes(t) : p);

// ── shared readers ───────────────────────────────────────────────────────────────────────────────────────────────────
/** curveAx(t, i, p) → the axis of a curve named at i: confidentiality on a line about agreement, else identity; any
 *  other primitive keeps its own axis */
export const curveAx = (t, i, p = 'p-256') => (/^(?:p-\d|secp)/.test(p) ? (/diffie|ecdh|agree|exchange|derive|shared|scalarmult/i.test(lineOf(t, i)) ? C : ID) : axisOf(p));
/** digestIn(s) → the first digest written in s (MD5, SHA-1, SHA-2, SHA-3), in capitals and digits, or '': a SHA-2 named
 *  as OpenSSL 3 names it (SHA2-256, SHA2_512, SHA2-512/256) is that SHA */
export const digestIn = (s) => UP((/MD5|SHA3[-_]?(?:256|384|512)|SHA(?:2?[-_]?(?:224|256|384|512)|-?1)(?!\d)/i.exec(s) ?? [''])[0]).replace(/^SHA2(?=\d{3})/, 'SHA');
// how a key argument shows its own size: [regex, unit]
const KEYIN = [
  [/\.bits(128|192|256)\b/, 'bits'], [RX(String.raw`\bbitCount\s*:\s*(EXPR)`), 'bits'], [RX(String.raw`\bsize\s*:\s*(EXPR)`), 'bits'],
  [RX(String.raw`\[\s*(?:0\s*)?(?::|\.\.)\s*(EXPR)\s*\]`), 'bytes'],
  [RX(String.raw`(?:\bnew\s+byte\s*\[|\bmake\(\s*\[\]byte\s*,|\bByteArray\(|\[\s*0u8\s*;|\bGetBytes\()\s*(EXPR)`), 'bytes'],
].map(([re, unit]) => [new RegExp(re.source), unit]);
// a key that is a digest is the digest's length: SHA-256 (and SHA3-256, BLAKE2b-256) 32 bytes, MD5 16
const DIGESTKEY = [[/\b(?:sha256\.Sum256|sha3\.Sum256|blake2b\.Sum256|SHA256\.HashData|SHA256\.Create\s*\(\s*\)\.ComputeHash|Sha256::digest|SHA256\.hash)\b|\bMessageDigest\.getInstance\s*\(\s*"SHA-256"\s*\)/, '256'],
  [/\b(?:md5\.Sum|MD5\.HashData|MD5\.Create\s*\(\s*\)\.ComputeHash)\b|\bMessageDigest\.getInstance\s*\(\s*"MD5"\s*\)/, '128']];
/** rhsOf(t, name) → what a name is first assigned in this file (the text after its = up to the end of the statement) */
export const rhsOf = (t, name) => look(t, 'rhs ' + name, () => (new RegExp(String.raw`\b${name}\b\s*(?::\s*[^=\n;]{1,40})?(?::=|=)(?!=)\s*([^;\n]{1,200})`).exec(t) ?? [])[1]);
/** keyBits(t, e) → the AES key bits a key argument shows: a slice, a literal, a copyOf, a buffer made in it, a digest it
 *  is (SHA-256, MD5), else a name in it, through its declaration, what it is assigned, or the string it is bound to; else
 *  undefined */
export function keyBits(t, e, seen = new Set(), budget = Array(40).fill(1)) {
  if (!budget.pop()) return undefined;
  const s = String(e), c = /\bcopyOf(?:Range)?\s*\(/.exec(s), code = s.replace(/"[^"\n]*"|'[^'\n]*'/g, '""');
  const own = [c ? bitsOf(t, splitArgs(args(s, c.index + c[0].length)).pop() ?? '', 'bytes', seen) : undefined,
    ...KEYIN.map(([re, unit]) => { const m = re.exec(s); return m ? bitsOf(t, m[1], unit, seen) ?? (/^[A-Za-z_]\w*$/.test(m[1]) ? keyBits(t, m[1], seen, budget) : undefined) : undefined; }),
    ...strs(s).map((x) => get(BYTES, String(x.length))), ...DIGESTKEY.filter(([re]) => re.test(s)).map(([, b]) => b)].find(Boolean);
  if (own) return own;
  // a name in it: the buffer it is declared as, what it is assigned, or the string it holds (each name read once)
  for (const [n] of code.matchAll(/\b[A-Za-z_]\w*\b(?!\s*\()/g)) {
    const more = new Set([...seen, n]), d = declOf(t, n), r = rhsOf(t, n), b = bound(t, n);
    const bits = seen.has(n) ? undefined : d ? bitsOf(t, d, 'bytes', more) : r ? keyBits(t, r, more, budget) : b ? get(BYTES, String(b.length)) : undefined;
    if (bits) return bits;
  }
  return undefined;
}
/** keyAes(t, a) → the AES a key argument stands for: the size the key shows, else what the file shows */
export const keyAes = (t, a) => { const b = keyBits(t, a); return b ? aesOf(b) : fileAes(t); };
const SSHK = table('rsa:ssh-rsa ed25519:ssh-ed25519 ecdsa:ssh-ecdsa dsa:dsa');
/** a private key file named by a relative path (in the repository): a .key, a key or private .pem, a .pem or .der in a
 *  keys, private or secrets folder (not a certificate or public key), a keystore, an SSH host key or user key */
export const KEYPATH = /^(?![/~$%\\]|[A-Za-z]:)[^\n]*?(?:\.key|(?:^|[/_.-])(?:priv(?:ate)?|key|privkey)[\w.-]*\.pem|(?:^|\/)(?:keys?|private|secrets?)\/(?!(?:[^\n]*[/_.-])?ca[_.-]|[^\n]*(?:cert|crt|pub|chain))[\w.-]+\.(?:pem|der)|\.p12|\.pfx|\.p8|\.jks|\.keystore|(?:^|\/)ssh_host_(rsa|ed25519|ecdsa|dsa)_key|(?:^|\/)id_(rsa|ed25519|ecdsa|dsa))$/i;
/** keyFiles(a, t, res) → a private-key-file hit for a private key path a call is given: a string in it, a name bound to
 *  one, or its parts joined as a path (and the SSH key type an id_ or host key file names); parts that start outside the
 *  project (an absolute folder first) name no file of it; res: a resource path (a leading / or classpath: is the
 *  project's root) */
export const keyFiles = (a, t = '', res = false) => {
  const ss = splitArgs(a).flatMap((x) => (/^[A-Za-z_]\w*$/.test(x) ? [bound(t, x)].filter(Boolean) : strs(x))).map((s) => (res ? s.replace(/^(?:classpath\*?:)?\/?/, '') : s));
  return (/^(?:[/~$%\\]|[A-Za-z]:)/.test(ss[0] ?? '') ? [] : [...ss, ss.join('/')]).map((s) => KEYPATH.exec(s)).filter(Boolean).slice(0, 1).flatMap((k) => { const ty = k[1] ?? k[2]; return [h('private-key-file', 'a private key file in the repository', C), ...(ty ? [h(get(SSHK, ty.toLowerCase()), 'SSH key file ' + ty, ID)] : [])]; });
};
/** sshKeys(t) → the SSH key types a file makes or loads, or unknown */
export const sshKeys = (t) => once(t, 'ssh', () => {
  const k = [[/id_ed25519|ssh-ed25519|KeyAlgoED25519|SSH_KEYTYPE_ED25519/, 'ssh-ed25519'], [/id_rsa\b|ssh-rsa|KeyAlgoRSA|SSH_KEYTYPE_RSA/, 'ssh-rsa'], [/id_ecdsa|ecdsa-sha2|KeyAlgoECDSA|SSH_KEYTYPE_ECDSA/, 'ssh-ecdsa']].filter(([re]) => re.test(t)).map(([, p]) => p);
  return k.length ? k : ['unknown'];
});
const KEYALGO = [[/RSA/, 'ssh-rsa'], [/ED25519/, 'ssh-ed25519'], [/ECDSA/, 'ssh-ecdsa'], [/DSA/, 'dsa']];
const keyAlgo = (n) => KEYALGO.filter(([re]) => re.test(n)).slice(0, 1).map(([, p]) => p);
const PAD = [[/oaep/i, 'rsa-oaep', C], [/pss/i, 'rsa-pss', ID], [/crypt/i, 'rsa-pkcs1', C], [/pkcs1/i, 'rsa-pkcs1', ID], [/[^]/, 'rsa', ID]];
/** pad(s, via) → the RSA padding a name or constant stands for */
export const pad = (s, via) => PAD.filter(([re]) => re.test(s)).slice(0, 1).map(([, p, axis]) => h(p, via, axis));

// tables of the rules below
const GOHASH = table('md5:md5 sha1:sha1 sha256:sha-256 sha512:sha-512 sha3:sha3 blake2b:blake2 blake2s:blake2 blake3:blake3');
const GOHMAC = table('sha1.New:hmac-sha1 md5.New:hmac-md5 sha256.New:hmac-sha256 sha256.New224:hmac-sha256 sha512.New:hmac-sha512 sha512.New384:hmac-sha384 sha512.New512_256:hmac-sha512 sha3.New256:hmac-sha256 sha3.New512:hmac-sha512 crypto.SHA1.New:hmac-sha1 crypto.MD5.New:hmac-md5 crypto.SHA256.New:hmac-sha256 crypto.SHA384.New:hmac-sha384 crypto.SHA512.New:hmac-sha512');
const GORSA = table('GenerateKey:rsa:identity GenerateMultiPrimeKey:rsa:identity EncryptOAEP:rsa-oaep:confidentiality DecryptOAEP:rsa-oaep:confidentiality SignPSS:rsa-pss:identity VerifyPSS:rsa-pss:identity SignPKCS1v15:rsa-pkcs1:identity VerifyPKCS1v15:rsa-pkcs1:identity EncryptPKCS1v15:rsa-pkcs1:confidentiality DecryptPKCS1v15:rsa-pkcs1:confidentiality DecryptPKCS1v15SessionKey:rsa-pkcs1:confidentiality');
const GOX509 = table('CreateCertificate:x509-classic CreateCertificateRequest:x509-classic ParseCertificate:x509-classic ParseCertificates:x509-classic CreateRevocationList:x509-classic ParseCertificateRequest:x509-classic ParsePKCS1PrivateKey:rsa MarshalPKCS1PrivateKey:rsa ParsePKCS1PublicKey:rsa MarshalPKCS1PublicKey:rsa ParseECPrivateKey:ecdsa MarshalECPrivateKey:ecdsa ParsePKCS8PrivateKey:unknown ParsePKIXPublicKey:unknown');
const CRATES = table('ed25519_dalek:ed25519 ed25519:ed25519 x25519_dalek:x25519 curve25519_dalek:x25519 p256:p-256 p384:p-384 p521:p-521 k256:secp256k1 secp256k1:secp256k1 ml_kem:ml-kem ml_dsa:ml-dsa slh_dsa:slh-dsa pqcrypto_kyber:ml-kem pqcrypto_mlkem:ml-kem pqcrypto_dilithium:ml-dsa pqcrypto_mldsa:ml-dsa pqcrypto_sphincsplus:slh-dsa libcrux_ml_kem:ml-kem libcrux_ml_dsa:ml-dsa fips203:ml-kem fips204:ml-dsa fips205:slh-dsa pqc_kyber:ml-kem pqc_dilithium:ml-dsa crystals_dilithium:ml-dsa kyberlib:ml-kem blake2:blake2 blake3:blake3 sha3:sha3 sha1:sha1 sha1_smol:sha1 md5:md5 md_5:md5 chacha20poly1305:chacha20-poly1305 cryptosecretbox:xsalsa20-poly1305 cryptobox:nacl-box argon2:argon2 bcrypt:bcrypt scrypt:scrypt rcgen:x509-classic x448:x448 ed448_goldilocks:ed448 sequoia_openpgp:pgp pgp:pgp rsa:rsa dsa:dsa sha2:sha2 aes_gcm_siv:aes aes_gcm:aes aes:aes');
/** crate(name, t, i) → what a Rust crate path stands for: a SHA-2 or AES crate by the type it names next, a NIST curve
 *  crate by whether it signs or agrees */
export function crate(name, t, i) {
  const p = get(CRATES, name.replace(/^crypto_/, 'crypto')), next = t.slice(i, i + 200).split(/[;\n]/)[0], via = 'library path ' + name;
  if (/^sha2$/.test(p)) return [h(named((/Sha(?:224|256|384|512)/.exec(next) ?? ['SHA256'])[0])[0], via)];
  if (/^aes$/.test(p)) return [h(sized(t)(aesOf((/Aes(128|192|256)/.exec(next) ?? [])[1])), via)];
  if (/^p-/.test(p)) return /ecdh|EphemeralSecret|SharedSecret|diffie_hellman/.test(next) ? [h(p, via, C), h('ecdh', via, C)] : [h(p, via, ID)];
  return p ? [h(p, via)] : [];
}
const RINGCTX = /\b(?:ring|aws_lc_rs)::/;
const SODCTX = /\b(?:sodiumoxide|dryoc|libsodium_sys)\b/;
const SODN = table('box_:nacl-box sealedbox:nacl-box secretbox:xsalsa20-poly1305 sign:nacl-sign pwhash:argon2 argon2id13:argon2 scryptsalsa208sha256:scrypt generichash:blake2 kx:x25519 aead:chacha20-poly1305');
// libsodium calls the first rules do not read: [name, primitive, axis], the first that matches decides
const SODC = [[/_to_curve25519$/, 'x25519', C], [/^sign/, 'nacl-sign', ID], [/^aead_aes256gcm/, 'aes-256', C], [/^auth_hmacsha256/, 'hmac-sha256', I], [/^auth/, 'hmac-sha512', I],
  [/^hash_sha256/, 'sha-256', I], [/^hash/, 'sha-512', I], [/^secretstream/, 'chacha20-poly1305', C], [/^kdf_hkdf/, 'hkdf-sha256', C], [/^kdf/, 'blake2', C], [/^pwhash/, 'scrypt', C]];
const LAZY = table('Box:nacl-box SecretBox:xsalsa20-poly1305 Sign:nacl-sign PwHash:argon2 AeadXChaCha20Poly1305:chacha20-poly1305 AeadChaCha20Poly1305:chacha20-poly1305 AeadAES256GCM:aes-256 Kx:x25519 GenericHash:blake2 AuthHMACSha256:hmac-sha256 AuthHMACSha512:hmac-sha512 ScalarMult:x25519');
const PKEYS = table('generate_ed25519:ed25519 generate_ed448:ed448 generate_x25519:x25519 generate_x448:x448 ec_gen:ecdsa');
const GROUPSET = /\b(?:SSL_CTX_set1_groups|SSL_set1_groups|SSL_CTX_set1_curves|SSL_set1_curves|set_groups_list|set_curves_list)\w*\s*\(/;
const JCA_AXIS = table('MessageDigest:integrity Mac:integrity Cipher:confidentiality Signature:identity KeyPairGenerator:identity KeyGenerator:confidentiality KeyAgreement:confidentiality SecretKeyFactory:confidentiality KeyFactory:identity SSLContext:confidentiality CertificateFactory:identity KeyStore:identity KEM:confidentiality');
const JCA_API = table('Cipher:cipher KeyAgreement:agree cipher:cipher agree:agree kem:agree');
const KEYISH = /^(?:rsa|unknown|p-\d|ecdsa|secp)/;
// classes constructed (with arguments or a C# object initializer, or called through a static factory) whose name says what they use: BouncyCastle, Spring Security,
// Nimbus, password hashing libraries, .NET classes and their providers
export const CLS = table('SHA1Digest:sha1 SHA224Digest:sha-256 SHA256Digest:sha-256 SHA384Digest:sha-384 SHA512Digest:sha-512 SHA3Digest:sha3 KeccakDigest:sha3 SHAKEDigest:sha3 MD5Digest:md5 Blake2bDigest:blake2 Blake2sDigest:blake2 Blake3Digest:blake3 ' +
  'Ed25519Signer:ed25519 Ed25519ctxSigner:ed25519 Ed25519phSigner:ed25519 Ed448Signer:ed448 Ed25519KeyPairGenerator:ed25519 Ed448KeyPairGenerator:ed448 X25519Agreement:x25519 X25519KeyPairGenerator:x25519 X448Agreement:x448 ' +
  'RSAEngine:rsa RSABlindedEngine:rsa OAEPEncoding:rsa-oaep PKCS1Encoding:rsa-pkcs1 PSSSigner:rsa-pss RSADigestSigner:rsa-pkcs1 RSAKeyPairGenerator:rsa ECDSASigner:ecdsa-signer ECKeyPairGenerator:ecdsa ECDHBasicAgreement:ecdh ECDHCBasicAgreement:ecdh DSASigner:dsa DSAKeyPairGenerator:dsa DHBasicAgreement:dh DHKeyPairGenerator:dh ' +
  'AESEngine:aes-unknown AESFastEngine:aes-unknown AESLightEngine:aes-unknown DESedeEngine:3des DESEngine:des RC4Engine:rc4 SCrypt:scrypt SCryptUtil:scrypt Argon2BytesGenerator:argon2 OpenBSDBCrypt:bcrypt BCrypt:bcrypt HMac:hmac PKCS5S2ParametersGenerator:pbkdf2 HKDFBytesGenerator:hkdf ' +
  'X509v3CertificateBuilder:x509-classic JcaX509v3CertificateBuilder:x509-classic X509v1CertificateBuilder:x509-classic JcaX509v1CertificateBuilder:x509-classic PKCS10CertificationRequestBuilder:x509-classic JcaPKCS10CertificationRequestBuilder:x509-classic ' +
  'PGPSignatureGenerator:pgp PGPEncryptedDataGenerator:pgp PGPSecretKeyRing:pgp PGPPublicKeyRing:pgp PGPKeyRingGenerator:pgp JcePGPDataEncryptorBuilder:pgp BcPGPDataEncryptorBuilder:pgp PGPPublicKeyRingCollection:pgp PGPSecretKeyRingCollection:pgp ' +
  'MLKEMKeyPairGenerator:ml-kem MLKEMGenerator:ml-kem MLKEMExtractor:ml-kem KyberKeyPairGenerator:ml-kem MLDSASigner:ml-dsa MLDSAKeyPairGenerator:ml-dsa DilithiumSigner:ml-dsa SLHDSASigner:slh-dsa SPHINCSPlusSigner:slh-dsa ' +
  'BCryptPasswordEncoder:bcrypt Argon2PasswordEncoder:argon2 SCryptPasswordEncoder:scrypt Pbkdf2PasswordEncoder:pbkdf2 StandardPasswordEncoder:sha-256 Md5PasswordEncoder:md5 LdapShaPasswordEncoder:sha1 MessageDigestPasswordEncoder:digest ShaPasswordEncoder:sha ' +
  'Argon2Factory:argon2 Argon2Swift:argon2 Argon2:argon2 Argon2id:argon2 Argon2i:argon2 Argon2d:argon2 ScryptEncoder:scrypt PasswordHasher:pbkdf2-sha256 Rfc2898DeriveBytes:pbkdf2 KeyDerivation:pbkdf2 HKDF:hkdf ' +
  'RSASSASigner:jwt-rs RSASSAVerifier:jwt-rs MACSigner:jwt-hs MACVerifier:jwt-hs RSAEncrypter:rsa-oaep RSADecrypter:rsa-oaep ECDHEncrypter:ecdh ECDHDecrypter:ecdh ECDSAVerifier:ecdsa-signer Ed25519Verifier:ed25519 RSAKeyGenerator:rsa ECKeyGenerator:ecdsa OctetKeyPairGenerator:ed25519 ' +
  'CertificateRequest:x509-classic X509Certificate2:x509-classic X509Certificate:x509-classic X509CertificateLoader:x509-classic TripleDESCryptoServiceProvider:3des DESCryptoServiceProvider:des RC2CryptoServiceProvider:unknown ' +
  'RSACryptoServiceProvider:rsa RSACng:rsa RSAOpenSsl:rsa DSACryptoServiceProvider:dsa ECDsaCng:ecdsa ECDsaOpenSsl:ecdsa ECDiffieHellmanCng:ecdh ECDiffieHellmanOpenSsl:ecdh AesManaged:aes-unknown AesCryptoServiceProvider:aes-unknown AesCng:aes-unknown RijndaelManaged:aes-unknown ' +
  'RSAPKCS1SignatureFormatter:rsa-pkcs1 RSAPKCS1SignatureDeformatter:rsa-pkcs1 RSAOAEPKeyExchangeFormatter:rsa-oaep RSAOAEPKeyExchangeDeformatter:rsa-oaep RSAPKCS1KeyExchangeFormatter:rsa-pkcs1 RSAPKCS1KeyExchangeDeformatter:rsa-pkcs1 ' +
  'SHA1Managed:sha1 SHA256Managed:sha-256 SHA384Managed:sha-384 SHA512Managed:sha-512 MD5CryptoServiceProvider:md5 SHA1CryptoServiceProvider:sha1 SHA256CryptoServiceProvider:sha-256 SHA512CryptoServiceProvider:sha-512 SHA1Cng:sha1 SHA256Cng:sha-256 ' +
  'Sha1Digest:sha1 Sha256Digest:sha-256 Sha384Digest:sha-384 Sha512Digest:sha-512 Sha3Digest:sha3 RsaEngine:rsa OaepEncoding:rsa-oaep Pkcs1Encoding:rsa-pkcs1 PssSigner:rsa-pss RsaDigestSigner:rsa-pkcs1 RsaKeyPairGenerator:rsa ' +
  'Ed25519PrivateKeyParameters:ed25519 Ed25519PublicKeyParameters:ed25519 X25519PrivateKeyParameters:x25519 X25519PublicKeyParameters:x25519 Ed448PrivateKeyParameters:ed448 X448PrivateKeyParameters:x448 ' +
  'RSAKeyParameters:rsa RSAPrivateCrtKeyParameters:rsa RsaKeyParameters:rsa RsaPrivateCrtKeyParameters:rsa ECPrivateKeyParameters:ecdsa ECPublicKeyParameters:ecdsa RsaSecurityKey:jwt-rs ECDsaSecurityKey:jwt-es ' +
  'ECDsaSigner:ecdsa AesEngine:aes-unknown DesEdeEngine:3des DesEngine:des Pkcs5S2ParametersGenerator:pbkdf2 HkdfBytesGenerator:hkdf X509V3CertificateGenerator:x509-classic Pkcs10CertificationRequest:x509-classic ' +
  'JcaContentSignerBuilder:signame HMACSHA1:hmac-sha1 HMACSHA256:hmac-sha256 HMACSHA384:hmac-sha384 HMACSHA512:hmac-sha512 HMACMD5:hmac-md5 HMACSHA3_256:hmac-sha256');
// the classes above whose arguments (or the file) settle what they use
export const CLSFN = {
  hmac: (a) => named('HMAC' + digestIn(a)).concat('unknown').slice(0, 1),
  pbkdf2: (a, m, t) => [/v5_8/.test(m[0]) ? 'pbkdf2-sha256' : pbk(digestOf(t, a))],
  hkdf: (a) => named('HKDF' + digestIn(a)).concat(named('HMAC' + digestIn(a)), 'unknown').slice(0, 1),
  digest: (a) => named(strs(a)[0] ?? '').concat('unknown').slice(0, 1),
  sha: (a) => named('SHA' + (/\b(?:256|384|512)\b/.exec(a) ?? ['1'])[0]),
  'ecdsa-signer': (a, m, t) => [has(t, /nimbusds/) ? 'jwt-es' : 'ecdsa'],
  signame: (a) => named(strs(a)[0] ?? ''),
};
const CLSAX = table('hmac:integrity digest:integrity');
export const CLSRE = new RegExp(`\\b(?:new\\s+)?(${Object.keys(CLS).join('|')})\\s*(?:<[^>\\n]{0,60}>\\s*)?(?:\\(|\\.\\s*\\w+\\s*\\(|(?<=\\bnew\\s+\\w+\\s*)\\{)`, 'g');
/** netHashes(t, a) → the digests a .NET call's arguments name: a HashAlgorithmName written in them or held in a name they
 *  pass, else (a hash chosen by a switch or a setting) each HashAlgorithmName the file writes */
export const netHashes = (t, a) => {
  const own = [...goExpand(t, a).matchAll(/\bHashAlgorithmName\.(\w+)/g)].map(([, x]) => UP(x));
  return own.length ? own : once(t, 'nethash', () => [...new Set([...masked(t).matchAll(/\bHashAlgorithmName\.(\w+)/g)].map(([, x]) => UP(x)))]);
};
const BCAX = table('SignerUtilities:identity CipherUtilities:confidentiality DigestUtilities:integrity MacUtilities:integrity GeneratorUtilities:identity AgreementUtilities:confidentiality');
const NETC = table('RSA:rsa ECDsa:ecdsa ECDiffieHellman:ecdh DSA:dsa Aes:aes-unknown Rijndael:aes-unknown TripleDES:3des DES:des RC2:unknown');
const SODNET = table('PublicKeyBox:nacl-box SealedPublicKeyBox:nacl-box SecretBox:xsalsa20-poly1305 PublicKeyAuth:nacl-sign PasswordHash:argon2 GenericHash:blake2 SecretAeadXChaCha20Poly1305:chacha20-poly1305 SecretAeadChaCha20Poly1305:chacha20-poly1305 SecretAeadAes:aes-256 ScalarMult:x25519');
const KITCURVE = table('P256Signing:p-256 P384Signing:p-384 P521Signing:p-521 Curve25519Signing:ed25519 P256KeyAgreement:p-256 P384KeyAgreement:p-384 P521KeyAgreement:p-521 Curve25519KeyAgreement:x25519');
const HPKE = [[/Curve25519|X25519/, 'x25519'], [/P256/, 'p-256'], [/P384/, 'p-384'], [/P521/, 'p-521'], [/XWing|MLKEM/, 'ml-kem'], [/AES_GCM_256|AES_256/, 'aes-256'], [/AES_GCM_128|AES_128/, 'aes-128'], [/ChaChaPoly/, 'chacha20-poly1305']];
const CCALG = table('DES:des 3DES:3des RC4:rc4 RC2:unknown CAST:unknown Blowfish:unknown');
const SECEC = { ecdsa: ['ecdsa'], ecdh: ['ecdh'], ecies: ['ecdh', 'aes-unknown'] };
const CSCTX = /\bimport\s+CryptoSwift\b/;
const SWSOD = table('box:nacl-box secretBox:xsalsa20-poly1305 sign:nacl-sign pwHash:argon2 genericHash:blake2 keyExchange:x25519 aead.xchacha20poly1305ietf:chacha20-poly1305 auth:hmac-sha512');
/** ccAes(t, i) → the AES of a CommonCrypto call: the key length it is given (kCCKeySizeAES256, a constant), else the one
 *  size the file shows */
export const ccAes = (t, i) => { const w = within(t, i, /\bCCCrypt(?:orCreate(?:WithMode)?)?$/), b = w ? bitsOf(t, splitArgs(w[1])[/WithMode/.test(w[0]) ? 6 : 4] ?? '', 'bytes') : undefined; return b ? aesOf(b) : fileAes(t); };
/** secCurve(t, i) → the curve a Security framework EC key is made on, read in the dictionary that makes it: its
 *  kSecAttrKeySizeInBits, or the Secure Enclave's P-256 */
export const secCurve = (t, i) => { const w = (/[[{][^[{]*$/.exec(t.slice(Math.max(0, i - 300), i)) ?? [''])[0] + /^[^\]}]*/.exec(t.slice(i, i + 300))[0], b = /\bkSecAttrKeySizeInBits\b[^\n,\]]{0,40}?\b(256|384|521)\b/.exec(w); return b ? [h(get(CURVEN, 'P' + b[1]), 'Security EC key ' + b[1] + ' bits', ID)] : /\bkSecAttrTokenIDSecureEnclave\b/.test(w) ? [h('p-256', 'Secure Enclave key P-256', ID)] : []; };
// an EVP digest handed to HMAC, PBKDF2 or HKDF is that MAC or KDF, not a bare hash
/** mdUser(t, i) → the MAC or KDF call a digest made at i is handed to through the variable it is assigned (md = EVP_sha1();
 *  md = legacy ? EVP_sha1() : EVP_sha256(); then HMAC(md, ...)), or '' */
export const mdUser = (t, i) => { const v = /\b([A-Za-z_]\w*)\s*=(?!=)[^;=]{0,80}$/.exec(t.slice(Math.max(0, i - 120), i)); return v ? look(t, 'md ' + v[1], () => (new RegExp(String.raw`\b(HMAC\w*|PKCS5_PBKDF2_HMAC\w*|EVP_PKEY_CTX_set_hkdf_md)\s*\([^;]{0,300}?\b${v[1]}\b`).exec(t) ?? ['', ''])[1]) : ''; };
const EVPFN = [[/^HMAC/, (n) => named('HMAC' + n)], [/PBKDF2/i, (n) => [pbk(UP(n))]], [/hkdf/i, (n) => named('HKDF' + n).concat(named('HMAC' + n)).slice(0, 1)]];
// ── OpenSSL 3: the names a call is given (a string, a #define, a const char *, a table entry, a name macro) and the
//    parameters a file sets (the digest or cipher of a MAC, the digest of a KDF, the group of a key) ─────────────────
/** CAST: a C cast written before a value: (char *), (const char *), (void *) */
const CAST = /^\((?:\s*(?:const|unsigned|signed|char|void|\*))+\s*\)\s*/;
/** CPPCAST, CSTR: a C++ cast around a value (const_cast<char *>(x)), a std::string's characters (x.c_str(), x.data()) */
const CPPCAST = /^(?:const|static|reinterpret)_cast\s*<[^<>]*>\s*\(\s*([^]*?)\s*\)$/, CSTR = /\s*(?:\.|->)\s*(?:c_str|data)\s*\(\s*\)$/;
/** OSSLNAME: an OpenSSL name macro (OSSL_DIGEST_NAME_SHA2_256, OSSL_MAC_NAME_HMAC, OSSL_KDF_NAME_PBKDF2, SN_sha256,
 *  SN_id_scrypt): the name it holds */
const OSSLNAME = /^(?:OSSL_[A-Z]+_NAME_|SN_|LN_)(?:id_)?(\w+)$/;
/** defOf(t, name) → what a name is #defined or first set to when that is not a plain string (#define MAC
 *  OSSL_MAC_NAME_HMAC, char digest[] = QF_DIGEST, const char *md = v2 ? A : B, std::string_view kMd{"SHA256"}), or
 *  undefined */
export const defOf = (t, name) => look(t, 'def ' + name, () => (new RegExp(String.raw`#[ \t]*define[ \t]+${name}[ \t]+([^\n]{1,120})|\b${name}\b[ \t]*(?:\[[^\]\n]{0,40}\][ \t]*)?=(?!=)[ \t]*([^;\n{]{1,120})|\b${name}[ \t]*\{[ \t]*("[^"\n]{1,120}")[ \t]*\}`).exec(t) ?? []).slice(1).find(Boolean));
/** entries(t, name) → the entries of the initializer a table of that name is given ({ "SHA1", [V2] = "SHA2-256",
 *  { "HMAC", "SHA1" } }), [] when the file gives none */
export const entries = (t, name) => look(t, 'tab ' + name, () => { const m = new RegExp(String.raw`\b${name}\s*(?:\[[^\]\n]{0,40}\]\s*){1,2}=\s*\{`).exec(t); return m ? splitArgs(args(t, m.index + m[0].length, '{', '}', 4000)) : []; });
/** ordinal(t, name) → the value of an enum constant: the number it is set to, else one past the constant before it */
export const ordinal = (t, name) => (/^[A-Za-z_]\w*$/.test(name) ? look(t, 'enum ' + name, () => {
  let v = -1;
  for (const [, n, x] of (new RegExp(String.raw`\benum\b[^{};]{0,80}\{([^{}]{0,2000}?\b${name}\b[^{}]{0,2000})\}`).exec(t) ?? ['', ''])[1].matchAll(/([A-Za-z_]\w*)\s*(?:=\s*(\d+)\s*)?(?:,|$)/g)) { v = x ? Number(x) : v + 1; if (n === name) return v; }
  return undefined;
}) : undefined);
/** fields(t, name) → the fields, in order, of the struct a table of that name holds (declared with it, by its struct tag
 *  or by its typedef), [] when the file does not show it */
export const fields = (t, name) => look(t, 'fields ' + name, () => {
  const ty = (new RegExp(String.raw`(\w+)\s+(?:const\s+)?${name}\s*\[`).exec(t) ?? ['', '$^'])[1];
  const body = (new RegExp(String.raw`\{([^{}]{0,800})\}\s*(?:const\s+)?(?:${name}\s*\[|${ty}\s*;)|\bstruct\s+${ty}\s*\{([^{}]{0,800})\}`).exec(t) ?? []).slice(1).find(Boolean) ?? '';
  return body.split(';').map((x) => (/(\w+)\s*(?:\[[^\]]*\])?\s*$/.exec(x) ?? ['', ''])[1]);
});
/** entryNames(t, v, name, field, budget) → the names one table entry holds: its field (.field = x, or the field's place in
 *  the struct), else every string in it, else the name it is */
const entryNames = (t, v, name, field, budget) => {
  const des = field ? new RegExp(String.raw`\.\s*${field}\s*=\s*([^,}]+)`).exec(v) : null, inner = /^\{([^]*)\}$/.exec(v), pos = inner ? splitArgs(inner[1])[(fields(t, name) ?? []).indexOf(field)] : undefined;
  return des ? namesOf(t, des[1], budget) : pos ? namesOf(t, pos, budget) : inner ? strs(v) : namesOf(t, v, budget);
};
/** tableNames(t, name, idx, field, budget) → the names a table entry holds: the entry its index names (a designated
 *  [KEY] =, a number, an enum constant's place), else each entry (an index the file does not settle) */
function tableNames(t, name, idx, field, budget) {
  const kv = (entries(t, name) ?? []).map((x) => /^\[\s*([^\]]*?)\s*\]\s*=\s*([^]*)$/.exec(x) ?? [x, '', x]), at = /^\d+$/.test(idx) ? Number(idx) : ordinal(t, idx);
  const one = new Map(kv.map(([, k, v]) => [k, v])).get(idx) ?? (kv[at] ?? [])[2];
  return (one ? [one] : kv.map(([, , v]) => v)).flatMap((v) => entryNames(t, v, name, field, budget));
}
/** namesOf(t, e) → the algorithm names an argument stands for: each string written in it, both sides of a condition, the
 *  string a name is bound to, what a name is #defined or set to (followed, 40 steps at most), the entry of a table it
 *  indexes, an OpenSSL name macro read as the name it holds, through a C or C++ cast or .c_str(); what a call returns names nothing */
export function namesOf(t, e, budget = Array(40).fill(1)) {
  const s = String(e).trim().replace(CAST, '').replace(CPPCAST, '$1').replace(CSTR, ''), cond = /^[^?]*\?([^:]*):([^]*)$/.exec(s), ix = /^([A-Za-z_]\w*)\s*\[\s*([^\]]*?)\s*\](?:\s*(?:\.|->)\s*(\w+))?$/.exec(s);
  if (!budget.pop()) return [];
  if (/^["']/.test(s)) return strs(s);
  if (cond) return [...namesOf(t, cond[1], budget), ...namesOf(t, cond[2], budget)];
  if (ix) return tableNames(t, ix[1], ix[2], ix[3], budget);
  if (!/^[A-Za-z_]\w*$/.test(s)) return [];
  const b = bound(t, s), d = defOf(t, s), m = OSSLNAME.exec(s);
  return b ? [b] : d ? namesOf(t, d, budget) : m ? [m[1]] : [];
}
/** param(kind, what) → the keys an OpenSSL 3 parameter is set by (kind MAC, KDF; what DIGEST, CIPHER): its macro, the
 *  shared ALG macro, the string */
export const param = (kind, what) => String.raw`OSSL_(?:${kind}|ALG)_PARAM_${what}\b|"${what.toLowerCase()}"`;
/** paramsOf(t, key) → the names this file's code gives an OpenSSL 3 parameter, wherever the key is passed with its value:
 *  OSSL_PARAM_construct_utf8_string(KEY, v, 0), OSSL_PARAM_utf8_string(KEY, v, 0), OSSL_PARAM_BLD_push_utf8_string(b,
 *  KEY, v, 0), a helper given KEY, v (key: a regex source) */
export const paramsOf = (t, key) => once(t, 'param ' + key, () => [...t.matchAll(new RegExp(String.raw`[(,]\s*(?:${key})\s*,`, 'g'))].filter((m) => !inString(t, m.index)).flatMap((m) => namesOf(t, splitArgs(args(t, m.index + m[0].length))[0] ?? '')));
/** fileDigest(t) → the digest an OpenSSL file sets as a MAC or KDF parameter, else the first EVP digest it names */
export const fileDigest = (t) => once(t, 'digest', () => paramsOf(t, param('MAC|KDF', 'DIGEST')).map(digestIn).find(Boolean) ?? digestIn((/\bEVP_(?:md5|sha\w+)\s*\(\s*\)/.exec(t) ?? [''])[0]));
/** keyed(t, kind, n, subs) → what a fetched MAC or KDF stands for: HMAC, HKDF and PBKDF2 over each digest it is given (in
 *  the call, or a parameter the file sets; else the digest the file names), CMAC and GMAC by each cipher it is given,
 *  KMAC as SHA-3, any other by its name */
export function keyed(t, kind, n, subs) {
  const N = UP(n), K = kind.toUpperCase(), f = /^(?:HMAC|HKDF|PBKDF2)$/.test(N) ? EVPFN.find(([re]) => re.test(N)) : undefined;
  if (/^(?:CMAC|GMAC)$/.test(N)) return [...subs, ...paramsOf(t, param(K, 'CIPHER'))].flatMap((c) => named(c, 'cipher')).map(sized(t));
  if (/^KMAC/.test(N)) return ['sha3'];
  if (!f) return named(n);
  const ds = [...subs, ...paramsOf(t, param(K, 'DIGEST'))].map(digestIn).filter(Boolean);
  return (ds.length ? ds : [fileDigest(t)]).flatMap((d) => f[1](d));
}
const FETCH = table('EVP_MD_fetch:md EVP_get_digestbyname:md EVP_Q_digest:md EVP_CIPHER_fetch:cipher EVP_get_cipherbyname:cipher EVP_ASYM_CIPHER_fetch:cipher EVP_PKEY_CTX_new_from_name:pkey EVP_PKEY_Q_keygen:pkey EVP_KEYMGMT_fetch:pkey EVP_SIGNATURE_fetch:sig EVP_KEM_fetch:kem EVP_KEYEXCH_fetch:agree EVP_MAC_fetch:mac EVP_Q_mac:mac EVP_KDF_fetch:kdf');
const KAX = table('md:integrity mac:integrity cipher:confidentiality kem:confidentiality agree:confidentiality kdf:confidentiality sig:identity');
/** fetched(fn, a, t, user) → what an OpenSSL 3 fetch or one-shot call names: every algorithm name it is given (a MAC or
 *  KDF with its digest or cipher; a digest handed to HMAC, PBKDF2 or HKDF, user, as that MAC or KDF; an id- alias as its name) */
export function fetched(fn, a, t, user = '') {
  const kind = get(FETCH, fn), vs = splitArgs(a).map((x) => namesOf(t, x).map((s) => s.replace(/^id-/i, ''))).filter((x) => x.length), ss = vs.flat(), via = 'OpenSSL ' + fn + ' ' + ss.join(' ');
  const f = /^md$/.test(kind) ? EVPFN.find(([re]) => re.test(user)) : undefined, axis = /hkdf|PBKDF2/i.test(f ? user : '') ? C : get(KAX, kind);
  const ps = /^(?:mac|kdf)$/.test(kind) ? (vs[0] ?? []).flatMap((n) => keyed(t, kind, n, vs.slice(1).flat())) : f ? ss.flatMap((s) => f[1](digestIn(s))) : ss.flatMap((s) => named(s, get(JCA_API, kind) ?? '')).map(sized(t));
  return ps.length ? hs(ps, via, axis) : [h('unknown', via, axis ?? ID)];
}
const MBED = table('sha1:sha1 sha256:sha-256 sha512:sha-512 sha3:sha3 md5:md5 aes:aes gcm:aes ccm:aes rsa:rsa ecdsa:ecdsa ecdh:ecdh des3:3des des:des arc4:rc4 chachapoly:chacha20-poly1305 chacha20:chacha20-poly1305 hkdf:hkdf ssl_conf:tls');
/** mbed(m, t, a) → what an mbedTLS call uses: AES at the bits it is given (its last argument), RSA by its padding,
 *  SHA-512 or SHA-384 */
export function mbed(m, t, a) {
  const v = get(MBED, m[1]), via = 'mbedTLS ' + m[1] + m[2];
  if (/^aes$/.test(v)) return [h(sized(t)(aesOf(bitsOf(t, splitArgs(a).pop() ?? '', 'bits'))), via, C)];
  if (/^rsa$/.test(v)) return pad('rsa' + m[2], via);
  if (/^hkdf$/.test(v)) return [h(named('HKDF' + digestIn(a))[0] ?? named('HMAC' + digestIn(a))[0] ?? 'unknown', via, C)];
  if (/^tls$/.test(v)) return /^_(?:min|max)_(?:tls_)?version|^_ciphersuites|^_curves|^_groups/.test(m[2]) ? [h('tls-classic', via, C)] : [];
  if (/^sha-512$/.test(v)) return [h(/,\s*1\s*$/.test(a) ? 'sha-384' : v, via, I)];
  return [h(v, via)];
}
const MBPK = table('RSA:rsa ECKEY:ecdsa ECDSA:ecdsa ECKEY_DH:ecdh');
/** mbedConst(m, t, i) → what an mbedTLS constant names: a curve, a cipher, a key type, a digest (HMAC in a file that
 *  MACs), a TLS group, an RSA padding */
export function mbedConst(m, t, i) {
  const kind = m[1], x = m[2], via = 'mbedTLS ' + m[0];
  if (/^PK$/.test(kind)) return get(MBPK, x) ? [h(get(MBPK, x), via)] : [];
  if (/^MD$/.test(kind)) return hs(named((has(t, /mbedtls_md_hmac|mbedtls_md_setup\s*\([^;]{0,200}?,\s*1\s*\)/) ? 'HMAC' : '') + x), via);
  if (/^SSL_IANA_TLS_GROUP$/.test(kind)) return hs(groupsOf(x), via, C);
  if (/^RSA_PKCS$/.test(kind)) return pad(/^V15$/.test(x) ? 'pkcs1' : 'rsa', via);
  return named(x, 'cipher').map(sized(t)).map((p) => h(p, via, curveAx(t, i, p)));
}
const WC = table('InitSha256:sha-256 Sha256Hash:sha-256 Sha256Update:sha-256 InitSha:sha1 ShaHash:sha1 ShaUpdate:sha1 InitMd5:md5 Md5Hash:md5 Md5Update:md5 InitSha512:sha-512 Sha512Hash:sha-512 InitSha384:sha-384 Sha384Hash:sha-384 InitSha3_256:sha3 Sha3_256_Update:sha3 ' +
  'InitRsaKey:rsa MakeRsaKey:rsa RsaSSL_Sign:rsa-pkcs1 RsaSSL_Verify:rsa-pkcs1 RsaPSS_Sign:rsa-pss RsaPSS_Verify:rsa-pss RsaPublicEncrypt:rsa RsaPrivateDecrypt:rsa RsaPublicEncryptEx:rsa ' +
  'ecc_make_key:ecdsa ecc_make_key_ex:ecdsa ecc_sign_hash:ecdsa ecc_verify_hash:ecdsa ecc_shared_secret:ecdh ed25519_make_key:ed25519 ed25519_sign_msg:ed25519 ed25519_verify_msg:ed25519 curve25519_make_key:x25519 curve25519_shared_secret:x25519 ' +
  'AesSetKey:aes AesGcmSetKey:aes Des3_SetKey:3des Des_SetKey:des Arc4SetKey:rc4 ChaCha20Poly1305_Encrypt:chacha20-poly1305 ChaCha20Poly1305_Decrypt:chacha20-poly1305 HmacSetKey:hmac HKDF:hkdf MlKemKey_Init:ml-kem KyberKey_Init:ml-kem dilithium_init:ml-dsa');
const ECCSZ = table('32:p-256 48:p-384 66:p-521');
/** wolf(name, a, t) → what a wolfCrypt call uses: AES at the bytes it is given, an ECC key on the curve its size names,
 *  HMAC and HKDF over their digest */
export function wolf(name, a, t) {
  const v = get(WC, name), via = 'wolfSSL wc_' + name;
  if (/^aes$/.test(v)) return [h(sized(t)(aesOf(bitsOf(t, splitArgs(a)[2] ?? '', 'bytes'))), via, C)];
  if (/^ecc_make_key/.test(name)) return [h('ecdsa', via, ID), ...[get(ECCSZ, String(num(t, splitArgs(a)[1] ?? '')))].filter(Boolean).map((p) => h(p, via + ' curve', ID))];
  if (/^hmac$/.test(v)) return [h(named('HMAC' + digestIn(a))[0] ?? 'unknown', via, I)];
  if (/^hkdf$/.test(v)) return [h(named('HKDF' + digestIn(a))[0] ?? named('HMAC' + digestIn(a))[0] ?? 'unknown', via, C)];
  return v ? [h(v, via)] : [];
}
const PEMTYPE = [[/^RSA /, 'rsa'], [/^EC /, 'ecdsa'], [/^DSA /, 'dsa'], [/^CERTIFICATE/, 'x509-classic'], [/^(?:OPENSSH |ENCRYPTED )?PRIVATE KEY$/, 'unknown']];
const JWTKEY = table('rsa:jwt-rs ec:jwt-es ed:jwt-eddsa secret:jwt-hs base64_secret:jwt-hs');
const JWKB = table('RSAKey:jwt-rs ECKey:jwt-es OctetKeyPair:jwt-eddsa OctetSequenceKey:jwt-hs');
// the ids Spring's DelegatingPasswordEncoder writes new hashes with
const PWID = table('bcrypt:bcrypt argon2:argon2 argon2@spring5.8:argon2 scrypt:scrypt scrypt@spring5.8:scrypt pbkdf2@spring5.8:pbkdf2-sha256 sha256:sha-256 md5:md5 sha-1:sha1 sha1:sha1 ldap:sha1');
const QTKEY = table('Rsa:rsa Ec:ecdsa Dsa:dsa Dh:dh');
const TINY = table('sha256:sha-256 aes128:aes-128 hmac:hmac-sha256 ecc:p-256 ecdh:ecdh ecdsa:ecdsa');
const BEAR = table('aes:aes-unknown des:des chacha20:chacha20-poly1305 rsa:rsa ec:ecdsa');
/** xmlDsig(x) → what an XML-signature algorithm URL constant names: an RSA or DSA signature (with SHA-1 where it is), an
 *  HMAC, a digest */
export const xmlDsig = (x) => (/^HMAC/.test(x) ? named(x) : /^RSA/.test(x) ? ['rsa-pkcs1', ...named(x.slice(3)).filter((p) => /^(?:sha1|md5)$/.test(p))] : /^DSA/.test(x) ? ['dsa', 'sha1'] : named(x));
const CPP = [[/^RSAES_OAEP/, 'rsa-oaep'], [/^RSAES_PKCS1/, 'rsa-pkcs1'], [/^RSASS$/, 'rsass'], [/^(?:RSA|InvertibleRSAFunction)$/, 'rsa'], [/^ECDSA$/, 'ecdsa'], [/^(?:ECDH|ECIES)$/, 'ecdh'], [/^ed25519/, 'ed25519'], [/^x25519$/, 'x25519'], [/^DH$/, 'dh'], [/^DSA$/, 'dsa'],
  [/^AES$/, 'aes-unknown'], [/^DES_EDE[23]$/, '3des'], [/^DES$/, 'des'], [/^ARC4$/, 'rc4'], [/^X?ChaCha20Poly1305$/, 'chacha20-poly1305'], [/^Scrypt$/, 'scrypt'], [/^(?:SHA\d+|SHA3_\d+|MD5|BLAKE2[bs])$/, 'named'], [/^secp\d+[rk]1$/, 'named']];
/** cpp(name, t, i) → what a Crypto++ class stands for; RSASS by the scheme it is given */
export function cpp(name, t, i) {
  const f = CPP.find(([re]) => re.test(name)), v = f ? f[1] : '', via = 'Crypto++ ' + name;
  if (/^rsass$/.test(v)) return pad(/PSS/.test(t.slice(i, i + 200)) ? 'pss' : 'pkcs1', via);
  if (/^named$/.test(v)) return named(name).map((p) => h(p, via, curveAx(t, i, p)));
  return v ? [h(sized(t)(v), via)] : [];
}
/** goBound(t, name) → the expression a Go (or any) name is first assigned in this file (h := sha256.New), or undefined */
export const goBound = (t, name) => (/^[A-Za-z_]\w*$/.test(name) ? look(t, 'expr ' + name, () => (new RegExp(`\\b${name}\\s*:?=\\s*([\\w.]+)`).exec(t) ?? [])[1]) : undefined);
/** goField(t, name) → the value a struct literal gives a field of that name (Config{Hash: sha1.New}), or undefined */
export const goField = (t, name) => look(t, 'field ' + name, () => (new RegExp(`\\b${name}\\s*:\\s*([\\w.]+)`).exec(masked(t)) ?? [])[1]);
/** goHashes(t) → the Go hash constructors a file hands on as values (return sha1.New, a map of them): what a call given a
 *  hash it cannot name may be given */
export const goHashes = (t) => once(t, 'gohash', () => [...new Set([...masked(t).matchAll(/\b(?:md5|sha1|sha256|sha512|sha3|crypto\.(?:MD5|SHA1|SHA256|SHA384|SHA512))\.New\w*\b(?!\s*\()/g)].map(([x]) => x).filter((x) => get(GOHMAC, x)))]);
/** goList(t, name) → the items of the []string literal a Go name is assigned ('' when none) */
export const goList = (t, name) => look(t, 'list ' + name, () => (new RegExp(`\\b${name}\\s*:?=\\s*\\[\\]string\\s*\\{([^}]{0,600})\\}`).exec(t) ?? ['', ''])[1]);
const JWTPEM = table('RSA:rsa EC:ecdsa Ed:ed25519');
/** goExpand(t, a) → a call's arguments, each name in them followed by what the file first assigns it */
export const goExpand = (t, a) => String(a) + ' ' + String(a).split(/[\s,()&*]+/).map((w) => goBound(t, w) ?? '').join(' ');
/** digestOf(t, a) → the digest a call's arguments name, directly or through a name they pass */
export const digestOf = (t, a) => digestIn(goExpand(t, a));
// what each JCA API takes, for the names a file writes when the call itself is handed a variable
const JCA_KIND = { MessageDigest: /^(?:sha|md5|blake)/, Mac: /^hmac/, Cipher: /^(?:aes|3des|des|rc4|chacha|rsa|ecdh)/, Signature: /^(?:rsa|ecdsa|dsa|ed25519|ed448|ml-dsa|slh-dsa)/, KeyPairGenerator: /^(?:rsa|ecdsa|ecdh|ed|x25519|x448|dsa|dh|ml-)/, KeyGenerator: /^(?:aes|hmac|3des|des|rc4|chacha)/, KeyAgreement: /^(?:ecdh|x25519|x448|dh)/, SecretKeyFactory: /^(?:pbkdf2|3des|des|aes)/ };
/** written(t, api) → the algorithms this file names in strings of the kind a JCA API takes (an enum of JCA names, a map) */
export const written = (t, api) => once(t, 'written ' + api, () => [...new Set(strs(t).flatMap((s) => named(s, get(JCA_API, api) ?? '')).filter((p) => (get(JCA_KIND, api) ?? /$^/).test(p)))]);
// a name given to nameof or typeof is a name, not a use (an analyzer's list of banned calls)
const NAMEOF = /\b(?:nameof|typeof)\s*\(\s*[\w.]*$/;
const R = (re, fn) => [re, (m, t, i, path) => (inString(t, i) || NAMEOF.test(t.slice(Math.max(0, i - 80), i)) ? [] : fn(m, t, i, path))];
/** hasCode(t, re) → whether the file's code (its strings blanked) matches re: a library named in a string is not in use */
const hasCode = (t, re) => once(t, 'code ' + re.source, () => re.test(masked(t)));
const after = (t, i, m) => args(t, i + m[0].length);

export const RULES = [
  // ── Go ─────────────────────────────────────────────────────────────────────────────────────────────────────────────
  R(/\b(md5|sha1|sha256|sha512|sha3|blake2b|blake2s|blake3)\.(Sum\w*|New\w*|Shake\w*)\s*\(/g, (m) => [h(/^sha512 \w*384$/.test(m[1] + ' ' + m[2]) ? 'sha-384' : get(GOHASH, m[1]), 'Go ' + m[1] + '.' + m[2], I)]),
  R(/\bcrypto\.(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA512_224|SHA512_256|SHA3_224|SHA3_256|SHA3_384|SHA3_512|BLAKE2b_256|BLAKE2b_384|BLAKE2b_512|BLAKE2s_256)\.New\s*\(/g, (m) => hs(named(m[1]), 'Go crypto.' + m[1], I)),
  // the hash an HMAC is given: named, held in a name or a struct field, else (a hash chosen by a switch or a setting)
  // each hash the file hands on as a value
  R(/\bhmac\.New\s*\(\s*(?:func\s*\(\s*\)\s*hash\.Hash\s*\{\s*return\s+)?([\w.]+)/g, (m, t) => {
    const g = get(GOHMAC, m[1]) ?? get(GOHMAC, goBound(t, m[1]) ?? '') ?? get(GOHMAC, goField(t, m[1].split('.').pop()) ?? ''), ps = g ? [g] : goHashes(t).map((x) => get(GOHMAC, x));
    return hs(ps.length ? ps : ['unknown'], 'Go hmac ' + m[1], I);
  }),
  R(/\brsa\.(\w+)\s*\(/g, (m, t, i) => { const g = get(GORSA, m[1]); return g ? [h(g[0], 'Go rsa.' + m[1], g[1]), ...[...goExpand(t, after(t, i, m)).matchAll(/\bcrypto\.(MD5|SHA1)\b/g)].map((x) => h(get(WEAK, x[1]), 'Go rsa.' + m[1] + ' over ' + x[1], I))] : []; }),
  R(/\bx509\.(\w+)\s*\(/g, (m) => { const p = get(GOX509, m[1]); return p ? [h(p, 'Go x509.' + m[1], ID)] : []; }),
  R(/\becdsa\.(GenerateKey|Sign|SignASN1|Verify|VerifyASN1)\s*\(/g, (m) => [h('ecdsa', 'Go ecdsa.' + m[1], ID)]),
  R(/\belliptic\.P(224|256|384|521)\s*\(\s*\)/g, (m, t, i) => { const p = get(CURVEN, 'P' + m[1]) ?? 'ecdsa'; return [h(p, 'Go elliptic P' + m[1], curveAx(t, i, p))]; }),
  R(/\bed25519\.(GenerateKey|Sign|Verify|VerifyWithOptions|NewKeyFromSeed)\s*\(/g, (m) => [h('ed25519', 'Go ed25519.' + m[1], ID)]),
  R(/\becdh\.(X25519|P256|P384|P521)\s*\(\s*\)/g, (m) => hs(named(m[1]), 'Go ecdh.' + m[1], C)),
  R(/\bcurve25519\.(X25519|ScalarMult|ScalarBaseMult)\s*\(/g, (m) => [h('x25519', 'Go curve25519.' + m[1], C)]),
  R(/\bdsa\.(GenerateParameters|GenerateKey|Sign|Verify)\s*\(/g, (m) => [h('dsa', 'Go dsa.' + m[1], ID)]),
  R(/\baes\.NewCipher\s*\(/g, (m, t, i) => [h(keyAes(t, after(t, i, m)), 'Go aes.NewCipher', C)]),
  R(/\bdes\.(NewTripleDESCipher|NewCipher)\s*\(/g, (m) => [h(/Triple/.test(m[1]) ? '3des' : 'des', 'Go des.' + m[1], C)]),
  R(/\brc4\.NewCipher\s*\(/g, () => [h('rc4', 'Go rc4.NewCipher', C)]),
  R(/\bchacha20poly1305\.(New|NewX)\s*\(/g, (m) => [h('chacha20-poly1305', 'Go chacha20poly1305.' + m[1], C)]),
  R(/\bargon2\.(IDKey|Key)\s*\(/g, (m) => [h('argon2', 'Go argon2.' + m[1], C)]),
  R(/\bbcrypt\.(GenerateFromPassword|CompareHashAndPassword)\s*\(/g, (m) => [h('bcrypt', 'Go bcrypt.' + m[1], C)]),
  R(/\bscrypt\.Key\s*\(/g, () => [h('scrypt', 'Go scrypt.Key', C)]),
  R(/\bpbkdf2\.Key\s*\(/g, (m, t, i) => { const d = digestOf(t, after(t, i, m)), ds = d ? [d] : goHashes(t).map(digestIn); return ds.length ? ds.map((x) => h(pbk(x), 'Go pbkdf2.Key ' + x, C)) : [h('unknown', 'Go pbkdf2.Key', C)]; }),
  R(/\bhkdf\.(New|Extract|Expand|Key)\s*\(\s*([\w.]+)/g, (m, t) => { const d = digestOf(t, m[2]), ds = d ? [d] : goHashes(t).map(digestIn); return (ds.length ? ds : ['']).map((x) => h(named('HKDF' + x)[0] ?? named('HMAC' + x)[0] ?? 'unknown', 'Go hkdf ' + m[2], C)); }),
  R(/\bssh\.Fingerprint(SHA256|LegacyMD5)\s*\(/g, (m) => hs(named(m[1].replace(/^Legacy/, '')), 'Go ssh fingerprint ' + m[1], I)),
  R(/\bx509\.((?:MD5|SHA1|SHA256|SHA384|SHA512)WithRSA(?:PSS)?|ECDSAWithSHA\d+|DSAWithSHA\d+|PureEd25519)\b/g, (m) => hs(named(m[1]), 'Go x509 ' + m[1])),
  R(/\bbox\.(Seal|Open|GenerateKey|Precompute|SealAfterPrecomputation|OpenAfterPrecomputation|SealAnonymous|OpenAnonymous)\s*\(/g, (m, t) => (has(t, /nacl\/box/) ? [h('nacl-box', 'Go nacl box.' + m[1], C)] : [])),
  R(/\bsecretbox\.(Seal|Open)\s*\(/g, (m) => [h('xsalsa20-poly1305', 'Go nacl secretbox.' + m[1], C)]),
  R(/\bsign\.(Sign|Open|GenerateKey)\s*\(/g, (m, t) => (has(t, /nacl\/sign/) ? [h('nacl-sign', 'Go nacl sign.' + m[1], ID)] : [])),
  R(/\bssh\.(ParsePrivateKey\w*|ParseRawPrivateKey\w*|NewSignerFromKey|NewSignerFromSigner|NewPublicKey|ParseAuthorizedKey|MarshalAuthorizedKey|PublicKeys|ParsePublicKey)\s*\(/g, (m, t) => hs(sshKeys(t), 'Go ssh.' + m[1], ID)),
  // an SSH key exchange constant: an ML-KEM hybrid is a post-quantum offer, and a classic one in the same list is its fallback
  R(/\bssh\.((?:Insecure)?(?:KeyExchange|Cipher|HMAC)\w+)\b/g, (m, t, i) => {
    const kex = /KeyExchange/.test(m[1]), pq = /MLKEM|Kyber|SNTRUP/i.test(m[1]), via = 'Go ssh.' + m[1];
    return pq ? [h('tls-pq-hybrid', via, C)] : kex && /MLKEM/i.test(around(masked(t), i)) ? [] : hs(named(m[1].replace(/^(?:Insecure)?(?:KeyExchange|Cipher)/, '')), via, kex ? C : undefined);
  }),
  R(/\bssh\.((?:KeyAlgo|CertAlgo|SigAlgo)\w+)\b/g, (m) => hs(keyAlgo(m[1].toUpperCase()), 'Go ssh.' + m[1], ID)),
  R(/\b(KeyExchanges|Ciphers|MACs|HostKeyAlgorithms|PublicKeyAuthAlgorithms)\s*[:=]\s*(?:\[\]string\s*\{([^}]{0,600})\}|([A-Za-z_]\w*)\s*(?=[,}\n]))/g, (m, t) => sshHits(m[2] ?? goList(t, m[3]), 'SSH ' + m[1])),
  R(/\[\]tls\.CurveID\s*\{([^}]{0,400})\}/g, (m) => hs(groupsOf(m[1]), 'Go tls CurvePreferences', C)),
  R(/\btls\.Config\s*\{/g, (m, t) => (has(t, /\bCurvePreferences\b/) ? [] : has(t, /\b(?:MinVersion|MaxVersion|CipherSuites)\s*[:=]/) ? [h('tls-classic', 'Go tls.Config with version or suites pinned', C)] : [])),
  R(/\btls\.(TLS_\w+)/g, (m) => hs(suitesOf(m[1]), 'Go tls ' + m[1], C)),
  R(/\btls\.(LoadX509KeyPair|X509KeyPair)\s*\(|\b(ListenAndServeTLS|ServeTLS|NewServerTLSFromFile|NewClientTLSFromFile)\s*\(/g, (m, t, i) => [h('x509-classic', 'Go ' + (m[1] ?? m[2]), ID), ...keyFiles(after(t, i, m), t)]),
  R(/\.AppendCertsFromPEM\s*\(/g, () => [h('x509-classic', 'Go certificate pool from PEM', ID)]),
  R(/\bjwt\.Parse(RSA|EC|Ed)(?:Private|Public)KeyFromPEM\w*\s*\(/g, (m) => [h(get(JWTPEM, m[1]), 'Go jwt key from PEM ' + m[1], ID)]),
  R(/\bschemes\.ByName\s*\(\s*"([^"\n]{1,40})"/g, (m) => hs(named(m[1]), 'circl scheme ' + m[1])),
  R(/\bjwt\.SigningMethod(\w+)\b/g, (m) => hs(joseOf(m[1]), 'Go jwt SigningMethod' + m[1])),
  R(/\b(?:jose|jwa)\.(\w+)\b/g, (m) => hs(joseOf(m[1]), 'JOSE ' + m[1])),
  R(/\bWithValidMethods\s*\(\s*\[\]string\s*\{([^}]{0,300})\}/g, (m) => hs(strs(m[1]).flatMap(joseOf), 'Go jwt valid methods')),
  R(/\b(mlkem(?:512|768|1024)?|kyber(?:512|768|1024)|xwing)\.\w+\s*\(/g, (m) => [h('ml-kem', 'Go ' + m[1], C)]),
  R(/\b(mldsa(?:44|65|87)?|dilithium[235])\.\w+\s*\(/g, (m) => [h('ml-dsa', 'Go ' + m[1], ID)]),
  R(/\bslhdsa\.\w+\s*\(/g, () => [h('slh-dsa', 'Go slhdsa', ID)]),
  R(/\bopenpgp\.([A-Z]\w*)\s*\(/g, (m) => [h('pgp', 'OpenPGP ' + m[1], /Encrypt|Decrypt|ReadMessage|Symmetric/.test(m[1]) ? C : ID)]),
  R(/\bhelper\.((?:Encrypt|Decrypt|Sign|Verify)\w*)\s*\(|\bcrypto\.(NewKeyFromArmored|NewKey|GenerateKey|NewPlainMessage\w*|NewPGP\w+)\s*\(/g, (m, t) => (has(t, /gopenpgp/) ? [h('pgp', 'gopenpgp ' + (m[1] ?? m[2]))] : [])),

  // ── Rust ───────────────────────────────────────────────────────────────────────────────────────────────────────────
  R(/\b(Sha1|Sha224|Sha256|Sha384|Sha512|Sha512_224|Sha512_256|Sha3_224|Sha3_256|Sha3_384|Sha3_512|Keccak256|Keccak512|Shake128|Shake256|Md5|Blake2b512|Blake2s256|Blake2b|Blake2s|Blake2bVar|Blake2sVar)::(?:new|digest|new_with_prefix|default|from|chain|chain_update|update|hash)\b/g, (m) => hs(named(m[1]), 'Rust ' + m[1], I)),
  R(/\b(?:Hmac|HMAC|SimpleHmac)\s*(?:::)?\s*<\s*(?:\w+(?:::|\.))*(\w+)\s*>/g, (m) => [h(named('HMAC' + m[1])[0] ?? 'unknown', 'HMAC ' + m[1], I)]),
  R(/\b(?:Hkdf|HKDF|SimpleHkdf)\s*(?:::)?\s*<\s*(?:\w+(?:::|\.))*(\w+)\s*[>,]/g, (m) => [h(named('HKDF' + m[1])[0] ?? named('HMAC' + m[1])[0] ?? 'unknown', 'HKDF ' + m[1], C)]),
  R(/\b(?:pbkdf[2](?:_hmac)?(?:_array)?\s*::|PKCS5_PBKDF2_HMAC)\s*<\s*(?:Hmac\s*<\s*)?(?:\w+(?:::|\.))*(\w+)/g, (m) => [h(pbk(UP(m[1])), 'PBKDF2 ' + m[1], C)]),
  R(/\bPbkdf2\s*(?:\.|::)\s*(?:hash_password\w*|default)\b/g, () => [h('pbkdf2-sha256', 'Rust Pbkdf2 HMAC-SHA256', C)]),
  R(/\b(?:RsaPrivateKey|RsaPublicKey)::\w+|\bRsa::(?:generate\w*|private_key_from\w+|public_key_from\w+|from_public_components|from_private_components\w*)\b/g, () => [h('rsa', 'Rust RSA key', ID)]),
  R(/\b(?:Oaep|Pss|Pkcs1v15Sign)::new\w*|\bPkcs1v15Encrypt\b|\bPaddingScheme::\w+|\b(?:oaep|pss|pkcs1v15)::(?:Blinded)?(?:SigningKey|VerifyingKey|EncryptingKey|DecryptingKey)\b|\bPadding::(?:PKCS1_OAE[P]|PKCS1_PSS|PKCS1|NONE)\b/g, (m) => pad(m[0], 'RSA padding ' + m[0])),
  R(/\bCipher::(\w+)\s*\(\s*\)/g, (m) => hs(named(m[1], 'cipher'), 'openssl Cipher ' + m[1], C)),
  R(/\bMessageDigest::(\w+)\s*\(\s*\)/g, (m) => hs(named(m[1]), 'openssl MessageDigest ' + m[1], I)),
  R(/\bPKey::(generate_ed25519|generate_ed448|generate_x25519|generate_x448|ec_gen)\s*\(/g, (m) => [h(get(PKEYS, m[1]), 'openssl PKey ' + m[1])]),
  R(/\bEcKey::(?:generate|from_curve_name|private_key_from_pem\w*|from_private_components)\s*\(/g, () => [h('ecdsa', 'openssl EcKey', ID)]),
  R(/\b(?:X509|X509Req)::builder\s*\(|\bX509(?:Req)?Builder::new\s*\(/g, () => [h('x509-classic', 'openssl X509 builder', ID)]),
  R(/\b(?:NID_|Nid::)(\w+)/g, (m, t, i) => named(m[1]).map((p) => h(p, 'NID ' + m[1], curveAx(t, i, p)))),
  // one group named alone sits in a list: beside an ML-KEM hybrid there, a classic fallback is not a classic offer
  R(/\bkx_group::(\w+)|\bkx_group::\{([^}]{0,300})\}|\bkx_groups\s*:\s*vec!\s*\[([^\]]{0,400})\]/g, (m, t, i) => hs(m[1] && /mlkem|kyber/i.test(t.slice(Math.max(0, i - 300), i + 300)) ? ['tls-pq-hybrid'] : groupsOf(m[1] ?? m[2] ?? m[3]), 'rustls kx groups', C)),
  R(/\bring::default_provider\s*\(|\.with_protocol_versions\s*\(|\brustls::version::TLS1[23]\b/g, (m, t) => (has(t, /MLKEM|mlkem/) ? [] : [h('tls-classic', 'rustls classic provider or pinned versions', C)])),
  R(/\bgenerate_simple_self_signed\s*\(/g, () => [h('x509-classic', 'rcgen self-signed certificate', ID), h('p-256', 'rcgen default key ECDSA P-256', ID)]),
  R(/\bCertificateParams::(?:new|default)\s*\(|\bCertificate::from_params\s*\(|\bKeyPair::generate\s*\(\s*\)|\.(?:self_signed|signed_by)\s*\(/g, (m, t) => (has(t, /\brcgen\b/) ? [h('x509-classic', 'rcgen certificate', ID), ...(/KeyPair/.test(m[0]) ? [h('p-256', 'rcgen default key ECDSA P-256', ID)] : [])] : [])),
  R(/\bPKCS_(ECDSA_P256_SHA256|ECDSA_P384_SHA384|ECDSA_P521_SHA512|ED25519|RSA_SHA256|RSA_SHA384|RSA_SHA512|RSA_PSS_SHA256)\b/g, (m) => hs(named(m[1]), 'certificate key ' + m[1], ID)),
  R(/\bECDSA_P(256|384)_SHA(?:256|384)_(?:ASN1|FIXED)(?:_SIGNING)?\b/g, (m, t) => (has(t, RINGCTX) ? [h(get(CURVEN, 'P' + m[1]), 'ring ECDSA P-' + m[1], ID)] : [])),
  R(/\b(?:signature::)?(?:ED25519|Ed25519KeyPair)\b/g, (m, t) => (has(t, RINGCTX) ? [h('ed25519', 'ring Ed25519', ID)] : [])),
  R(/\b(RSA_PKCS1_(?:\d+_\d+_)?SHA(?:1_FOR_LEGACY_USE_ONLY|256|384|512)|RSA_PSS_(?:\d+_\d+_)?SHA(?:256|384|512)|RsaKeyPair)\b/g, (m, t) => (has(t, RINGCTX) ? [...pad(m[1], 'ring ' + m[1]), ...(/SHA1/.test(m[1]) ? [h('sha1', 'ring ' + m[1], I)] : [])] : [])),
  R(/\b(?:agreement::|EphemeralPrivateKey::generate\s*\(\s*&(?:agreement::)?)?(X25519|ECDH_P256|ECDH_P384)\b/g, (m, t) => (has(t, RINGCTX) ? (/[:&]|^ECDH/.test(m[0]) ? hs(named(m[1].replace(/^ECDH_/, '')), 'ring agreement ' + m[1], C) : []) : [])),
  R(/(?:&|\baead::)(AES_128_GCM|AES_256_GCM|CHACHA20_POLY1305|AES_128_GCM_SIV|AES_256_GCM_SIV)\b/g, (m, t) => (has(t, RINGCTX) ? hs(named(m[1]), 'ring aead ' + m[1], C) : [])),
  R(/(?:&|\bdigest::)(SHA1_FOR_LEGACY_USE_ONLY|SHA256|SHA384|SHA512|SHA512_256)\b/g, (m, t) => (has(t, RINGCTX) ? hs(named(m[1].replace(/_FOR\w+/, '')), 'ring digest ' + m[1], I) : [])),
  R(/\b(HMAC_SHA(?:1_FOR_LEGACY_USE_ONLY|256|384|512)|PBKDF2_HMAC_SHA(?:1|256|384|512)|HKDF_SHA(?:256|384|512))\b/g, (m, t) => (has(t, RINGCTX) ? hs(named(m[1].replace(/_FOR\w+/, '')), 'ring ' + m[1]) : [])),
  R(/\bAes(128|192|256)(?:Gcm(?:Siv)?|Ccm|Siv|Ctr\w*|Cbc\w*|Ecb\w*|Cfb\w*|Ofb\w*|Kw)?(?:::(?:new|new_from_slice|new_from_slices|generate_key|generate_nonce)\b|\s*>)/g, (m) => [h(aesOf(m[1]), 'Rust Aes' + m[1], C)]),
  R(/\b(?:X?ChaCha20Poly1305|ChaCha8Poly1305|ChaCha12Poly1305)(?:::(?:new|new_from_slice|generate_key|generate_nonce)\b|\s*>)|\b(?:new\s+)?X?ChaCha20Poly1305\s*\(/g, () => [h('chacha20-poly1305', 'ChaCha20-Poly1305', C)]),
  R(/\bXSalsa20Poly1305(?:::(?:new|new_from_slice|generate_key)\b|\s*>)/g, () => [h('xsalsa20-poly1305', 'XSalsa20-Poly1305 secretbox', C)]),
  R(/\b(?:SalsaBox|ChaChaBox)::\w+/g, () => [h('nacl-box', 'crypto box crate', C)]),
  R(/\b(box_|sealedbox|secretbox|sign|pwhash|argon2id13|scryptsalsa208sha256|generichash|kx|aead)::(\w+)/g, (m, t) => (has(t, SODCTX) ? [h(get(SODN, m[1]), 'libsodium ' + m[1] + '::' + m[2])] : [])),
  R(/\b(ed25519_dalek|ed25519|x25519_dalek|curve25519_dalek|p256|p384|p521|k256|secp256k1|ml_kem|ml_dsa|slh_dsa|pqcrypto_\w+|libcrux_ml_\w+|fips20[345]|pqc_kyber|pqc_dilithium|crystals_dilithium|kyberlib|blake2|blake3|sha3|sha1_smol|sha1|md5|md_5|chacha20poly1305|crypto_[s]ecretbox|crypto_[b]ox|argon2|bcrypt|scrypt|rcgen|x448|ed448_goldilocks|sequoia_openpgp|pgp|rsa|dsa|sha2|aes_gcm_siv|aes_gcm|aes)::/g, (m, t, i) => crate(m[1], t, i)),
  R(/\b(MlKem(?:512|768|1024)|MlDsa(?:44|65|87))(?:Params)?(?:::|\s*>)|\bAlgorithm::(MlKem\d+|Kyber\d+|MlDsa\d+|Dilithium\d|SphincsSha\w+|SphincsShake\w+|SlhDsa\w+)\b/g, (m) => hs(named(m[1] ?? m[2]), 'post-quantum ' + (m[1] ?? m[2]))),
  R(/\bpqcrypto::(?:kem|sign)::(\w+)/g, (m) => hs(named(m[1]), 'pqcrypto ' + m[1])),
  // jwt-simple key types name the JWT algorithm
  R(/\b(RS|PS|ES|HS)(256|384|512)(?:KeyPair|Key|PublicKey)\b/g, (m, t) => (has(t, /\bjwt_simple\b/) ? hs(joseOf(m[1] + m[2]), 'jwt-simple ' + m[1] + m[2]) : [])),

  // ── Java, Kotlin, Scala, Groovy ────────────────────────────────────────────────────────────────────────────────────
  R(/\b(MessageDigest|Mac|Cipher|Signature|KeyPairGenerator|KeyGenerator|KeyAgreement|SecretKeyFactory|KeyFactory|SSLContext|CertificateFactory|KeyStore|KEM)\s*\.\s*getInstance\s*\(\s*([^,)\n]{1,160})/g, (m, t) => {
    const v = valueOf(t, m[2]), axis = get(JCA_AXIS, m[1]), own = named(v, get(JCA_API, m[1]) ?? '');
    // handed a name it cannot read (a parameter, an enum's field): the names of that kind this file writes
    const ps = (own.length ? own : /^["']/.test(m[2].trim()) ? [] : written(t, m[1])).map(sized(t));
    return (ps.length ? ps : /^KeyStore$/.test(m[1]) ? [] : ['unknown']).map((p) => h(p, 'JCA ' + m[1] + ' ' + v, KEYISH.test(p) ? axis : axisOf(p)));
  }),
  R(/\b(?:ECGenParameterSpec|NamedParameterSpec|ECNamedCurveTable\.getParameterSpec|ECNamedCurveTable\.getByName|CustomNamedCurves\.getByName|SECNamedCurves\.getByName|ECCurve\.CreateFromFriendlyName|ECCurve\.CreateFromValue|ECCurve\.CreateFromOid|EVP_EC_gen|EC_Group(?:::from_name)?|EC_GROUP_new_by_curve_name|EC_KEY_new_by_curve_name)\s*\(\s*([^,)\n]{1,120})|\bNamedParameterSpec\.(X25519|X448|ED25519|ED448|ML_KEM_\d+|ML_DSA_\d+)\b/g, (m, t, i) => { const v = m[2] ?? valueOf(t, m[1]); return named(v).map((p) => h(p, 'curve ' + v, curveAx(t, i, p))); }),
  R(CLSRE, (m, t, i) => { const v = get(CLS, m[1]), f = get(CLSFN, v); return (f ? f(after(t, i, m), m, t) : [v]).map(sized(t)).map((p) => h(p, m[1], /^unknown$/.test(p) ? get(CLSAX, v) ?? C : undefined)); }),
  R(/\bPasswordEncoderFactories\.createDelegatingPasswordEncoder\s*\(/g, () => [h('bcrypt', 'Spring delegating password encoder, bcrypt', C)]),
  R(/\bnew\s+DelegatingPasswordEncoder\s*\(\s*([^,)\n]{1,60})/g, (m, t) => { const id = valueOf(t, m[1]); return [get(PWID, id.toLowerCase())].filter(Boolean).map((p) => h(p, 'Spring password encoder id ' + id)); }),
  // Spring's JWT decoders verify RS256 (a public key, a key set) or HS256 (a secret) unless told otherwise
  R(/\bNimbusJwtDecoder\.with(PublicKey|SecretKey|JwkSetUri|IssuerLocation)\s*\(/g, (m, t, i) => (/\.(?:signatureAlgorithm|macAlgorithm|jwsAlgorithms?)\s*\(/.test(t.slice(i, i + 400).split(/;|\.build\s*\(/)[0]) ? [] : [h(/Secret/.test(m[1]) ? 'jwt-hs' : 'jwt-rs', 'Spring NimbusJwtDecoder default ' + m[1], ID)])),
  R(/\bnew\s+(RSAKey|ECKey|OctetKeyPair|OctetSequenceKey)\.Builder\s*\(/g, (m, t) => (hasCode(t, /nimbusds/) ? [h(get(JWKB, m[1]), 'Nimbus JWK ' + m[1], ID)] : [])),
  R(/\b(MLKEM|MLDSA|SLHDSA|Kyber|Dilithium|SPHINCSPlus|MLKem|MLDsa|SlhDsa)Parameter(?:s|Spec)\.(\w+)/g, (m) => hs(named(m[1]), 'BouncyCastle ' + m[1] + ' ' + m[2])),
  // liboqs bindings (Java, C++, Go): a KEM or signature made by its name
  R(/\b(?:KeyEncapsulation|Signature)\s*(?:\w+\s*)?[({]\s*"([^"\n]{1,40})"|\.Init\s*\(\s*"([^"\n]{1,40})"/g, (m, t) => hs(named(m[1] ?? m[2]).filter((p) => /^(?:ml-kem|ml-dsa|slh-dsa)$/.test(p) && (m[1] ?? has(t, /\boqs\b/))), 'liboqs ' + (m[1] ?? m[2]))),
  // OkHttp certificate pins: a SHA-256 (or SHA-1) of each server key
  R(/\.add\s*\(\s*[^,()\n]{1,120},\s*"(sha256|sha1)\/[A-Za-z0-9+/=]{8,}/g, (m, t) => (hasCode(t, /\bCertificatePinner\b/) ? hs(named(m[1]), 'OkHttp certificate pin ' + m[1], I) : [])),
  // Apache MINA SSHD's built-in algorithm factories
  R(/\bBuiltin(DHFactories|Ciphers|Macs|Signatures)\.(\w+)/g, (m, t, i) => { const dh = /^DH/.test(m[1]), ps = minaOf(m[2]); return dh && !ps.includes('tls-pq-hybrid') && /mlkem/i.test(around(masked(t), i) + lineOf(masked(t), i)) ? [] : hs(ps, 'MINA SSHD ' + m[1] + '.' + m[2], dh ? C : undefined); }),
  R(/\b(?:Jwts\.(?:SIG|ENC|KEY)|SignatureAlgorithms?|JWSAlgorithm|JwsAlgorithms|MacAlgorithm|JWEAlgorithm|EncryptionMethod|KeyAlgorithms|AlgorithmIdentifiers|ContentEncryptionAlgorithmIdentifiers|KeyManagementAlgorithmIdentifiers|SecurityAlgorithms|JWTSigner)\.(\w+)|\bAlgorithm\.(RSA\d+|ECDSA\d+K?|HMAC\d+)\s*\(/g, (m) => hs(joseOf(m[1] ?? m[2]), 'JWT ' + (m[1] ?? m[2]))),
  R(/\bCurve\.(P_256|P_384|P_521|SECP256K1|Ed25519|X25519|Ed448|X448)\b/g, (m, t) => (has(t, /nimbusds/) ? hs(named(m[1]), 'Nimbus curve ' + m[1]) : [])),
  R(/\bValidAlgorithms\s*=\s*new[^{\n]{0,40}\{([^}]{0,300})\}/g, (m) => hs(strs(m[1]).flatMap(joseOf), '.NET JWT valid algorithms')),
  R(/\bKeyProperties\.(KEY_ALGORITHM_\w+|DIGEST_\w+|SIGNATURE_PADDING_\w+|ENCRYPTION_PADDING_RSA_\w+)/g, (m, t) => (/PADDING/.test(m[1]) ? pad(m[1], 'Android ' + m[1]) : hs(named(m[1].replace(/^DIGEST_/, '')).map(sized(t)), 'Android ' + m[1]))),
  R(/\b(?:MasterKeys|KeyScheme|PrefKeyEncryptionScheme|PrefValueEncryptionScheme|FileEncryptionScheme)\.(AES(?:128|256)_\w+)/g, (m) => hs(named(m[1]), 'Android security ' + m[1], C)),
  R(/\bKeyTemplates\.get\s*\(\s*"([A-Z0-9_]+)"|\bPredefined\w*Parameters\.(\w+)|\b\w+KeyManager\.(\w+Template)\s*\(/g, (m) => hs(named(m[1] ?? m[2] ?? m[3]), 'Tink ' + (m[1] ?? m[2] ?? m[3]))),
  R(/\.(?:setEnabledProtocols|setProtocols|setProtocol|protocols|tlsVersions|sslProtocol)\s*\(/g, (m, t, i) => (/TLS|SSL|Tls/.test(after(t, i, m)) ? [h('tls-classic', 'TLS protocols pinned', C)] : [])),
  R(/\.(?:setNamedGroups|namedGroups)\s*\(/g, (m, t, i) => hs(groupsOf(strs(after(t, i, m)).join(',')), 'TLS named groups', C)),
  R(/\.(?:setEnabledCipherSuites|setCipherSuites|cipherSuites|ciphers)\s*\(/g, (m, t, i) => { const a = after(t, i, m); return /TLS_|ECDHE|AES|CHACHA|RC4|DES/.test(a) ? hs(suitesOf(a), 'TLS cipher suites pinned', C) : []; }),
  R(/\bSystem\.setProperty\s*\(\s*"(jdk\.tls\.namedGroups|jdk\.tls\.client\.protocols|jdk\.tls\.server\.protocols|https\.protocols|https\.cipherSuites)"\s*,\s*"([^"\n]*)"/g, (m) => hs(/Groups/.test(m[1]) ? groupsOf(m[2]) : suitesOf(m[2]), 'JVM property ' + m[1], C)),
  R(/\.(?:setConfig|put)\s*\(\s*"(kex|server_host_key|cipher\.s2c|cipher\.c2s|mac\.s2c|mac\.c2s|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|HostKeyAlgorithms|KexAlgorithms|Ciphers|MACs)"\s*,\s*"([^"\n]{1,600})"/g, (m) => sshHits(m[2], 'SSH config ' + m[1])),
  R(/\.addIdentity\s*\(|\blibssh2_userauth_publickey_fromfile\w*\s*\(|\bssh_pki_import_privkey_file\s*\(|\bnew\s+PrivateKeyFile\s*\(/g, (m, t, i) => { const k = keyFiles(after(t, i, m)); return k.length ? k : hs(sshKeys(t), 'SSH private key', ID); }),

  // ── C# and .NET ────────────────────────────────────────────────────────────────────────────────────────────────────
  R(/\b(MD5|SHA1|SHA256|SHA384|SHA512|SHA3_256|SHA3_384|SHA3_512)\s*\.\s*(?:Create|HashData|HashDataAsync|TryHashData)\b/g, (m) => hs(named(m[1]), '.NET ' + m[1], I)),
  R(/\bHMAC(MD5|SHA1|SHA256|SHA384|SHA512|SHA3_256|SHA3_384|SHA3_512)\s*\.\s*(?:HashData|HashDataAsync|TryHashData)\b/g, (m) => hs(named('HMAC' + m[1]), '.NET HMAC' + m[1], I)),
  // the hash an IncrementalHash is given: written, held in a field, else each HashAlgorithmName the file writes
  R(/\bIncrementalHash\.Create(HMAC|Hash)\s*\(/g, (m, t, i) => { const ps = netHashes(t, after(t, i, m)).flatMap((x) => named(m[1].replace(/Hash/, '') + x)); return hs(ps.length ? ps : ['unknown'], '.NET IncrementalHash ' + m[1], I); }),
  R(/\b(HashAlgorithm|HMAC|KeyedHashAlgorithm|SymmetricAlgorithm|AsymmetricAlgorithm|CryptoConfig|Aes|TripleDES|DES|RSA|ECDsa|DSA)\s*\.\s*Create(?:FromName)?\s*\(\s*([^)\n]{1,60})/g, (m, t) => { const v = valueOf(t, m[2]); return hs(named(v).map(sized(t)), '.NET ' + m[1] + ' ' + v); }),
  R(/\b(RSA|ECDsa|ECDiffieHellman|DSA|Aes|Rijndael|TripleDES|DES|RC2)\s*\.\s*Create\s*\(/g, (m, t) => [h(sized(t)(get(NETC, m[1])), '.NET ' + m[1] + '.Create', /^(?:RC2|Aes|Rijndael|TripleDES|DES)$/.test(m[1]) ? C : undefined)]),
  R(/\bECCurve\.NamedCurves\.(\w+)/g, (m, t, i) => named(m[1]).map((p) => h(p, '.NET curve ' + m[1], curveAx(t, i, p)))),
  R(/\bRSA(Encryption|Signature)Padding\.(\w+)/g, (m) => pad(m[1].replace(/Encryption/, 'crypt ') + m[2], '.NET RSA' + m[1] + 'Padding ' + m[2])),
  R(/\.(?:Encrypt|Decrypt)\s*\(\s*[^,()\n]{1,80},\s*(true|false)\s*\)/g, (m, t) => (has(t, /RSACryptoServiceProvider/) ? [h(/true/.test(m[1]) ? 'rsa-oaep' : 'rsa-pkcs1', '.NET RSACryptoServiceProvider fOAEP ' + m[1], C)] : [])),
  R(/\b(?:ImportRSAPrivateKey|ImportRSAPublicKey|ExportRSAPrivateKey\w*|ExportRSAPublicKey\w*)\s*\(/g, () => [h('rsa', '.NET RSA key import', ID)]),
  R(/\b(?:SignData|VerifyData|SignHash|VerifyHash|CreateSignature)\s*\(/g, (m, t, i) => netHashes(t, after(t, i, m)).filter((x) => get(WEAK, x)).map((x) => h(get(WEAK, x), '.NET signature over ' + x, I))),
  R(/\bnew\s+(AesGcm|AesCcm)\s*\(/g, (m, t, i) => [h(keyAes(t, after(t, i, m)), '.NET ' + m[1], C)]),
  R(/\.CreateSelfSigned\s*\(/g, () => [h('x509-classic', '.NET self-signed certificate', ID)]),
  R(/\.Get(RSA|ECDsa|DSA|ECDiffieHellman)(?:Private|Public)Key\s*\(/g, (m) => [h(get(NETC, m[1]), '.NET certificate key ' + m[1])]),
  R(/\b(?:SslProtocols|SecurityProtocolType)\.(Tls\d*|Ssl\d)\b/g, (m) => [h('tls-classic', '.NET TLS pinned ' + m[1], C)]),
  R(/\bTlsCipherSuite\.(\w+)/g, (m) => hs(suitesOf(m[1]), '.NET cipher suite ' + m[1], C)),
  R(/\b(PublicKeyBox|SealedPublicKeyBox|SecretBox|PublicKeyAuth|PasswordHash|GenericHash|SecretAeadXChaCha20Poly1305|SecretAeadChaCha20Poly1305|SecretAeadAes|ScalarMult)\.(\w+)\s*\(/g, (m) => [h(/Scrypt/i.test(m[2]) ? 'scrypt' : get(SODNET, m[1]), 'libsodium ' + m[1] + '.' + m[2])]),
  R(/\b(?:KeyAgreementAlgorithm|AeadAlgorithm|KeyDerivationAlgorithm|PasswordBasedKeyDerivationAlgorithm)\.(\w+)\b/g, (m) => hs(named(m[1]), 'NSec ' + m[1])),
  R(/\bCngAlgorithm\.(\w+)/g, (m, t, i) => { const n = m[1].replace(/^ECDiffieHellman/, 'ECDH'); return named(n).map((p) => h(p, '.NET CngAlgorithm ' + m[1], /^ECDH/.test(n) ? C : curveAx(t, i, p))); }),
  // BouncyCastle for .NET: the algorithm a utility is asked for by name
  R(/\b(SignerUtilities\.GetSigner|CipherUtilities\.GetCipher|DigestUtilities\.(?:GetDigest|CalculateDigest)|MacUtilities\.(?:GetMac|CalculateMac)|GeneratorUtilities\.Get(?:KeyPair)?Generator|AgreementUtilities\.GetBasicAgreement)\s*\(\s*([^,)\n]{1,120})/g, (m, t) => {
    const v = valueOf(t, m[2]), api = /Cipher/.test(m[1]) ? 'cipher' : /Agreement/.test(m[1]) ? 'agree' : '', axis = get(BCAX, m[1].split('.')[0]), ps = named(v, api).map(sized(t));
    return (ps.length ? ps : ['unknown']).map((p) => h(p, 'BouncyCastle ' + m[1] + ' ' + v, KEYISH.test(p) ? axis : axisOf(p)));
  }),
  R(/\b(?:EncryptionAlgorithm|ValidationAlgorithm)\.(AES_(?:128|192|256)_(?:CBC|GCM)|HMACSHA(?:256|512))\b/g, (m) => hs(named(m[1]), '.NET data protection ' + m[1])),
  R(/\b(MLKem|MLDsa|SlhDsa)(?:Algorithm)?\.\w+/g, (m) => hs(named(m[1]), '.NET ' + m[1])),
  // a certificate hash or thumbprint (SHA-1 unless a hash is named) pins a server's certificate
  R(/\.GetCertHash(?:String)?\s*\(/g, (m, t, i) => { const d = digestIn(after(t, i, m)) || 'SHA1'; return hs(named(d), '.NET certificate hash ' + d, I); }),
  R(/\.Thumbprint\b/g, (m, t) => (hasCode(t, /\bX509Certificate2?\b|Certificate\w*ValidationCallback/) ? [h('sha1', '.NET certificate thumbprint SHA-1', I)] : [])),

  // ── Swift: CryptoKit, CommonCrypto, Security, CryptoSwift ──────────────────────────────────────────────────────────
  R(/\b(?:Insecure\.)?(MD5|SHA1|SHA256|SHA384|SHA512)\s*\.\s*hash\s*\(|\bInsecure\.(MD5|SHA1)\b/g, (m) => hs(named(m[1] ?? m[2]), 'CryptoKit ' + (m[1] ?? m[2]), I)),
  // CryptoKit AES at the size of the key it is given (SymmetricKey(size: .bits256)), else the one size the file shows
  R(/\bAES\.(?:GCM|CTR|KeyWrap)\.(?:seal|open|SealedBox|wrap|unwrap)\b/g, (m, t, i) => { const o = /^\s*\(/.exec(t.slice(i + m[0].length)), k = o ? splitArgs(args(t, i + m[0].length + o[0].length)).find((x) => /^using\s*:/.test(x)) : undefined; return [h(k ? keyAes(t, k.replace(/^using\s*:\s*/, '')) : fileAes(t), 'CryptoKit AES', C)]; }),
  R(/\bChaChaPoly\.(?:seal|open|SealedBox)\b/g, () => [h('chacha20-poly1305', 'CryptoKit ChaChaPoly', C)]),
  // HKDF from a shared secret or a key: over SHA-2 it is HKDF-SHA256's family; over SHA-1 it is that HMAC
  R(/\.hkdfDerivedSymmetricKey\s*\(\s*using\s*:\s*(?:Insecure\.)?(SHA1|SHA256|SHA384|SHA512)\.self|\bHKDF\s*<\s*(?:Insecure\.)?(SHA1|SHA256|SHA384|SHA512)\s*>/g, (m) => [h((m[1] ?? m[2]) === 'SHA1' ? 'hmac-sha1' : 'hkdf-sha256', 'CryptoKit HKDF ' + (m[1] ?? m[2]), C)]),
  R(/\b(P256|P384|P521|Curve25519)\.(Signing|KeyAgreement)\b/g, (m) => hs([get(KITCURVE, m[1] + m[2])], 'CryptoKit ' + m[1] + '.' + m[2], /Agree/.test(m[2]) ? C : ID)),
  R(/\b(MLKEM768|MLKEM1024|XWingMLKEM768X25519|MLDSA65|MLDSA87)\.(?:PrivateKey|PublicKey)\b/g, (m) => hs(named(m[1]), 'CryptoKit ' + m[1])),
  R(/\bHPKE\.Ciphersuite\b[^\n;]{0,200}/g, (m) => hs(HPKE.filter(([re]) => re.test(m[0])).map(([, p]) => p), 'HPKE ciphersuite', C)),
  R(/\bCC_(MD5|SHA1|SHA224|SHA256|SHA384|SHA512)(?:_Init|_Update|_Final)?\s*\(/g, (m) => hs(named(m[1]), 'CommonCrypto CC_' + m[1], I)),
  R(/\bkCCHmacAlg(MD5|SHA1|SHA224|SHA256|SHA384|SHA512)\b/g, (m) => hs(named('HMAC' + m[1]), 'CommonCrypto HMAC ' + m[1], I)),
  R(/\bkCCAlgorithm(AES128|AES|DES|3DES|RC4|RC2|CAST|Blowfish)\b/g, (m, t, i) => [h(/^AES/.test(m[1]) ? ccAes(t, i) : get(CCALG, m[1]), 'CommonCrypto ' + m[1], C)]),
  R(/\bkCCPRFHmacAlg(SHA1|SHA224|SHA256|SHA384|SHA512)\b/g, (m) => [h(pbk(m[1]), 'CommonCrypto PBKDF2 ' + m[1], C)]),
  // a Security framework key: RSA, or an elliptic-curve key on the curve its size (or the Secure Enclave) names
  R(/\bkSecAttrKeyType(RSA|ECSECPrimeRandom|EC|ECDSA)\b/g, (m, t, i) => (/RSA/.test(m[1]) ? [h('rsa', 'Security key type ' + m[1], ID)] : [h('ecdsa', 'Security key type ' + m[1], ID), ...secCurve(t, i)])),
  R(/(?:\.|\bkSecKeyAlgorithm)(rsa|ecdsa|ecdh|ecies)(?:Encryption|Signature|KeyExchange)(?!Padding)\w*/gi, (m) => [...(/^rsa$/i.test(m[1]) ? pad(m[0], 'Security ' + m[0]) : hs(get(SECEC, m[1].toLowerCase()), 'Security ' + m[0])), ...(/SHA1$/i.test(m[0]) ? [h('sha1', 'Security ' + m[0], I)] : [])]),
  R(/\bkSecPadding(PKCS1SHA1|PKCS1SHA224|PKCS1SHA256|PKCS1SHA384|PKCS1SHA512|PKCS1MD5|PKCS1MD2|PKCS1|OAEP|SigRaw|None)\b/g, (m, t, i) => {
    const via = 'Security padding ' + m[1], enc = /Encrypt|Decrypt/.test(callee(t, i));
    return [...pad(/OAEP/.test(m[1]) ? 'oaep' : /^PKCS1/.test(m[1]) ? (enc ? 'pkcs1 crypt' : 'pkcs1') : 'rsa', via), ...[get(WEAK, m[1].replace(/^PKCS1/, ''))].filter(Boolean).map((p) => h(p, via, I))];
  }),
  // a key or identity file bundled with the app (Bundle.main.url(forResource: "client", withExtension: "p12"))
  R(/\b(?:url|path)\s*\(\s*forResource\s*:\s*"([^"\n]{1,80})"\s*,\s*(?:withExtension|ofType)\s*:\s*"(\w{1,10})"|\bpathForResource\s*:\s*@"([^"\n]{1,80})"\s*ofType\s*:\s*@"(\w{1,10})"/g, (m) => keyFiles('"' + (m[1] ?? m[3]) + '.' + (m[2] ?? m[4]) + '"')),
  R(/\b(?:sodium|Sodium\s*\(\s*\))\.(box|secretBox|sign|pwHash|genericHash|keyExchange|aead\.xchacha20poly1305ietf|auth)\.\w+/g, (m, t) => (hasCode(t, /\bimport\s+Sodium\b/) ? [h(get(SWSOD, m[1]), 'Swift-Sodium ' + m[1])] : [])),
  R(/\btls(?:Minimum|Maximum)SupportedProtocol(?:Version)?\s*=|\bsec_protocol_options_(?:set_(?:min|max)_tls_protocol_version|append_tls_ciphersuite)\s*\(/g, () => [h('tls-classic', 'Apple TLS version pinned', C)]),
  R(/\bAES\s*\(\s*key\s*:/g, (m, t) => (has(t, CSCTX) ? [h(fileAes(t), 'CryptoSwift AES', C)] : [])),
  R(/\.(md5|sha1|sha224|sha256|sha384|sha512)\s*\(\s*\)/g, (m, t) => (has(t, CSCTX) ? hs(named(m[1]), 'CryptoSwift ' + m[1], I) : [])),
  R(/\bHMAC\s*\(\s*key\s*:[^)\n]{0,200}?variant\s*:\s*\.(?:sha2\s*\(\s*\.)?(\w+)/g, (m, t) => (has(t, CSCTX) ? hs(named('HMAC' + m[1]), 'CryptoSwift HMAC ' + m[1], I) : [])),
  R(/\bPKCS5\.PBKDF2\s*\(/g, (m, t, i) => [h(pbk(digestIn(after(t, i, m))), 'CryptoSwift PBKDF2', C)]),
  R(/\.(rs|ps|es|hs)(256|384|512)\s*\(|\.add\s*\(\s*(hmac|ecdsa|rsa|eddsa|pss)\s*:/g, (m, t) => (has(t, /\bimport\s+(?:JWTKit|SwiftJWT|JWT)\b/) ? hs(joseOf(m[3] ?? m[1] + m[2]), 'Swift JWT ' + (m[3] ?? m[1] + m[2])) : [])),

  // ── C and C++: OpenSSL, mbedTLS, wolfSSL, Botan, Crypto++, Windows CNG ─────────────────────────────────────────────
  R(/(?<![\w.:>$])(MD5|SHA1|SHA224|SHA256|SHA384|SHA512)\s*\(/g, (m, t, i, path) => (/\.(?:c|cc|cpp|cxx|h|hpp|m|mm|swift)$/i.test(path) ? hs(named(m[1]), m[1], I) : [])),
  R(/\b(MD5|SHA1|SHA224|SHA256|SHA384|SHA512)_(?:Init|Update|Final)\s*\(/g, (m) => hs(named(m[1]), 'OpenSSL ' + m[1], I)),
  R(/\bEVP_(md5|sha1|sha224|sha256|sha384|sha512|sha512_224|sha512_256|sha3_224|sha3_256|sha3_384|sha3_512|shake128|shake256|blake2b512|blake2s256|md4|ripemd160|sm3|md5_sha1)\s*\(\s*\)/g, (m, t, i) => { const fn = callee(t, i) || mdUser(t, i), f = EVPFN.find(([re]) => re.test(fn)), ps = f ? f[1](m[1]) : named(m[1]), via = 'OpenSSL EVP_' + m[1] + (fn ? ' in ' + fn : ''); return ps.length ? hs(ps, via, /hkdf|PBKDF2/i.test(fn) ? C : undefined) : [h('unknown', via, I)]; }),
  R(/\bEVP_(aes_(?:128|192|256)_\w+|des_ede3\w*|des_ede\w*|des_\w+|rc4\w*|chacha20_poly1305|chacha20|bf_\w+|camellia_\w+|sm4_\w+)\s*\(\s*\)/g, (m) => [h(named(m[1].replace(/^des_ede(?!3)/, 'des_ede3'), 'cipher')[0] ?? 'unknown', 'OpenSSL EVP_' + m[1], C)]),
  R(/\b(EVP_MD_fetch|EVP_get_digestbyname|EVP_CIPHER_fetch|EVP_get_cipherbyname|EVP_PKEY_CTX_new_from_name|EVP_PKEY_Q_keygen|EVP_SIGNATURE_fetch|EVP_KEM_fetch|EVP_KEYMGMT_fetch|EVP_KEYEXCH_fetch|EVP_MAC_fetch|EVP_KDF_fetch|EVP_ASYM_CIPHER_fetch|EVP_Q_mac|EVP_Q_digest)\s*\(/g, (m, t, i) => fetched(m[1], after(t, i, m), t, callee(t, i) || mdUser(t, i))),
  R(/\bEVP_PKEY_(RSA_PSS|RSA|EC|ED25519|ED448|X25519|X448|DHX|DH|DSA|HMAC|HKDF|ML_KEM_\d+|ML_DSA_\d+)\b/g, (m, t) => { const ps = named(m[1] + (/^(?:HMAC|HKDF)$/.test(m[1]) ? fileDigest(t) : '')), via = 'OpenSSL EVP_PKEY_' + m[1]; return ps.length ? hs(ps, via) : [h('unknown', via, I)]; }),
  R(/\bRSA_(?:generate_key_ex|generate_key|new|sign|verify|public_encrypt|private_decrypt|private_encrypt|public_decrypt)\s*\(|\b(?:PEM_read(?:_bio)?_RSA\w*|d2i_RSA\w*|EVP_RSA_gen|EVP_PKEY_get1_RSA|EVP_PKEY_assign_RSA)\s*\(/g, (m) => [h(/sign|verify/.test(m[0]) ? 'rsa-pkcs1' : 'rsa', 'OpenSSL ' + m[0].replace(/\W+$/, ''), /crypt/.test(m[0]) ? C : ID)]),
  R(/\bRSA_(PKCS1_OAE[P]|PKCS1_PSS|PKCS1|NO|X931)_PADDING\b/g, (m) => pad(m[1] + (/OAEP|^PKCS1$/.test(m[1]) ? ' crypt' : ''), 'OpenSSL RSA_' + m[1] + '_PADDING')),
  R(/\bECDSA_(?:do_sign|do_verify|sign|verify|size)\s*\(|\bEC_KEY_(?:generate_key|new)\s*\(/g, (m) => [h('ecdsa', 'OpenSSL ' + m[0].replace(/\W+$/, ''), ID)]),
  R(/\bECDH_compute_key\s*\(/g, () => [h('ecdh', 'OpenSSL ECDH_compute_key', C)]),
  R(/\bDH_(?:new|generate_key|compute_key|generate_parameters_ex|get_\d+_\d+)\s*\(|\bSSL_CTX_set_tmp_dh\w*\s*\(|\bPEM_read_bio_DHparams\s*\(/g, (m) => [h('dh', 'OpenSSL ' + m[0].replace(/\W+$/, ''), C)]),
  R(/\bDSA_(?:new|generate_parameters_ex|generate_key|sign|verify|do_sign|do_verify)\s*\(/g, (m) => [h('dsa', 'OpenSSL ' + m[0].replace(/\W+$/, ''), ID)]),
  R(/\bAES_set_(?:en|de)crypt_key\s*\(|\bAES_(?:cbc|ecb|ctr128|cfb128|ofb128|ige)_encrypt\w*\s*\(/g, (m, t, i) => [h(sized(t)(aesOf(/set/.test(m[0]) ? bitsOf(t, splitArgs(after(t, i, m))[1] ?? '', 'bits') : undefined)), 'OpenSSL AES', C)]),
  R(/\bDES_(?:ede3_\w+|ecb3_encrypt|ede2_\w+)\s*\(/g, () => [h('3des', 'OpenSSL DES-EDE3', C)]),
  R(/\bDES_(?:set_key\w*|ecb_encrypt|ncbc_encrypt|cbc_encrypt|key_sched)\s*\(/g, () => [h('des', 'OpenSSL DES', C)]),
  R(/\bRC4(?:_set_key)?\s*\(/g, () => [h('rc4', 'RC4', C)]),
  R(/\b(PKCS5_PBKDF2_HMAC_SHA1|PKCS5_PBKDF2_HMAC|pbkdf2_hmac|mbedtls_pkcs5_pbkdf2_hmac\w*|wc_PBKDF2|CCKeyDerivationPBKDF)\s*\(/g, (m, t, i) => { const d = digestIn(m[1]) || digestOf(t, after(t, i, m).replace(/\bWC_SHA\b/, 'SHA1')); return [h(d ? pbk(d) : 'unknown', 'PBKDF2 ' + m[1] + ' ' + d, C)]; }),
  R(/\b(?:X509_sign|X509_REQ_sign|X509_new|X509_REQ_new|X509_sign_ctx|PEM_read_bio_X509|PEM_read_X509|d2i_X509|X509_STORE_add_cert|SSL_CTX_use_certificate\w*|SSL_use_certificate\w*|X509_CRL_sign|mbedtls_x509write_crt_\w+|mbedtls_x509write_csr_\w+|mbedtls_x509_crt_parse\w*|wc_MakeCert|wc_MakeSelfCert|wc_SignCert)\s*\(/g, (m) => [h('x509-classic', 'certificate ' + m[0].replace(/\W+$/, ''), ID)]),
  R(/\b(?:SSL_CTX_set1_groups_list|SSL_set1_groups_list|SSL_CTX_set1_curves_list|SSL_set1_curves_list|set_groups_list|set_curves_list|SSL_CTX_set1_groups|SSL_CTX_set1_curves|SSL_set1_groups)\s*\(/g, (m, t, i) => { const g = groupsOf(strsOf(t, after(t, i, m)).join(':')); return hs(g.length ? g : [has(t, /MLKEM|mlkem|Kyber|kyber/) ? 'tls-pq-hybrid' : 'tls-classic'], 'TLS groups ' + m[0].replace(/\W+$/, ''), C); }),
  R(/\b(?:SSL_CTX_set_min_proto_version|SSL_CTX_set_max_proto_version|SSL_set_min_proto_version|SSL_set_max_proto_version|SSL_CTX_set_cipher_list|SSL_set_cipher_list|SSL_CTX_set_ciphersuites|SSL_set_ciphersuites|set_min_proto_version|set_max_proto_version|set_cipher_list|set_ciphersuites|(?:TLSv1(?:_[12])?|SSLv3|DTLSv1(?:_2)?)_(?:client_|server_)?method)\s*\(|\bSSL_OP_NO_(?:SSLv[23]|TLSv1\w*)\b/g, (m, t, i) => (has(t, GROUPSET) ? [] : hs(suitesOf(strs(after(t, i, m)).join(':')), 'TLS ' + m[0].replace(/\W+$/, ''), C))),
  R(/\bmbedtls_(sha1|sha256|sha512|sha3|md5|aes|gcm|ccm|rsa|ecdsa|ecdh|des3|des|arc4|chachapoly|chacha20|hkdf|ssl_conf)(\w*)\s*\(/g, (m, t, i) => mbed(m, t, after(t, i, m))),
  R(/\bMBEDTLS_(ECP_DP|CIPHER|PK|MD|SSL_IANA_TLS_GROUP|RSA_PKCS)_(\w+)/g, (m, t, i) => mbedConst(m, t, i)),
  R(/\bwc_(\w+)\s*\(/g, (m, t, i) => wolf(m[1], after(t, i, m).replace(/\bWC_SHA\b/, 'SHA1'), t)),
  R(/\bBotan::(\w+?)_(?:Private|Public)Key\b/g, (m) => hs(named(m[1]), 'Botan ' + m[1])),
  R(/\bBotan::(?:HashFunction|Cipher_Mode|AEAD_Mode|MessageAuthenticationCode|PasswordHashFamily|KDF|BlockCipher|StreamCipher|PK_Signer|PK_Verifier|PK_Encryptor_EME|PK_Decryptor_EME|PK_Key_Agreement|EC_Group)\b/g, (m, t, i) => hs(strs(t.slice(i, i + 400).split(';')[0]).flatMap((x) => named(x, /Cipher|AEAD|Encryptor|Decryptor/.test(m[0]) ? 'cipher' : '')).map(sized(t)), m[0])),
  R(/\bBotan::(?:X509::create_self_signed_cert|X509::create_cert_req|X509_CA|PKCS10_Request|X509_Certificate|X509_Cert_Options)\b/g, (m) => [h('x509-classic', m[0], ID)]),
  R(/\bCryptoPP::(?:(?:Weak1?|ASN1)::)?(\w+)|(?<![\w:])(?:(?:Weak1?|ASN1)::)?(RSAES_OAEP_\w+|RSAES_PKCS1v15_\w+|RSASS|InvertibleRSAFunction|ECDSA|ECIES|ECDH|DES_EDE[23]|ARC4|MD5|secp\d+[rk]1)\b(?=\s*[<:(]|\s+\w+\s*[({;])/g, (m, t, i) => (m[1] ?? has(t, /\busing\s+namespace\s+CryptoPP\b/) ? cpp(m[1] ?? m[2], t, i) : [])),
  R(/\b(?:GCM|CBC_Mode|CTR_Mode|ECB_Mode|EAX|CCM|CFB_Mode|OFB_Mode)\s*<\s*(?:CryptoPP::)?(AES|DES_EDE3|DES_EDE2|DES)\s*>/g, (m, t) => hs(named(m[1], 'cipher').map(sized(t)), 'Crypto++ ' + m[1], C)),
  R(/\bBCRYPT_(\w+?)_ALGORITHM\b|\bCALG_(\w+)\b/g, (m, t, i) => named(m[1] ?? m[2]).map(sized(t)).map((p) => h(p, 'Windows ' + m[0], curveAx(t, i, p)))),
  R(/\bssh_options_set\s*\(\s*\w+\s*,\s*SSH_OPTIONS_(\w+)\s*,\s*"([^"\n]{1,400})"|\blibssh2_session_method_pref\s*\(\s*\w+\s*,\s*LIBSSH2_METHOD_(\w+)\s*,\s*"([^"\n]{1,400})"/g, (m) => sshHits(m[2] ?? m[4], 'SSH ' + (m[1] ?? m[3]))),
  R(/\bssh_pki_generate\s*\(\s*SSH_KEYTYPE_(\w+)/g, (m) => hs(keyAlgo(m[1]), 'libssh key ' + m[1], ID)),

  // ── more libraries: Go PEM blocks, Rust jsonwebtoken and openssl files, JVM helpers, C# BouncyCastle and XML signing,
  //    Linux kernel crypto, GnuTLS, libgcrypt, Qt, micro-ecc, TinyCrypt, BearSSL ──────────────────────────────────────
  R(/\bpem\.Block\s*\{\s*Type\s*:\s*"((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY|CERTIFICATE|CERTIFICATE REQUEST|RSA PUBLIC KEY)"/g, (m) => hs(PEMTYPE.filter(([re]) => re.test(m[1])).map(([, p]) => p), 'Go PEM block ' + m[1])),
  R(/\bAlgorithm::(HS\d+|RS\d+|ES\d+|PS\d+|EdDSA)\b/g, (m) => hs(joseOf(m[1]), 'jsonwebtoken ' + m[1])),
  R(/\b(?:EncodingKey|DecodingKey)::from_(rsa|ec|ed|secret|base64_secret)\w*/g, (m) => [h(get(JWTKEY, m[1]), 'jsonwebtoken key from ' + m[1], ID)]),
  R(/\.set_certificate(?:_chain)?_file\s*\(/g, () => [h('x509-classic', 'openssl certificate file', ID)]),
  R(/\bDigestUtils\.(md5|md2|sha1|sha256|sha384|sha512|sha3_256|sha3_384|sha3_512|sha512_256|sha)\w*\s*\(|\bHashing\.(md5|sha1|sha256|sha384|sha512|hmacMd5|hmacSha1|hmacSha256|hmacSha512)\s*\(|\bMessageDigestAlgorithms\.(\w+)/g, (m) => hs(named(m[1] ?? m[2] ?? m[3]), 'digest helper ' + (m[1] ?? m[2] ?? m[3]), I)),
  R(/\bHmacAlgorithms\.HMAC_(\w+)|\bHmacUtils\.hmac(Md5|Sha1|Sha256|Sha384|Sha512)\w*\s*\(/g, (m) => hs(named('HMAC' + (m[1] ?? m[2])), 'commons-codec HMAC ' + (m[1] ?? m[2]), I)),
  R(/\bSecretKeySpec\s*\(/g, (m, t, i) => { const a = after(t, i, m), v = valueOf(t, a.split(',').pop()); return hs(named(v, 'cipher').map((p) => (/^aes-unknown$/.test(p) ? keyAes(t, a) : p)), 'SecretKeySpec ' + v); }),
  R(/\bKeys\.hmacShaKeyFor\s*\(/g, () => [h('jwt-hs', 'jjwt HMAC key', ID)]),
  R(/\bSignedXml\.XmlDsig(\w+?)Url\b/g, (m) => hs(xmlDsig(m[1]), 'XML signature ' + m[1])),
  R(/\bcrypto_alloc_(?:shash|ahash|skcipher|aead|akcipher|kpp|cipher|sig|rng)\s*\(\s*"([^"\n]{1,60})"/g, (m) => hs(named(m[1].replace(/^(?:cbc|ecb|ctr|gcm|ccm|xts|cts|rfc4106|rfc4309|rfc4543|authenc)\((.*)\)$/i, '$1'), 'cipher'), 'Linux crypto ' + m[1])),
  R(/\bGNUTLS_(DIG|MAC|CIPHER|PK|SIGN|ECC_CURVE|GROUP)_(\w+)/g, (m, t, i) => named((/MAC/.test(m[1]) ? 'HMAC' : '') + m[2].replace(/^(?:EDDSA_|ECDH_)/, ''), 'cipher').map((p) => h(p, 'GnuTLS ' + m[0], curveAx(t, i, p)))),
  R(/\bgnutls_priority_(?:set_direct|init2?)\s*\(/g, (m, t, i) => { const s = strs(after(t, i, m)).join(':'); return /MLKEM/i.test(s) ? [h('tls-pq-hybrid', 'GnuTLS priority', C)] : /VERS-|SECURE|NORMAL|PFS|PERFORMANCE/.test(s) ? [h('tls-classic', 'GnuTLS priority', C)] : []; }),
  R(/\bgnutls_x509_crt_(?:sign\w*|init|import|set_key)\s*\(/g, () => [h('x509-classic', 'GnuTLS certificate', ID)]),
  R(/\bGCRY_(MD|CIPHER|MAC)_(\w+)/g, (m, t) => hs(named(m[2], 'cipher').map(sized(t)), 'libgcrypt ' + m[0])),
  R(/\bQCryptographicHash::(\w+)/g, (m) => hs(named(m[1]), 'Qt hash ' + m[1], I)),
  R(/\bQSsl::(?:TlsV1_\d\w*|SslV3|TlsV1\w*|DtlsV1_\d\w*)/g, () => [h('tls-classic', 'Qt TLS version pinned', C)]),
  R(/\buECC_(secp160r1|secp192r1|secp224r1|secp256r1|secp256k1)\s*\(/g, (m, t, i) => named(m[1]).concat('ecdsa').slice(0, 1).map((p) => h(p, 'micro-ecc ' + m[1], curveAx(t, i, p)))),
  R(/\btc_(sha256|aes128|hmac|ecc|ecdh|ecdsa)\w*\s*\(/g, (m) => [h(get(TINY, m[1]), 'TinyCrypt tc_' + m[1])].filter(([p]) => p)),
  R(/\bbr_(sha1|sha224|sha256|sha384|sha512|md5)_init\s*\(|\bbr_(aes|des|chacha20|rsa|ec|hmac)_\w+\s*\(/g, (m, t) => (m[1] ? hs(named(m[1]), 'BearSSL ' + m[1], I) : [h(sized(t)(get(BEAR, m[2])), 'BearSSL ' + m[2])])),

  // ── libsodium beyond the first rules, liboqs, OpenSSL 3 parameters, wolfSSL groups, certificates loaded ──────────────
  R(/\bcrypto_(sign(?:_ed25519)?_[ps]k_to_curve25519|s[i]gn(?:_ed25519)?(?:_detached|_keypair|_seed_keypair|_open|_verify_detached|_init|_update|_final_create|_final_verify)?|aead_aes256gcm_\w+|auth_hmacsha(?:256|512256|512)\w*|auth(?:_verify|_keygen)?|hash_sha(?:256|512)\w*|hash|secretstream_xchacha20poly1305_\w+|kdf_hkdf_sha(?:256|512)_\w+|kdf_\w+|pwhash_scryptsalsa208sha256\w*)\s*\(/g, (m, t) => (hasCode(t, /sodium/) ? SODC.filter(([re]) => re.test(m[1])).slice(0, 1).map(([, p, axis]) => h(p, 'libsodium crypto_' + m[1], axis)) : [])),
  R(/\.crypto(Box|SecretBox|Sign|PwHash|AeadXChaCha20Poly1305|AeadChaCha20Poly1305|AeadAES256GCM|Kx|GenericHash|AuthHMACSha256|AuthHMACSha512|ScalarMult)\w*\s*\(/g, (m, t) => (hasCode(t, /lazysodium/i) ? [h(get(LAZY, m[1]), 'Lazysodium crypto' + m[1])] : [])),
  R(/\bOQS_(?:KEM|SIG)_(?:alg_)?(\w+)/g, (m) => hs(named(m[1]), 'liboqs ' + m[1])),
  // OpenSSL 3 parameters, wherever the key is passed with its value: a key's group, an RSA key's size or parts, a padding
  R(/[(,]\s*(?:OSSL_PKEY_PARAM_GROUP_NAME\b|"group")\s*,|\bEVP_PKEY_CTX_set_group_name\s*\(\s*[^,)\n]{1,80},/g, (m, t, i) => { const a = splitArgs(after(t, i, m))[0] ?? '', vs = namesOf(t, a); return (vs.length ? vs : [valueOf(t, a.replace(/\)+$/, '')).replace(/^(?:SN|LN)_/, '')]).flatMap((v) => named(v).map((p) => h(p, 'OpenSSL group ' + v, curveAx(t, i, p)))); }),
  R(/\bOSSL_PKEY_PARAM_RSA_([A-Z0-9_]+)\b/g, (m) => pad(m[1], 'OpenSSL RSA parameter ' + m[1])),
  R(/[(,]\s*(?:OSSL_(SIGNATURE|ASYM_CIPHER|PKEY)_PARAM_PAD_MODE\b|"pad-mode")\s*,/g, (m, t, i) => { const a = splitArgs(after(t, i, m))[0] ?? '', ns = namesOf(t, a), v = (ns.length ? ns : [a]).join(' ').replace(/PKCSV15/i, 'pkcs1'); return /oaep|pss|pkcs1|none|x931/i.test(v) ? pad(v + (/^ASYM/.test(m[1] ?? '') ? ' crypt' : ''), 'OpenSSL pad mode ' + v) : []; }),
  R(/\bEVP_PKEY_CTX_set_rsa_(oaep_md|pss_saltlen|mgf1_md|keygen_bits|keygen_pubexp)\s*\(/g, (m) => pad(m[1], 'OpenSSL RSA ' + m[1])),
  R(/\bSSL_CTX_set_ecdh_auto\s*\(|\bSSL_CTX_set_tmp_ecdh\s*\(/g, (m, t) => (has(t, GROUPSET) ? [] : [h('tls-classic', 'TLS ' + m[0].replace(/\W+$/, ''), C)])),
  R(/\bwolfSSL_(?:CTX_)?(?:set_groups|set1_groups_list|set1_curves_list|UseKeyShare|UseSupportedCurve)\s*\(/g, (m, t, i) => { const g = groupsOf(strsOf(t, after(t, i, m)).join(':')); return hs(g.length ? g : [has(t, /ML_?KEM|KYBER/i) ? 'tls-pq-hybrid' : 'tls-classic'], 'wolfSSL TLS groups', C); }),
  R(/\bECC_(SECP\d+[RK]1)\b/g, (m, t, i) => (has(t, /\bwc_ecc_/) ? named(m[1]).map((p) => h(p, 'wolfSSL curve ' + m[1], curveAx(t, i, p))) : [])),
  R(/\bjwt::algorithm::(rs|ps|es|hs|ed)(256|384|512|25519|448)\b/g, (m) => hs(joseOf(m[1] + m[2]), 'jwt-cpp ' + m[1] + m[2])),
  // a certificate loaded from a file or bytes, in a server, client or trust store setup (and the key file beside it)
  R(/\b(?:SSL_CTX_load_verify_locations|SSL_CTX_load_verify_file|wolfSSL_CTX_use_certificate\w*|wolfSSL_use_certificate\w*|wolfSSL_CTX_load_verify\w*|gnutls_certificate_set_x509_key_file\w*|gnutls_certificate_set_x509_trust_file|SecCertificateCreateWithData|SecPKCS12Import|SslContextBuilder\.forServer|GrpcSslContexts\.forServer|TlsServerCredentials\.create|NIOSSLCertificate\.fromPEMFile|NIOSSLCertificate\.fromPEMBytes|QSslCertificate::fromPath|QSslCertificate::fromData|CertificateDer::from_pem_file|CertificateDer::pem_file_iter|rustls_pemfile::certs|Identity::from_pem|Identity::from_pkcs12\w*|Certificate::from_pem|Certificate::from_der|X509::from_pem|X509::stack_from_pem|UseHttps|useTransportSecurity)\s*\(|\.(?:with_single_cert|keyManager|trustManager|use_certificate|use_certificate_file|use_certificate_chain|use_certificate_chain_file|setLocalCertificate|setCaCertificates)\s*\(|\.ClientCertificates\.Add\s*\(/g, (m, t, i) => [h('x509-classic', 'certificate loaded ' + m[0].replace(/[\s(]+$/, ''), ID), ...keyFiles(after(t, i, m), t)]),

  // libcurl's TLS options: the certificate and key files it loads, the versions, ciphers and curves it pins, a key pin
  R(/\bcurl_easy_setopt\s*\(\s*\w+\s*,\s*CURLOPT_(\w+)\s*,\s*([^)\n]{1,300})/g, (m, t) => {
    const o = m[1], v = strsOf(t, m[2]).join(':'), via = 'libcurl CURLOPT_' + o;
    // a pinned version or cipher list is a classic offer unless the file sets the key exchange curves itself
    const pin = (ps) => (has(t, /CURLOPT_SSL_EC_CURVES/) ? ps.filter((p) => !/^tls-classic$/.test(p)) : ps);
    return /^(?:PROXY_)?(?:SSLCERT|CAINFO|CAPATH|ISSUERCERT)$/.test(o) ? [h('x509-classic', via, ID), ...keyFiles(m[2], t)] : /^(?:PROXY_)?SSLKEY$/.test(o) ? keyFiles(m[2], t)
      : /^(?:PROXY_)?SSLVERSION$/.test(o) ? hs(pin(['tls-classic']), via, C) : /CIPHER_LIST|TLS13_CIPHERS/.test(o) ? hs(pin(suitesOf(v)), via, C) : /^SSL_EC_CURVES$/.test(o) ? hs(groupsOf(v), via, C)
      : /PINNEDPUBLICKEY/.test(o) ? hs(/sha256\/\//.test(v) ? ['sha-256'] : [], via, I) : [];
  }),
  // Boost.Asio and Qt TLS: a pinned protocol version, a key type
  R(/\bssl::context(?:_base)?::(?:tlsv1[123]?|sslv[23]|tlsv1[123]?_(?:client|server))\b/g, () => [h('tls-classic', 'Boost.Asio TLS version pinned', C)]),
  R(/\bQSslKey\b[^;\n]{0,200}?\bQSsl::(Rsa|Ec|Dsa|Dh)\b/g, (m) => [h(get(QTKEY, m[1]), 'Qt key ' + m[1])]),
  // ── every language: a private key file read from the repository ───────────────────────────────────────────────────
  R(/\b(?:ReadFile|ReadAllBytes|ReadAllText|readAllBytes|readText|readBytes|read_to_string|File::open|fopen|FileInputStream|FileReader|Paths\.get|Path\.of|File|include_bytes!|include_str!|contentsOfFile|fs::read|CreateFromPemFile|LoadPkcs12FromFile|SSL_CTX_use_PrivateKey_file|SSL_use_PrivateKey_file|mbedtls_pk_parse_keyfile|BIO_new_file|PEM_read_bio_PrivateKey|set_private_key_file|use_private_key_file|from_pem_file|NIOSSLPrivateKey|wolfSSL_CTX_use_PrivateKey_file|wolfSSL_use_PrivateKey_file|gnutls_certificate_set_x509_key_file\w*|ReadPrivateKey|LoadPrivateKey)\s*\(|\b(?:ifstream|QFile)\s+\w+\s*\(/g, (m, t, i) => keyFiles(after(t, i, m), t)),
  // a key read from the project's resources (the classpath, a resource folder): a leading / is the project's root
  R(/\b(?:getResourceAsStream|getResource|ClassPathResource|ResourceUtils\.getFile|Resources\.getResource|getResourceAsText)\s*\(/g, (m, t, i) => keyFiles(after(t, i, m), t, true)),
];

export default Object.freeze({ NAME, applies, RULES });
