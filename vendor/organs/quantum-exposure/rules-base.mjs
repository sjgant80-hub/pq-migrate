// rules-base.mjs — the first rules: Node and WebCrypto, JWT, the common JS and Python libraries, Go and Rust imports,
// key and certificate blocks, SSH key lines, subresource integrity, TLS group lists and pinned CI actions. Round 1's rules,
// moved here when the scanner was split into rule modules, then held to where each may speak after a red team found
// them reading changelog notes, log lines, help text, docs tables and other languages' code as uses.
//   { NAME, applies(kind, path), RULES: [[regex (global), fn(match, text, index, path) → [[primitive, axis, via], ...]], ...] }
import { Q, HASHES, HMACS, aesOf, cipherOf, KEYGEN, SUBTLE, CURVES, JWT, around, nearest, imp, inString } from './lexicon.mjs';

export const NAME = 'base';
/** applies(kind, path) → true: these rules read every kind of file the reader reads */
export const applies = () => true;

// Where a rule may speak. Code reads its strings as data: a match that starts inside a string literal is words (a note,
// a log line, help text, an example), not a use; only a key block with a body counts there. Most rules also belong to
// one kind of code: Node's crypto calls to a JS file that imports it, WebCrypto names to a file that uses
// crypto.subtle, JWT names in code to a file that uses a JWT library, NaCl members to a file that imports NaCl, and the
// Python, Go and Rust rules to files in those languages.
const CODE = /\.(?:[cm]?[jt]sx?|mts|cts|py|pyi|rb|php|go|rs|java|kt|kts|scala|groovy|cs|swift|c|cc|cpp|cxx|h|hpp|dart|vue|svelte|sh|bash|zsh)$/i;
const JSF = /\.(?:[cm]?[jt]sx?|mts|cts|vue|svelte|html?)$/i;
const NODE = /\brequire\(\s*['"`](?:node:)?crypto['"`]\s*\)|\bfrom\s*['"`](?:node:)?crypto['"`]|\bcrypto\.(?:create|generate|pbkdf2|scrypt|hkdf|public|private|encapsulate|decapsulate|getDiffie)/;
// WebCrypto names: crypto.subtle, and WebRTC certificates, which take WebCrypto algorithm dictionaries
const WEBCRYPTO = /\bsubtle\b|\bwebcrypto\b|\bgenerateCertificate\b/;
// a JWT library in use: imported or required (JS, Python, Go), or called by its own name (PyJWT, ruby-jwt, jjwt, Nimbus,
// .NET, PHP); the word JWT in a comment, a label or a docs table is not one
const JWTLIB = /(?:\bfrom\s*|\brequire\(\s*|\bimport\(\s*)['"`][^'"`\n]*(?:jose|jwt|jws|jwk|jsonwebtoken|jsrsasign|paseto)|^\s*(?:import|from)\s+(?:jwt|jose|jwcrypto|authlib)\b|\bjwt\.(?:encode|decode|sign|verify|SigningMethod)|\bJWT(?:::|\.)(?:encode|decode)\b|\bJwts\b|\bJWSAlgorithm\b|\bSecurityAlgorithms\.|golang-jwt|dgrijalva\/jwt/m;
const NACL = /['"`](?:tweetnacl[\w-]*|libsodium[\w-]*|sodium[\w-]*|nacl)['"`]|\bfrom\s+nacl\b|\bimport\s+nacl\b/;
/** when(test, rules) → the rules, each answering only where test(text, path) holds */
const when = (test, rules) => rules.map(([re, fn]) => [re, (m, t, i, path) => (test(t, String(path)) ? fn(m, t, i, path) : [])]);
/** words(fn) → the rule, silent where its match starts inside a string in a code file */
const words = (fn) => (m, t, i, path) => (CODE.test(String(path)) && inString(t, i) ? [] : fn(m, t, i, path));
// a key block counts only with a body after its header: base64 within a few characters, past quotes, \n escapes and
// a header line such as "Version: …"; a header alone (a marker a scanner searches for, a placeholder) is not a key
const BODY = String.raw`(?=(?:\\[rn]|[\s"'\`+,]|\w[\w-]*:[^\n]*)*[A-Za-z0-9+/]{8})`;

const ALL = [
  // Node crypto: a JS file that imports Node's crypto, or calls it as crypto.*
  ...when((t, p) => JSF.test(p) && NODE.test(t), [
  [new RegExp(`createHash\\(\\s*${Q}([\\w-]+)${Q}`, 'gi'), (m) => [[HASHES[m[1].toLowerCase()] || 'unknown', 'integrity', `createHash ${m[1].toLowerCase()}`]]],
  [/createHash\(\s*(?!['"`])[\w.$[\]]+\s*\)/g, () => [['unknown', 'integrity', 'createHash (algorithm not shown)']]],
  [new RegExp(`createHmac\\(\\s*${Q}([\\w-]+)${Q}`, 'gi'), (m) => [[HMACS[m[1].toLowerCase()] || 'unknown', 'integrity', `createHmac ${m[1].toLowerCase()}`]]],
  [new RegExp(`create(?:De)?[Cc]ipheriv\\(\\s*${Q}([\\w-]+)${Q}`, 'g'), (m) => [[cipherOf(m[1]), 'confidentiality', `cipher ${m[1].toLowerCase()}`]]],
  [/create(?:De)?[Cc]ipheriv\(\s*(?!['"`])[\w.$[\]]+/g, () => [['unknown', 'confidentiality', 'cipher (algorithm not shown)']]],
  [/\bcreate(?:Sign|Verify)\(/g, (m, t, i) => { const a = new RegExp(`^\\s*${Q}([\\w-]+)${Q}`).exec(t.slice(i + m[0].length)); return [[a && /rsa/i.test(a[1]) ? 'rsa' : 'unknown', 'identity', 'createSign/createVerify' + (a ? ' ' + a[1].toLowerCase() : '')]]; }],
  [new RegExp(`generateKeyPair(?:Sync)?\\(\\s*${Q}([\\w-]+)${Q}`, 'gi'), (m) => {
    const k = m[1].toLowerCase();
    if (k.startsWith('ml-kem')) return [['ml-kem', 'confidentiality', 'generateKeyPair ' + k]];
    if (k.startsWith('ml-dsa')) return [['ml-dsa', 'identity', 'generateKeyPair ' + k]];
    if (k.startsWith('slh-dsa')) return [['slh-dsa', 'identity', 'generateKeyPair ' + k]];
    const g = KEYGEN[k]; return [[g ? g[0] : 'unknown', g ? g[1] : 'identity', 'generateKeyPair ' + k]];
  }],
  [/\bcreateECDH\(/g, () => [['ecdh', 'confidentiality', 'createECDH']]],
  [/\b(?:createDiffie[H]ellman(?:Group)?|getDiffie[H]ellman)\(/g, () => [['dh', 'confidentiality', 'Diffie-Hellman']]],
  [/\b(?:public[E]ncrypt|private[D]ecrypt|RSA_PKCS1_OAEP[_]PADDING)\b/g, () => [['rsa-oaep', 'confidentiality', 'RSA encrypt/decrypt']]],
  [/\b(?:encapsulate|decapsulate)\(/g, () => [['ml-kem', 'confidentiality', 'ML-KEM encapsulate']]],
  [new RegExp(`pbkdf2(?:Sync)?\\([^)]*?${Q}(sha1|sha-1|sha256|sha-256|sha512|sha-512)${Q}`, 'gi'), (m) => [[/1$/.test(m[1]) ? 'pbkdf2-sha1' : 'pbkdf2-sha256', 'confidentiality', 'pbkdf2 ' + m[1].toLowerCase()]]],
  [/\bscrypt(?:Sync)?\(/g, () => [['scrypt', 'confidentiality', 'scrypt']]],
  [/\bhkdf(?:Sync)?\(\s*['"`](sha256|sha-256)/gi, () => [['hkdf-sha256', 'confidentiality', 'hkdf sha256']]],
  ]),
  // a named curve: in Node key generation or in WebCrypto
  ...when((t, p) => (JSF.test(p) && NODE.test(t)) || WEBCRYPTO.test(t), [
  [new RegExp(`namedCurve\\s*:\\s*${Q}([\\w-]+)${Q}`, 'gi'), (m, t, i) => { const near = around(t, i); return [[CURVES[m[1].toLowerCase()] || 'unknown', /ECDH|deriveBits|deriveKey/i.test(near) && !/ECDSA/i.test(near) ? 'confidentiality' : 'identity', 'curve ' + m[1]]]; }],
  ]),
  // WebCrypto: a file that uses crypto.subtle
  ...when((t) => WEBCRYPTO.test(t), [
  [new RegExp(`\\.digest\\(\\s*(?:\\{\\s*name\\s*:\\s*)?${Q}(SHA-1|SHA-256|SHA-384|SHA-512)${Q}`, 'gi'), (m) => [[HASHES[m[1].toLowerCase()], 'integrity', 'digest ' + m[1].toUpperCase()]]],
  [new RegExp(`(?:\\bname\\s*:\\s*|\\.(?:generateKey|importKey)\\(\\s*${Q}raw${Q}\\s*,[^,]*,\\s*|\\.(?:generateKey|importKey)\\(\\s*)${Q}(RSASSA-PKCS1-v1_5|RSA-PSS|RSA-OAEP|ECDSA|ECDH|Ed25519|X25519|Ed448|X448)${Q}`, 'gi'), (m) => { const s = SUBTLE[m[1].toLowerCase()]; return [[s[0], s[1], 'WebCrypto ' + m[1]]]; }],
  [new RegExp(`\\bname\\s*:\\s*${Q}(AES-GCM|AES-CBC|AES-CTR|AES-KW)${Q}`, 'gi'), (m, t, i) => { const l = /\blength\s*:\s*(128|192|256)\b/.exec(around(t, i)); return [[aesOf(l && l[1]), 'confidentiality', 'WebCrypto ' + m[1].toUpperCase() + (l ? ' ' + l[1] : '')]]; }],
  [new RegExp(`\\bname\\s*:\\s*${Q}HMAC${Q}`, 'gi'), (m, t, i) => { const h = new RegExp(`hash\\s*:\\s*(?:\\{\\s*name\\s*:\\s*)?${Q}(SHA-1|SHA-256|SHA-384|SHA-512)${Q}`, 'i').exec(around(t, i).replace(/^[^]*?HMAC/, '')); return [[h ? HMACS[h[1].toLowerCase()] : 'unknown', 'integrity', 'WebCrypto HMAC' + (h ? ' ' + h[1].toUpperCase() : '')]]; }],
  [new RegExp(`\\bname\\s*:\\s*${Q}PBKDF2${Q}`, 'gi'), (m, t, i) => { const h = new RegExp(`hash\\s*:\\s*(?:\\{\\s*name\\s*:\\s*)?${Q}(SHA-1|SHA-256|SHA-384|SHA-512)${Q}`, 'i').exec(t.slice(i, i + 400)); return [[h ? (/1$/.test(h[1]) ? 'pbkdf2-sha1' : 'pbkdf2-sha256') : 'unknown', 'confidentiality', 'WebCrypto PBKDF2' + (h ? ' ' + h[1].toUpperCase() : '')]]; }],
  [new RegExp(`\\bname\\s*:\\s*${Q}HKDF${Q}`, 'gi'), () => [['hkdf-sha256', 'confidentiality', 'WebCrypto HKDF']]],
  ]),
  // JWT: in code, only where a JWT library is used; in a settings file, wherever it is named
  ...when((t, p) => !CODE.test(p) || JWTLIB.test(t), [
  [new RegExp(`\\balgorithms?\\s*[:=]\\s*\\[?\\s*${Q}(RS|ES|PS|HS)(256|384|512)${Q}`, 'gi'), (m) => [[JWT[m[1].toLowerCase()], 'identity', 'JWT ' + m[1].toUpperCase() + m[2]]]],
  [new RegExp(`\\b(?:alg|algorithms?)\\s*[:=]\\s*\\[?\\s*${Q}EdDSA${Q}`, 'g'), () => [['jwt-eddsa', 'identity', 'JWT EdDSA']]],
  ]),
  // libraries
  [imp('node-rsa'), () => [['rsa', 'identity', 'node-rsa']]],
  [/\bforge\.pki\.rsa\b/g, () => [['rsa', 'identity', 'node-forge rsa']]],
  [/\bforge\.(?:pki\.)?ed25519\b/g, () => [['ed25519', 'identity', 'node-forge ed25519']]],
  [/\bforge\.md\.(md5|sha1|sha256|sha384|sha512)\b/g, (m) => [[HASHES[m[1]], 'integrity', 'node-forge ' + m[1]]]],
  [new RegExp(`\\bnew\\s+(?:EC|ec|EdDSA|eddsa|elliptic\\.ec|elliptic\\.eddsa)\\(\\s*${Q}([\\w-]+)${Q}`, 'g'), (m) => [[CURVES[m[1].toLowerCase()] || 'unknown', 'identity', 'elliptic ' + m[1].toLowerCase()]]],
  [new RegExp(`${Q}@noble/curves/(secp256k1|p256|p384|p521|ed25519|ed448|bls12-381|nist)(?:\\.js)?${Q}`, 'g'), (m, t, i) => { const b = /\{([^}]*)\}\s*from\s*$/.exec(t.slice(Math.max(0, i - 200), i)); return m[1] === 'ed25519' && b && !/\bed25519\b/.test(b[1]) ? [] : [[CURVES[m[1]] || 'p-256', 'identity', '@noble/curves ' + m[1]]]; }],
  [imp('@noble/ed25519'), () => [['ed25519', 'identity', '@noble/ed25519']]],
  [imp('@noble/secp256k1'), () => [['secp256k1', 'identity', '@noble/secp256k1']]],
  [new RegExp(`${Q}@noble/post-quantum/(ml-kem|ml-dsa|slh-dsa)(?:\\.js)?${Q}`, 'g'), (m) => [[m[1], m[1] === 'ml-kem' ? 'confidentiality' : 'identity', '@noble/post-quantum ' + m[1]]]],
  ...when((t) => NACL.test(t), [
    [/\bnacl\.box\b/g, () => [['nacl-box', 'confidentiality', 'NaCl box']]],
    [/\bnacl\.sign\b/g, () => [['nacl-sign', 'identity', 'NaCl sign']]],
    [/\bnacl\.secretbox\b/g, () => [['xsalsa20-poly1305', 'confidentiality', 'NaCl secretbox']]],
  ]),
  [/\bcrypto_box_\w+/g, () => [['nacl-box', 'confidentiality', 'libsodium box']]],
  [/\bcrypto_(?:sign_\w+|sign)\b/g, () => [['ed25519', 'identity', 'libsodium sign']]],
  [/\bcrypto_(?:kx_\w+|scalarmult\w*)/g, () => [['x25519', 'confidentiality', 'libsodium key exchange']]],
  [/\bcrypto_secretbox_\w+/g, () => [['xsalsa20-poly1305', 'confidentiality', 'libsodium secretbox']]],
  [/\bcrypto_aead_x?chacha20poly1305\w*/g, () => [['chacha20-poly1305', 'confidentiality', 'libsodium chacha20-poly1305']]],
  [/\bcrypto_pwhash\w*/g, () => [['argon2', 'identity', 'libsodium password hash']]],
  [/\bcrypto_generichash\w*/g, () => [['blake2', 'integrity', 'libsodium generic hash']]],
  [/\bopenpgp\.(?:encrypt|decrypt)\b/g, () => [['pgp', 'confidentiality', 'openpgp encrypt']]],
  [/\bopenpgp\.(?:sign|verify|generateKey)\b/g, () => [['pgp', 'identity', 'openpgp sign']]],
  [imp('ssh2'), () => [['unknown', 'identity', 'ssh2 (key type not shown)']]],
  [new RegExp(`(?:${imp('ethers').source}|${imp('web3').source}|${imp('viem').source}|${imp('bitcoinjs-lib').source})`, 'gi'), () => [['secp256k1', 'identity', 'blockchain library (secp256k1)']]],
  [imp('@solana/web3\\.js'), () => [['ed25519', 'identity', 'Solana library (Ed25519)']]],
  [/\bCryptoJS\.(MD5|SHA1|SHA256|SHA512|SHA3|HmacSHA256|HmacSHA1|HmacMD5|HmacSHA512|AES|TripleDES|DES|RC4|PBKDF2)\b/g, (m) => {
    const x = { MD5: ['md5', 'integrity'], SHA1: ['sha1', 'integrity'], SHA256: ['sha-256', 'integrity'], SHA512: ['sha-512', 'integrity'], SHA3: ['sha3', 'integrity'], HmacSHA256: ['hmac-sha256', 'integrity'], HmacSHA512: ['hmac-sha512', 'integrity'], HmacSHA1: ['hmac-sha1', 'integrity'], HmacMD5: ['hmac-md5', 'integrity'], AES: ['aes-unknown', 'confidentiality'], TripleDES: ['3des', 'confidentiality'], DES: ['des', 'confidentiality'], RC4: ['rc4', 'confidentiality'], PBKDF2: ['pbkdf2-sha1', 'confidentiality'] }[m[1]];
    return [[x[0], x[1], 'crypto-js ' + m[1]]];
  }],
  [new RegExp(`(?:${imp('bcrypt').source}|${imp('bcryptjs').source})`, 'gi'), () => [['bcrypt', 'identity', 'bcrypt']]],
  [imp('argon2'), () => [['argon2', 'identity', 'argon2']]],
  [/\bnew\s+RTCPeerConnection\b/g, () => [['dtls-webrtc', 'confidentiality', 'WebRTC']]],
  [imp('simple-peer'), () => [['dtls-webrtc', 'confidentiality', 'simple-peer (WebRTC)']]],
  // Python: .py files
  ...when((t, p) => /\.pyi?$/i.test(p), [
  [/\bhashlib\.(md5|sha1|sha256|sha384|sha512|sha3_256|sha3_512|blake2b|blake2s)\b/g, (m) => [[HASHES[m[1]], 'integrity', 'hashlib ' + m[1]]]],
  [/\bhashlib\.scrypt\(/g, () => [['scrypt', 'confidentiality', 'hashlib scrypt']]],
  [new RegExp(`\\bhashlib\\.new\\(\\s*${Q}([\\w-]+)${Q}`, 'g'), (m) => [[HASHES[m[1].toLowerCase()] || 'unknown', 'integrity', 'hashlib.new ' + m[1].toLowerCase()]]],
  [/\bhmac\.new\([^)]*?\bhashlib\.(sha1|md5|sha256|sha384|sha512)\b/g, (m) => [[HMACS[m[1]], 'integrity', 'hmac ' + m[1]]]],
  [/\b(?:rsa\.generate_private_key|RSA\.generate|RSA\.import_key|RSA\.importKey|PKCS1[_]OAEP|PKCS1[_]v1_5)\b/g, (m) => [[/OAEP/.test(m[0]) ? 'rsa-oaep' : 'rsa', /OAEP/.test(m[0]) ? 'confidentiality' : 'identity', 'Python RSA']]],
  [/\bec\.(SECP256R1|SECP384R1|SECP521R1|SECP256K1)\b/g, (m) => [[CURVES[m[1].toLowerCase()], 'identity', 'Python curve ' + m[1]]]],
  [/\bEd25519Private(?:Key)?\b|\bed25519\.Ed25519\w+/g, () => [['ed25519', 'identity', 'Python Ed25519']]],
  [/\bX25519Private(?:Key)?\b|\bx25519\.X25519\w+/g, () => [['x25519', 'confidentiality', 'Python X25519']]],
  [/\bECC\.generate\(\s*curve\s*=\s*['"]([\w-]+)['"]/g, (m) => [[CURVES[m[1].toLowerCase()] || 'ecdsa', 'identity', 'pycryptodome ECC ' + m[1]]]],
  [/\bDSA\.generate\(/g, () => [['dsa', 'identity', 'pycryptodome DSA']]],
  [/\bAESGCM\.generate_key\(\s*bit_length\s*=\s*(128|192|256)\b/g, (m) => [[aesOf(m[1]), 'confidentiality', 'AESGCM ' + m[1]]]],
  [/\b(?:algorithms\.AES|AES\.new|AESGCM)\(/g, (m, t, i) => { const b = nearest(/\b(?:urandom|get_random_bytes|token_bytes)\(\s*(16|24|32)\s*\)|bit_length\s*=\s*(128|192|256)/, t, i); const bits = b ? (b[1] ? String(Number(b[1]) * 8) : b[2]) : null; return [[aesOf(bits), 'confidentiality', 'Python AES' + (bits ? ' ' + bits : '')]]; }],
  [/\bfrom\s+Crypto\.Cipher\s+import\s+([\w, ]+)/g, (m) => m[1].split(',').map((s) => s.trim()).filter((s) => ['DES', 'DES3', 'ARC4', 'ChaCha20_Poly1305'].includes(s)).map((s) => [{ DES: 'des', DES3: '3des', ARC4: 'rc4', ChaCha20_Poly1305: 'chacha20-poly1305' }[s], 'confidentiality', 'pycryptodome ' + s])],
  [/\bjwt\.encode\([^)]*?algorithm\s*=\s*['"](RS|ES|PS|HS)(256|384|512)['"]/g, (m) => [[JWT[m[1].toLowerCase()], 'identity', 'PyJWT ' + m[1] + m[2]]]],
  [/\bparamiko\.(RSAKey|Ed25519Key|ECDSAKey|DSSKey)\b/g, (m) => [[{ RSAKey: 'ssh-rsa', Ed25519Key: 'ssh-ed25519', ECDSAKey: 'ssh-ecdsa', DSSKey: 'dsa' }[m[1]], 'identity', 'paramiko ' + m[1]]]],
  [/\bbcrypt\.(?:hashpw|gensalt|checkpw)\b/g, () => [['bcrypt', 'identity', 'bcrypt']]],
  [/\bfrom\s+argon2\b|\bargon2\.PasswordHasher\b/g, () => [['argon2', 'identity', 'argon2']]],
  ]),
  // Go and Rust standard and common crates, each in its own language
  ...when((t, p) => /\.go$/i.test(p), [[/["`]crypto\/(rsa|ecdsa|ed25519|ecdh|dsa|md5|sha1|sha256|sha512|mlkem|hmac|aes)["`]/g, (m) => [[{ rsa: 'rsa', ecdsa: 'ecdsa', ed25519: 'ed25519', ecdh: 'ecdh', dsa: 'dsa', md5: 'md5', sha1: 'sha1', sha256: 'sha-256', sha512: 'sha-512', mlkem: 'ml-kem', hmac: 'unknown', aes: 'aes-unknown' }[m[1]], { rsa: 'identity', ecdsa: 'identity', ed25519: 'identity', dsa: 'identity', ecdh: 'confidentiality', mlkem: 'confidentiality', aes: 'confidentiality' }[m[1]] || 'integrity', 'Go crypto/' + m[1]]]]]),
  ...when((t, p) => /\.rs$/i.test(p), [[/\buse\s+(ed25519_dalek|x25519_dalek|rsa|p256|k256|sha1|md5|sha2|aes_gcm|ml_kem)\b/g, (m) => [[{ ed25519_dalek: 'ed25519', x25519_dalek: 'x25519', rsa: 'rsa', p256: 'p-256', k256: 'secp256k1', sha1: 'sha1', md5: 'md5', sha2: 'sha-256', aes_gcm: 'aes-unknown', ml_kem: 'ml-kem' }[m[1]], { x25519_dalek: 'confidentiality', aes_gcm: 'confidentiality', ml_kem: 'confidentiality', sha1: 'integrity', md5: 'integrity', sha2: 'integrity' }[m[1]] || 'identity', 'Rust ' + m[1]]]]]),
  // keys, certificates, SSH
  [new RegExp('-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED |)PRIVATE KEY-----' + BODY, 'g'), (m) => [['private-key-file', 'confidentiality', 'a private key block'], ...({ 'RSA ': [['rsa', 'identity', 'RSA private key']], 'EC ': [['ecdsa', 'identity', 'EC private key']], 'DSA ': [['dsa', 'identity', 'DSA private key']] }[m[1]] || [])]],
  [new RegExp('-----BEGIN PGP PRIVATE KEY BLOC[K]-----' + BODY, 'g'), () => [['private-key-file', 'confidentiality', 'a PGP private key block'], ['pgp', 'identity', 'PGP key']]],
  [new RegExp('-----BEGIN PGP (?:PUBLIC KEY BLOCK|SIGNATURE|MESSAGE)-----' + BODY, 'g'), () => [['pgp', 'identity', 'PGP block']]],
  [new RegExp('-----BEGIN CERTIFICAT[E]-----' + BODY, 'g'), () => [['x509-classic', 'identity', 'a certificate']]],
  // an SSH key line (a web page or an XML document shows one as an example, it does not hold one)
  [/(?<![\w-])(ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|ssh-dss)\s+AAAA[0-9A-Za-z+/]{8}/gm, (m, t, i, p) => (/\.(?:html?|xml|svg)$/i.test(p) ? [] : [[{ 'ssh-rsa': 'ssh-rsa', 'ssh-ed25519': 'ssh-ed25519', 'ssh-dss': 'dsa' }[m[1]] || 'ssh-ecdsa', 'identity', 'SSH key ' + m[1]]])],
  // integrity of what is loaded
  [/\bintegrity\s*=\s*["'](sha256|sha384|sha512)-/gi, (m) => [['sri-' + m[1].toLowerCase(), 'integrity', 'subresource integrity ' + m[1].toLowerCase()]]],
  [/"integrity"\s*:\s*"(sha512|sha384|sha256|sha1)-/g, (m) => [[m[1] === 'sha1' ? 'sha1' : 'sri-' + m[1], 'integrity', 'lockfile integrity ' + m[1]]]],
  // TLS configuration
  [new RegExp(`\\b(?:ecdhCurve|ssl_ecdh_curve|groups|Groups|curves)[ \\t]*[:=]?[ \\t]*${Q}?([\\w:-]+)`, 'g'), (m) => (/MLKEM|Kyber/i.test(m[1]) ? [['tls-pq-hybrid', 'confidentiality', 'TLS groups ' + m[1].slice(0, 40)]] : /X25519|P-?256|prime256v1|secp|ffdhe/i.test(m[1]) ? [['tls-classic', 'confidentiality', 'TLS groups ' + m[1].slice(0, 40)]] : [])],
  // CI actions pinned by a git commit id: the pin is a SHA-1
  [/\buses:\s*[\w.-]+\/[\w./-]+@([0-9a-f]{40})\b/g, () => [['git-sha1', 'integrity', 'action pinned by commit id']]],
];

/** every rule, each held to the place it may speak; a key block with a body is read inside strings too */
export const RULES = ALL.map(([re, fn]) => [re, re.source.startsWith('-----BEGIN') ? fn : words(fn)]);

export default Object.freeze({ NAME, applies, RULES });
