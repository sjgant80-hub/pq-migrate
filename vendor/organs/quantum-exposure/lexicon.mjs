// lexicon.mjs — the names every rule reads with: hash, MAC, cipher and curve names, and the small helpers that find what
// sits around a match. No rule lives here; the rules are in src/rules-*.mjs, and src/reader.mjs runs them.
//
// Tables are written as plain words and split when the module loads, so this file reads as data to a scanner (including
// this one): it names algorithms, it never uses one.

/** table(spec) → a frozen map from each word to its fields: "name:field:field name2:field …" */
export function table(spec) {
  const out = {};
  for (const word of String(spec).split(/\s+/)) {
    if (!word) continue;
    const [key, ...rest] = word.split(':');
    out[key] = rest.length === 1 ? rest[0] : rest;
  }
  return Object.freeze(out);
}

export const Q = `['"\`]`;
export const HASHES = table('sha1:sha1 sha-1:sha1 md5:md5 sha256:sha-256 sha-256:sha-256 sha384:sha-384 sha-384:sha-384 sha512:sha-512 sha-512:sha-512 sha3-256:sha3 sha3-384:sha3 sha3-512:sha3 sha3_256:sha3 sha3_384:sha3 sha3_512:sha3 blake2b512:blake2 blake2s256:blake2 blake2b:blake2 blake2s:blake2 blake3:blake3');
export const HMACS = table('sha1:hmac-sha1 sha-1:hmac-sha1 md5:hmac-md5 sha256:hmac-sha256 sha-256:hmac-sha256 sha384:hmac-sha384 sha-384:hmac-sha384 sha512:hmac-sha512 sha-512:hmac-sha512');
/** aesOf(bits) → the AES primitive for a key size given as text ('128' | '192' | '256'), else aes-unknown */
export const aesOf = (bits) => (bits === '128' ? 'aes-128' : bits === '192' ? 'aes-192' : bits === '256' ? 'aes-256' : 'aes-unknown');
/** cipherOf(name) → the primitive an OpenSSL-style cipher name stands for, or 'unknown' */
export const cipherOf = (name) => {
  const n = String(name).toLowerCase(), aes = /^aes-?(128|192|256)/.exec(n);
  if (aes) return aesOf(aes[1]);
  if (n.startsWith('aes')) return 'aes-unknown';
  if (n.startsWith('chacha20')) return 'chacha20-poly1305';
  if (n.startsWith('des-ede3') || n === 'des3' || n.startsWith('3des')) return '3des';
  if (n.startsWith('des')) return 'des';
  if (n.startsWith('rc4')) return 'rc4';
  return 'unknown';
};
export const KEYGEN = table('rsa:rsa:identity rsa-pss:rsa-pss:identity dsa:dsa:identity ec:ecdsa:identity ed25519:ed25519:identity ed448:ed448:identity x25519:x25519:confidentiality x448:x448:confidentiality dh:dh:confidentiality');
export const SUBTLE = table('rsassa-pkcs1-v1_5:rsa-pkcs1:identity rsa-pss:rsa-pss:identity rsa-oaep:rsa-oaep:confidentiality ecdsa:ecdsa:identity ecdh:ecdh:confidentiality ed25519:ed25519:identity x25519:x25519:confidentiality ed448:ed448:identity x448:x448:confidentiality');
export const CURVES = table('p-256:p-256 p256:p-256 prime256v1:p-256 secp256r1:p-256 nistp256:p-256 p-384:p-384 p384:p-384 secp384r1:p-384 nistp384:p-384 p-521:p-521 p521:p-521 secp521r1:p-521 nistp521:p-521 secp256k1:secp256k1 ed25519:ed25519 curve25519:x25519 x25519:x25519 ed448:ed448 x448:x448 bls12-381:bls12-381 bls12_381:bls12-381');
export const JWT = table('rs:jwt-rs es:jwt-es ps:jwt-ps hs:jwt-hs');
/** around(t, i) → the object literal a match sits in: from the last "{" before it to the first "}" after it (≤ 400 chars) */
export const around = (t, i) => { const a = t.lastIndexOf('{', i), b = t.indexOf('}', i); return a !== -1 && b !== -1 && b - a <= 400 ? t.slice(a, b + 1) : ''; };
/** nearest(re, t, i) → the match of re nearest position i, within 300 characters either side (the earlier on a tie) */
export const nearest = (re, t, i) => { const from = Math.max(0, i - 300), w = t.slice(from, i + 300), g = new RegExp(re.source, 'g'); let best = null, m; while ((m = g.exec(w)) !== null) { const d = Math.abs(from + m.index - i); if (!best || d < best.d) best = { m, d }; } return best ? best.m : null; };
/** imp(pkg) → a regex for a JS import or require of a package, in its many spellings (pkg is a regex source) */
export const imp = (pkg) => new RegExp(`(?:\\bfrom\\s*|\\brequire\\(\\s*|\\bimport\\(\\s*|\\bimport\\s+)${Q}${pkg}${Q}`, 'gi');

// Where the strings are, in code whose comments are already blanked: '…' and "…" end at their quote or the line's end;
// `…` runs on, except its ${…} parts, which are code; Python's ''' and """ run on to their close. A use spelled out
// inside a string (a changelog note, a log line, help text, a README held in code) is words, not a use.
let lastText = null, lastSpans = [];
/** spans(t) → [[open, close], ...]: the position of each string's opening quote and of the character after it ends */
export function spans(t) {
  if (t === lastText) return lastSpans;
  const out = [], n = t.length;
  let i = 0;
  // each loop runs while there is a character at i (t[i] is undefined past the end)
  // code from i: to the end of the text, or (nested, inside a template's ${) until the } that closes it
  const run = (nested) => {
    let depth = 1;
    while (t[i] !== undefined) {
      const c = t[i];
      if (nested && (c === '{' || c === '}')) { depth += c === '{' ? 1 : -1; i++; if (depth === 0) return; continue; }
      // a Rust lifetime (&'a, &'static, <'a>, <'a, 'b>) is not a quote
      if (c === "'" && /[&<]|,\s?$/.test(t.slice(Math.max(0, i - 2), i)) && /^'[A-Za-z_]\w*(?![\w'])/.test(t.slice(i, i + 40))) { i++; continue; }
      if (c === "'" || c === '"') {
        const open = i, triple = t.startsWith(c + c + c, i), close = triple ? c + c + c : c;
        i += close.length;
        while (t[i] !== undefined && !(t.startsWith(close, i)) && (triple || t[i] !== '\n')) i += t[i] === '\\' ? 2 : 1;
        i = Math.min(n, i + (t.startsWith(close, i) ? close.length : 0));
        out.push([open, i]); continue;
      }
      if (c === '`') {
        let open = i; i++;
        while (t[i] !== undefined && t[i] !== '`') {
          if (t[i] === '\\') { i += 2; continue; }
          if (t[i] === '$' && t[i + 1] === '{') { out.push([open, i]); i += 2; run(true); open = i - 1; continue; }
          i++;
        }
        i = Math.min(n, i + 1); out.push([open, i]); continue;
      }
      i++;
    }
  };
  run(false);
  lastText = t; lastSpans = out;
  return out;
}
/** spanAt(t, i) → the [open, close] of the string literal position i lies inside (after its opening quote), or null */
export function spanAt(t, i) {
  const s = spans(t);
  let lo = 0, hi = s.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1, [a, b] = s[mid];
    if (i <= a) hi = mid - 1; else if (i >= b) lo = mid + 1; else return s[mid];
  }
  return null;
}
/** inString(t, i) → true when position i lies inside a string literal, after its opening quote */
export const inString = (t, i) => spanAt(t, i) !== null;

export default Object.freeze({ table, Q, HASHES, HMACS, aesOf, cipherOf, KEYGEN, SUBTLE, CURVES, JWT, around, nearest, imp, spans, spanAt, inString });
