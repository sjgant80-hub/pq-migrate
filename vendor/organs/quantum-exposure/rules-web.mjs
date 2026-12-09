// rules-web.mjs — JavaScript and TypeScript beyond the first rules: Node, the browser, Deno and Bun, and the libraries
// they sign, hash and encrypt with. The first rules (rules-base.mjs) read an algorithm written into the call itself; these
// read the rest of how real code is written: a name held in a constant, an object map or a config key and passed in
// later; every algorithm of a list; a destructured or aliased import; the default a library call relies on; a TLS, SSH,
// JOSE or WebAuthn configuration; a key or certificate file read from disk; a command run from code; and a package.json
// that depends on a single-purpose package.
//   { NAME, applies(kind, path), RULES: [[regex (global), fn(match, text, index, path) → [[primitive, axis, via], ...]], ...] }
// A name in a string counts only where the file gives it a crypto context: it sits in an algorithm-taking position of a
// crypto call, or the call it feeds is bound to a crypto package by an import or require in the same file. In an HTML
// page the rules read only what sits inside a <script> block (and the src of a script tag). Pure and total: tables are
// words split when the module loads, and every regex source is written so that this file, read by the scanner, shows
// nothing.
import { Q, HASHES, HMACS, aesOf, cipherOf, KEYGEN, SUBTLE, CURVES, table, around } from './lexicon.mjs';

export const NAME = 'web';

/** applies(kind, path) → JS and TS sources (and Vue and Svelte components), HTML pages, and package.json manifests; never
 *  a TypeScript declaration file (.d.ts), which declares and never runs */
export function applies(kind, path) {
  return /^(?:html .*|js (?!.*\.d\.[cm]?ts$).*\.(?:[cm]?[jt]sx?|vue|svelte)|json (?:.*[\\/])?package\.json)$/is.test(String(kind) + ' ' + String(path));
}

// ── reading helpers ──────────────────────────────────────────────────────────────────────────────────────────────────
/** get(o, k) → o's own value at k, never one inherited (a literal named "constructor" is not a table entry) */
export const get = (o, k) => (Object.hasOwn(o, k) ? o[k] : undefined);
export const low = (v) => String(v).toLowerCase();
/** esc(s) → s as a regex source that matches it literally */
export const esc = (s) => String(s).replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
/** lits(s) → the text of each string literal written in s, and its two-to-four-digit numbers */
export const lits = (s) => [...String(s).matchAll(/(['"`])((?:(?!\1)[^\n\\]|\\.){0,300})\1|(?<![\w$.])(\d{2,4})(?![\w.])/g)].map((m) => m[2] ?? m[3]);

/** args(t, j, line) → { parts, end }: the comma-separated pieces of the code from j up to the bracket that closes it
 *  (a call's arguments), and where that bracket is (-1 when none closes within 2,000 characters); with line set, an
 *  expression: it also ends at a semicolon or a line end outside brackets */
export function args(t, j, line) {
  const out = [], s = String(t).slice(j, j + 2000);
  let depth = 0, q = '', cur = '', end = -1;
  for (let k = 0; k < s.length; k++) {
    const c = s[k];
    if (q) { if (c === q) q = ''; }
    else if ('\'"`'.includes(c)) q = c;
    else if ('([{'.includes(c)) depth++;
    else if (')]}'.includes(c)) { if (!depth) { end = j + k; break; } depth--; }
    else if (!depth && c === ',') { out.push(cur.trim()); cur = ''; continue; }
    else if (!depth && line && ';\n'.includes(c)) break;
    cur += c;
  }
  out.push(cur.trim());
  return { parts: out, end };
}
export const parts = (t, j, line) => args(t, j, line).parts;

/** declared(t, i, m) → whether a match that ends at an opening bracket names a function or method being declared, not
 *  called: a parameter carries a type annotation, or a body follows the parameters (after a return type, if any) */
export function declared(t, i, m) {
  if (!/\(\s*$/.test(m[0])) return false;
  const a = args(t, i + m[0].length);
  return a.parts.some((p) => /^(?:\.\.\.)?[\w$]+\??\s*:(?!:)/.test(p)) || /^\s*(?::[^;{}()=\n]{1,200})?\s*\{/.test(a.end === -1 ? '' : t.slice(a.end + 1, a.end + 240));
}

// ── what a file shows, worked out once ───────────────────────────────────────────────────────────────────────────────
/** MEMO holds the facts of the last text read. Every rule of one scan reads the same text, so each fact (its imports and
 *  bindings, its contexts, what a name is bound to) is worked out once per file, not once per match: a 2 MB file of
 *  ordinary calls stays fast. A different text starts afresh. */
export const MEMO = { t: null, f: null, path: '' };
/** once(t, key, make) → make(), worked out once for this text */
export function once(t, key, make) {
  if (MEMO.t !== t) MEMO.f = new Map();
  MEMO.t = t;   // the newest copy: a text equal to the last one is then compared by reference, not character by character
  if (!MEMO.f.has(key)) MEMO.f.set(key, make());
  return MEMO.f.get(key);
}
/** has(t, re) → whether re (a regex without the g flag) matches this text where the text is code, worked out once */
export const has = (t, re) => once(t, 'has ' + page(MEMO.path) + ' ' + re.source, () => [...t.matchAll(new RegExp(re.source, re.flags + 'g'))].some((m) => live(t, m.index)));

/** bound(t, name) → the expressions this file binds name to: a declaration, an assignment, a property, a default */
export function bound(t, name) {
  return once(t, 'bound ' + name, () => [...t.matchAll(new RegExp(`(?<![\\w$])${esc(name)}\\s*\\??\\s*(?::(?!:)|=(?![=>]))\\s*`, 'g'))].slice(0, 24).map((m) => parts(t, m.index + m[0].length, true)[0]));
}

/** valuesOf(t, e, depth) → the strings (and sizes) an expression holds: those written in it, or else those its last
 *  name is bound to in this file (for X[k] or X.get(k), every value of the map X), followed at most two names deep */
export function valuesOf(t, e, depth = 0) {
  const s = String(e).trim(), own = lits(s);
  if (own.length) return own;
  const id = /([A-Za-z_$][\w$]*)\s*(?:\[[^\]]*\]|\.get\([^)]*\))?\s*(?:!|\bas\s+[\w$.]+)?$/.exec(s);
  return id && depth < 2 ? once(t, 'values ' + depth + ' ' + id[1], () => [...new Set(bound(t, id[1]).flatMap((v) => valuesOf(t, v, depth + 1)))]) : [];
}
// a function's head: its name (or the name it is assigned to) and its parameters, then its body or arrow
export const HEAD = /\b(?!(?:function|if|for|while|switch|catch|return|with)\b)([\w$]+)\s*(?:=\s*(?:async\s*)?(?:function\s*\*?\s*)?)?\(([^()]{0,300})\)\s*(?::[^{=;]{1,100})?\s*(?:=>|\{)/g;
/** passed(t, i, e) → when e names a parameter of the function the code at i sits in (a wrapper), the values the calls
 *  of that function in this file pass for it */
export function passed(t, i, e) {
  const name = /^[A-Za-z_$][\w$]*$/.exec(String(e).trim())?.[0];
  const head = name ? [...t.slice(Math.max(0, i - 3000), i).matchAll(HEAD)].reverse().map((h) => [h[1], h[2].split(',').map((p) => /^\s*(?:\.\.\.)?([\w$]+)/.exec(p)?.[1]).indexOf(name)]).find(([, k]) => k !== -1) : null;
  if (!head) return [];
  const [fn, k] = head;
  return once(t, 'passed ' + fn + ' ' + k, () => [...t.matchAll(new RegExp(`(?<![\\w$])${esc(fn)}\\s*\\(`, 'g'))].flatMap((c) => valuesOf(t, parts(t, c.index + c[0].length)[k] ?? '', 1)));
}
/** expand(t, v) → a template string with each ${…} replaced by the first value it is bound to, or "?" */
export const expand = (t, v) => String(v).replace(/\$\{([^}]{1,80})\}/g, (x, e) => valuesOf(t, e)[0] ?? '?');

/** pkgOf(spec) → a module specifier as a package path: lower case, without a registry or CDN host, a version or the
 *  extension of a file inside the package */
export function pkgOf(spec) {
  const p = low(spec).replace(/^(?:npm|jsr|node):/, '').replace(/^https?:\/\/[^/]+\/(?:ajax\/libs\/|npm\/|npm:|x\/|gh\/)?/, '').replace(/@v?\d[\w.-]*/g, '');
  const r = rootOf(p);
  return r + p.slice(r.length).replace(/(?:\.min)?\.[cm]?[jt]s$/, '');
}
/** rootOf(p) → the package a path belongs to: its scope and name */
export const rootOf = (p) => /^(?:@[^/]*\/)?[^/]*/.exec(p)[0];

// import { a, b as c } from 'p'  ·  const { a, b: c } = require('p')  ·  const { a } = x
export const LISTS = new RegExp(`\\bimport\\s*(?:type\\s+)?(?:[\\w$]+\\s*,\\s*)?\\{([^}]{0,800})\\}\\s*from\\s*${Q}([^'"\`\\n]{1,300})${Q}|\\b(?:const|let|var)\\s*\\{([^}]{0,800})\\}\\s*=\\s*(?:await\\s+)?(?:(?:require|import)\\(\\s*${Q}([^'"\`\\n]{1,300})${Q}\\s*\\)|([\\w$]+(?:\\.[\\w$]+)*)\\s*(?:[;\\n]|$))`, 'g');
export const entries = (list) => String(list).split(',').map((s) => /^\s*(?:type\s+)?([\w$]+)(?:\s*(?:\bas\b|:)\s*([\w$]+))?/.exec(s)).filter(Boolean).map((x) => [x[1], x[2] ?? x[1]]);
// the browser globals a script tag leaves behind, and the package each belongs to
export const GLOBALS = table('nacl:tweetnacl CryptoJS:crypto-js forge:node-forge openpgp:openpgp sodium:libsodium-wrappers sjcl:sjcl KJUR:jsrsasign KEYUTIL:jsrsasign asmCrypto:asmcrypto.js aesjs:aes-js elliptic:elliptic bitcoin:bitcoinjs-lib');

// import X from 'p'  ·  import * as X from 'p'  ·  const X = require('p')  ·  const X = require('p').member
export const WHOLE = new RegExp(`\\bimport\\s+(?:type\\s+)?(?:\\*\\s*as\\s+)?([\\w$]+)\\s*(?:,[^;\\n]{0,800}?)?\\s*from\\s*${Q}([^'"\`\\n]{1,300})${Q}|\\b(?:const|let|var|import)\\s+([\\w$]+)\\s*=\\s*(?:await\\s+)?(?:require|import)\\(\\s*${Q}([^'"\`\\n]{1,300})${Q}\\s*\\)(?:\\.([\\w$]+))?`, 'g');
export const glob = (local) => (Object.hasOwn(GLOBALS, local) ? { pkg: GLOBALS[local], name: '*' } : null);
/** bindings(t) → every name this file binds by an import or a require, to { pkg, name } (name is what was imported: "*"
 *  for the module itself, or a member path); a name destructured from a bound name follows it, two steps deep */
export function bindings(t) {
  return once(t, 'bindings ' + page(MEMO.path), () => {
    const map = new Map(), later = [], put = (local, v) => { if (!map.has(local)) map.set(local, v); };
    for (const m of t.matchAll(WHOLE)) if (live(t, m.index)) put(m[1] ?? m[3], { pkg: pkgOf(m[2] ?? m[4]), name: m[5] ?? '*' });
    for (const m of [...t.matchAll(LISTS)].filter((x) => live(t, x.index))) {
      for (const [name, local] of entries(m[1] ?? m[3])) {
        if (m[5] === undefined) put(local, { pkg: pkgOf(m[2] ?? m[4]), name });
        else later.push([local, m[5].split('.'), name]);
      }
    }
    for (const step of [later, later]) {
      for (const [local, path, name] of step) {
        const up = map.get(path[0]) ?? glob(path[0]);
        if (up) put(local, { pkg: up.pkg, name: [up.name, ...path.slice(1), name].filter((x) => x !== '*').join('.') });
      }
    }
    return map;
  });
}
/** bindOf(t, local) → { pkg, name } when this file binds local, or local is a library's browser global that the file
 *  does not declare itself (a local const nacl is a crystal of rock salt, not tweetnacl); else null */
export const bindOf = (t, local) => bindings(t).get(local) ?? (declares(t, local) ? null : glob(local));
/** declares(t, local) → this file declares the name itself: const, let, var, function, class, or a parameter */
export const declares = (t, local) => once(t, 'declares ' + local, () => new RegExp(`\\b(?:const|let|var|function|class)\\s+${esc(local)}\\b|\\(\\s*${esc(local)}\\s*[,):]`).test(t));
/** from(t, local, re) → whether local is bound to a package whose path matches re */
export const from = (t, local, re) => re.test(bindOf(t, local)?.pkg ?? '');
/** imports(t, re) → whether this file imports, requires or loads by a script tag a package whose path matches re */
export const imports = (t, re) => once(t, 'specs ' + page(MEMO.path), () => [...t.matchAll(new RegExp(SPEC.source, 'g'))].filter((m) => live(t, m.index)).map((m) => pkgOf(m[1]))).some((p) => re.test(p));
export const SPEC = new RegExp(`(?:\\bfrom\\s*|\\brequire\\(\\s*|\\bimport\\(\\s*|\\bimport\\s+|<script\\b[^>]{0,300}?\\bsrc\\s*=\\s*)${Q}([^'"\`\\n]{1,300})${Q}`, 'g');

/** strings(t, a, b, m) → marks in m (a byte per character) the inside of every string literal between a and b: quoted
 *  strings end at their line, a template may cross lines and its ${…} parts are code, and a regular expression literal
 *  is stepped over (a quote in it opens nothing). Help text, a doc string or a UI label that quotes code is not a call.
 *  One pass, a character at a time: q is what the scan is inside ('' code, a quote, '/' a regex, '`' a template's text). */
export function strings(t, a, b, m) {
  const st = [];   // for each ${…} the scan is inside, how many braces deep its code is
  let q = '', esc = false, cls = false, prev = '(', from = a;
  for (let i = a; i !== b; i++) {
    const c = t[i];
    if (esc) esc = false;
    else if (q === '/') { if (c === '\\') esc = true; else if (c === '[') cls = true; else if (c === ']') cls = false; else if ((c === '/' && !cls) || c === '\n') q = ''; }
    else if (q === '`') {
      if (c === '\\') esc = true;
      else if (c === '`') { m.fill(1, from, i); q = ''; }
      else if (c === '$' && t[i + 1] === '{') { m.fill(1, from, i); st.push(0); q = ''; prev = '{'; esc = true; }
    } else if (q) { if (c === '\\') esc = true; else if (c === q || c === '\n') { m.fill(1, from, i); q = ''; } }
    else if ('\'"`'.includes(c)) { q = c; from = i + 1; prev = c; }
    else if (c === '/' && '(,=:[!&|?{};+-*%<>~^'.includes(prev)) { q = c; cls = false; prev = c; }
    else if (c === '{' && st.length) st[st.length - 1]++;
    else if (c === '}' && st[st.length - 1] === 0) { st.pop(); q = '`'; from = i + 1; }
    else if (c === '}' && st.length) st[st.length - 1]--;
    else if (!/\s/.test(c)) prev = c;
  }
  if (q && q !== '/') m.fill(1, from, b);   // a string or a template never closed runs to the end
  return m;
}
/** SCRIPT: a script block of a page or a component, to its end tag or the end of the file */
export const SCRIPT = /<script\b([^>]{0,500})>[^]*?(?:<\/script\s*>|$)/gi;
/** mask(t, path) → a byte per character, 1 where the text is not code: inside a string literal, and in an HTML page or a
 *  Vue or Svelte component everywhere outside its script blocks (and in a block that holds data or a template) */
export function mask(t, path) {
  const pg = page(path);
  return once(t, 'mask ' + pg, () => {
    const m = new Uint8Array(t.length);
    if (!pg) return strings(t, 0, t.length, m);
    m.fill(1);
    for (const s of t.matchAll(SCRIPT)) {
      const data = /\btype\s*=/i.test(s[1]) && !/\btype\s*=\s*["']?[\w/+-]*?(?:module|javascript|ecmascript|babel|jsx|tsx|typescript)/i.test(s[1]);
      if (!data) strings(t, s.index, s.index + s[0].length, m.fill(0, s.index, s.index + s[0].length));
    }
    return m;
  });
}
/** page(path) → whether a path is an HTML page or a Vue or Svelte component, whose code is its script blocks */
export const page = (path) => /\.(?:html?|vue|svelte)$/i.test(path);
/** code(t, i, path) → whether index i is code: not in a string, not outside a page's scripts, never in a JSON file */
export const code = (t, i, path) => !/\.json$/i.test(path) && !mask(t, path)[i];
/** live(t, i) → whether index i is code in the file the rules are reading now (MEMO.path, set as each rule runs): an
 *  import quoted in a doc string or a template binds nothing */
export const live = (t, i) => !mask(t, MEMO.path)[i];

// ── names ────────────────────────────────────────────────────────────────────────────────────────────────────────────
export const HASHX = Object.freeze({ ...HASHES, ...table('sha3:sha3 sha-3:sha3 sha3-224:sha3 sha3_224:sha3 shake128:sha3 shake256:sha3 keccak:sha3 keccak256:sha3 keccak-256:sha3 keccak_256:sha3 keccak-384:sha3 keccak-512:sha3 keccak512:sha3 sha512-256:sha-512 sha512_256:sha-512 blake2b256:blake2 blake2b-256:blake2 blake2b-384:blake2 blake2b-512:blake2 blake2s-256:blake2') });
export const hashOf = (v) => get(HASHX, low(v));
export const cipher = (v) => { const n = low(v).replace(/^id-/, ''); return /^des-ede(?!3)/.test(n) ? '3des' : cipherOf(n); };
/** keyTypes(t) → the kinds of key this file makes or loads: Node key types (ML-DSA and SLH-DSA by family), padding and
 *  encoding hints, JWK types */
export const keyTypes = (t) => once(t, 'keys', () => new Set([...t.matchAll(/\bgenerateKeyPai[r](?:Sync)?\(\s*['"`](rsa-pss|rsa|ec|ed25519|ed448|dsa|x25519|x448|dh|ml-dsa-\d+|slh-dsa-[\w-]+)['"`]|\b(RSA_PKCS1_PSS)_PADDIN[G]\b|\b(dsaEncodin)[g]\b|\bkty['"]?\s*:\s*['"`](RSA|EC)['"`]|\bcrv['"]?\s*:\s*['"`](Ed25519|Ed448|X25519|X448)['"`]/g)].map((m) => low(m[1] ?? m[4] ?? m[5] ?? (m[2] ? 'rsa-pss' : 'ec')).replace(/^(ml-dsa|slh-dsa)-.+$/, '$1'))));
export const SIGNER = table('rsa:rsa rsa-pss:rsa-pss ec:ecdsa dsa:dsa');
/** fromKeys(t, names) → the primitives the file's keys stand for, of those named in the table given */
export const fromKeys = (t, names) => [...keyTypes(t)].filter((k) => Object.hasOwn(names, k)).map((k) => [names[k]]);
export const signer = (v, t) => (/rsa/i.test(v) ? [['rsa']] : /ecdsa/i.test(v) ? [['ecdsa']] : /dsa/i.test(v) ? [['dsa']] : /^(?:sha|md5|ripemd|sm3)/i.test(v) ? fromKeys(t, SIGNER) : []);
export const keygen = (v) => { const k = low(v), pq = /^(ml-kem|ml-dsa|slh-dsa)/.exec(k), g = get(KEYGEN, k); return pq ? [[pq[1], pq[1] === 'ml-kem' ? 'confidentiality' : 'identity']] : g ? [g] : []; };
export const one = (p) => (p ? [[p]] : []);

// Node's crypto calls that take an algorithm name first: [axis, name → [[primitive, axis?]]]
export const NODE = {
  createhash: ['integrity', (v) => one(hashOf(v))],
  createhmac: ['integrity', (v) => one(get(HMACS, low(v)))],
  createcipher: ['confidentiality', (v) => one(cipher(v) === 'unknown' ? null : cipher(v))],
  createsign: ['identity', signer],
  createverify: ['identity', signer],
  createecdh: ['confidentiality', (v) => one(/^p-/.test(get(CURVES, low(v))) ? get(CURVES, low(v)) : null)],
  generatekeypair: ['identity', keygen],
};
/** node(api, t, arg) → what a Node crypto call uses: the names its first argument holds, else the names this file writes
 *  for that call, else unknown */
export function node(api, t, arg, i) {
  const [axis, map] = NODE[low(api).replace(/sync$|iv$/, '').replace(/^createde/, 'create')];
  const held = [...valuesOf(t, arg), ...passed(t, i, arg)].flatMap((v) => (/\$\{/.test(v) ? [expand(t, v), v.replace(/\$\{[^}]*\}/g, '?')] : [v])), names = held.length ? held : once(t, 'lits', () => lits(t)).filter((v) => map(v, t).length);
  const found = names.flatMap((v) => map(v, t).map(([p, a]) => [p, a ?? axis, api + ' ' + low(v)]));
  return found.length ? found : [['unknown', axis, api + ' (algorithm not shown)']];
}

/** jose(alg) → what a JOSE algorithm name (RFC 7518, with ES256K, Ed25519, Ed448 and ML-DSA) stands for */
export function jose(alg) {
  const a = String(alg).toUpperCase(), size = /(?:^|\+)A(128|192|256)(?:GCMKW|GCM|KW|CBC)/.exec(a);
  return [...JOSE.filter(([re]) => re.test(a)).map(([, p, axis]) => [p, axis]), ...(size ? [[aesOf(size[1]), 'confidentiality']] : [])].map(([p, axis]) => [p, axis, 'JOSE ' + a]);
}
export const JOSE = [
  [/^HS(?:256|384|512)$/, 'jwt-hs', 'identity'], [/^RS(?:256|384|512)$/, 'jwt-rs', 'identity'], [/^PS(?:256|384|512)$/, 'jwt-ps', 'identity'],
  [/^ES(?:256|384|512|256K)$/, 'jwt-es', 'identity'], [/^ES256K$/, 'secp256k1', 'identity'], [/^(?:EDDSA|ED25519|ED448)$/, 'jwt-eddsa', 'identity'], [/^ED448$/, 'ed448', 'identity'],
  [/^RSA1_5$/, 'rsa-pkcs1', 'confidentiality'], [/^RSA-OAEP(?:-256|-384|-512)?$/, 'rsa-oaep', 'confidentiality'], [/^ECDH-ES/, 'ecdh', 'confidentiality'],
  [/^PBES2-HS/, 'pbkdf2-sha256', 'confidentiality'], [/^ML-DSA-(?:44|65|87)$/, 'ml-dsa', 'identity'], [/^A(?:128|192|256)CBC-HS256$/, 'hmac-sha256', 'integrity'],
  [/^A(?:128|192|256)CBC-HS(?:384|512)$/, 'hmac-sha512', 'integrity'],
];
// a file that works with JOSE: it imports a JWT or JOSE library, or calls a JOSE API
export const JOSECTX = new RegExp(`(?:\\bfrom\\s*|\\brequire\\(\\s*|\\bimport\\(\\s*)${Q}[^'"\`\\n]*(?:jose|jwt|jws|jwk|jsonwebtoken|jsrsasign|paseto)|\\b(?:setProtectedHeader|jwtVerify|jwtDecrypt|compactVerify|compactDecrypt|importJWK|importPKCS8|importSPKI|createSigner|createVerifier)\\s*\\(`, 'i');

// a file that configures TLS: a TLS, HTTPS or HTTP/2 server, client, agent or context, in Node, Deno or Bun
export const TLSCTX = /\b(?:tls|https|http2)\.(?:connect|createServer|createSecureServer|createSecureContext|Agent|request|get|DEFAULT_\w+)\b|\bnew\s+(?:https\.)?Agent\(|\bDeno\.(?:listenTls|connectTls|startTls)\b|\bBun\.serve\(/;
// a file that reaches SubtleCrypto: crypto.subtle, a subtle.method call, or subtle destructured or assigned
export const SUBTLECTX = /\.subtle\b|\bsubtle\s*\.\s*[a-z]|[{,]\s*subtle\s*[,}]|\bsubtle\s*=(?!=)/;
// a name held in code (a constant or a member path), and the keys that sit beside the name of a WebCrypto algorithm
export const ID = '[A-Za-z_$][\\w$]*(?:\\.[\\w$]+)*';
export const SIBLING = '(?:length|hash|namedCurve|iv|counter|modulusLength|publicExponent|salt|iterations|public|saltLength|tagLength|additionalData|label)';
// node-forge in the file, and an elliptic curve object made with new
export const FORGECTX = /(?:\bfrom\s*|\brequire\(\s*|\bimport\(\s*)['"`]node-forg[e]|\bforge\./;
export const ECNEW = new RegExp(`\\bnew\\s+[\\w$.]+\\(\\s*${Q}(?:secp256k1|p192|p224|p256|p384|p521|curve25519)${Q}`);
// WebCrypto algorithm names, read where a method takes one
export const WEBALG = Object.freeze({ ...SUBTLE, ...table('aes-gcm:aes-unknown:confidentiality aes-cbc:aes-unknown:confidentiality aes-ctr:aes-unknown:confidentiality aes-kw:aes-unknown:confidentiality aes-ocb:aes-unknown:confidentiality chacha20-poly1305:chacha20-poly1305:confidentiality ml-kem-512:ml-kem:confidentiality ml-kem-768:ml-kem:confidentiality ml-kem-1024:ml-kem:confidentiality ml-dsa-44:ml-dsa:identity ml-dsa-65:ml-dsa:identity ml-dsa-87:ml-dsa:identity argon2id:argon2:identity argon2i:argon2:identity argon2d:argon2:identity') });
export const webAlg = (v) => get(WEBALG, low(v)) ?? (/^slh-dsa-/i.test(v) ? ['slh-dsa', 'identity'] : null);
// WebAuthn COSE algorithm ids
export const COSE = table('-7:p-256 -35:p-384 -36:p-521 -47:secp256k1 -8:ed25519 -257:rsa-pkcs1 -258:rsa-pkcs1 -259:rsa-pkcs1 -37:rsa-pss -38:rsa-pss -39:rsa-pss -48:ml-dsa -49:ml-dsa -50:ml-dsa');
// which arguments of a SubtleCrypto method are algorithms
export const SUBTLEPOS = table('sign:0 verify:0 encrypt:0 decrypt:0 deriveBits:0 generateKey:0 encapsulateKey:0 encapsulateBits:0 decapsulateKey:0 decapsulateBits:0 importKey:2 deriveKey:0:2 wrapKey:3 unwrapKey:3:4');
/** bitsOf(t, e) → the AES key size an expression shows, in bits as text: from bytes it is made of, a hex or text literal
 *  it parses, or a key size option, in it or in what it is bound to; else null */
export function bitsOf(t, e) {
  for (const s of [String(e), ...bound(t, /([\w$]+)\s*$/.exec(e)?.[1] ?? '\u0000')]) {
    const m = /(?:getBytesSync|randomBytes|random|alloc|allocUnsafe|Uint8Array|getRandomValues\(\s*new\s+Uint8Array)\(\s*(?<b>16|24|32)\s*\)|(?:Hex\.parse|hexToBytes|fromHex)\(\s*['"`](?<h>(?:[0-9a-fA-F]{16}){2,4})['"`]|Buffer\.from\(\s*['"`](?<x>(?:[0-9a-fA-F]{16}){2,4})['"`]\s*,\s*['"`]hex|Utf8\.parse\(\s*['"`](?<u>[^'"`\n]{16}|[^'"`\n]{24}|[^'"`\n]{32})['"`]|keySize\s*:\s*(?<k>128|192|256)\s*\/\s*32|pbkdf[2](?:Sync)?\([^;]{0,200}?,\s*(?<p>16|24|32)\s*,/.exec(s);
    const g = m?.groups, hex = g?.h ?? g?.x;
    if (m) return String(g.b ? g.b * 8 : hex ? hex.length * 4 : g.u ? g.u.length * 8 : g.k ?? g.p * 8);
  }
  return null;
}

// SSH algorithm names (ssh2 and its kin): kex, cipher, host key and MAC
export const SSH = [
  [/^curve25519-sha256/, 'x25519', 'confidentiality'], [/^ecdh-sha2-nistp(256|384|521)/, 'p-', 'confidentiality'], [/^diffie-hellman-/, 'dh', 'confidentiality'],
  [/^sntrup761x25519/, 'x25519', 'confidentiality'], [/^mlkem768x25519/, 'ml-kem', 'confidentiality'], [/^mlkem768x25519/, 'x25519', 'confidentiality'],
  [/^(?:sk-)?ssh-ed25519/, 'ssh-ed25519', 'identity'], [/^ssh-ed448/, 'ed448', 'identity'], [/^(?:ssh-rsa|rsa-sha2-)/, 'ssh-rsa', 'identity'],
  [/^ecdsa-sha2-nistp/, 'ssh-ecdsa', 'identity'], [/^ecdsa-sha2-nistp(256|384|521)/, 'p-', 'identity'], [/^ssh-dss/, 'dsa', 'identity'],
  [/^aes(128|192|256)-/, 'aes-', 'confidentiality'], [/^chacha20-poly1305@/, 'chacha20-poly1305', 'confidentiality'], [/^3des-cbc/, '3des', 'confidentiality'], [/^arcfour/, 'rc4', 'confidentiality'],
  [/^hmac-sha2-256/, 'hmac-sha256', 'integrity'], [/^hmac-sha2-512/, 'hmac-sha512', 'integrity'], [/^hmac-sha1/, 'hmac-sha1', 'integrity'], [/^hmac-md5/, 'hmac-md5', 'integrity'],
];
export const SSHKEY = table('rsa:ssh-rsa ed25519:ssh-ed25519 ecdsa:ssh-ecdsa dsa:dsa');
/** byName(names, n, via) → what a name stands for in a table of [regex, primitive (a size it captures is appended), axis] */
export const byName = (names, n, via) => names.map(([re, p, axis]) => [re.exec(n), p, axis]).filter(([m]) => m).map(([m, p, axis]) => [p + (m[1] ?? ''), axis, via + n]);
export const sshName = (n) => byName(SSH, n, 'SSH ');
// the SSH libraries whose algorithm names a file sets
export const SSHLIB = /^(?:ssh2|node-ssh|ssh2-sftp-client|ssh2-promise|simple-ssh|ssh2-streams)$/;
// XML signature and encryption algorithm URIs (xml-crypto, SAML): the fragment after the namespace
export const XMLSEC = [
  [/^#rsa-sha\d+$/, 'rsa-pkcs1', 'identity'], [/^#sha\d+-rsa-MGF1$|^#rsa-pss$/i, 'rsa-pss', 'identity'], [/^#ecdsa-sha\d+$/, 'ecdsa', 'identity'], [/^#dsa-sha\d+$/, 'dsa', 'identity'],
  [/^#hmac-sha1$/, 'hmac-sha1', 'integrity'], [/^#hmac-sha256$/, 'hmac-sha256', 'integrity'], [/^#hmac-sha384$/, 'hmac-sha384', 'integrity'], [/^#hmac-sha512$/, 'hmac-sha512', 'integrity'],
  [/^#sha1$/, 'sha1', 'integrity'], [/^#sha256$/, 'sha-256', 'integrity'], [/^#sha384$/, 'sha-384', 'integrity'], [/^#sha512$/, 'sha-512', 'integrity'], [/^#md5$/, 'md5', 'integrity'],
  [/^#rsa-oaep/, 'rsa-oaep', 'confidentiality'], [/^#rsa-1_5$/, 'rsa-pkcs1', 'confidentiality'], [/^#(?:kw-)?aes(128|192|256)(?:-cbc|-gcm)?$/, 'aes-', 'confidentiality'], [/^#(?:kw-)?tripledes(?:-cbc)?$/, '3des', 'confidentiality'],
];
// the XML signature and SAML libraries; a URI from the tables counts in a file that uses one, or set as an algorithm
export const XMLLIB = /saml|xml-crypto|xmldsig|xml-encryption|xadesjs|xmlsec/;
// HPKE suites (hpke-js): KEM, KDF and AEAD names → primitive
export const HPKE = [[/X25519|XWing/i, 'x25519'], [/X448/i, 'x448'], [/P256/i, 'p-256'], [/P384/i, 'p-384'], [/P521/i, 'p-521'], [/^HkdfSha/i, 'hkdf-sha256'], [/Aes128Gcm/i, 'aes-128'], [/Aes256Gcm/i, 'aes-256'], [/Chacha20Poly1305/i, 'chacha20-poly1305'], [/MlKem|XWing|Kyber/i, 'ml-kem']];
/** csp(s) → the hash sources a Content-Security-Policy names: an inline script or style pinned by its hash */
export const csp = (s) => [...new Set(String(s).match(/'sha(?:256|384|512)-/g) ?? [])].map((h) => ['sri-' + h.slice(1, 7), 'integrity', 'CSP hash source ' + h.slice(1, 7)]);

// curves and post-quantum schemes called as objects (@noble/curves and its kin): the name imported → what it is
export const NOBLE = [
  [/^(?:secp256k1|k256)$/, 'secp256k1'], [/^schnorr$/, 'secp256k1'], [/^(?:p256|secp256r1)$/, 'p-256'], [/^(?:p384|secp384r1)$/, 'p-384'], [/^(?:p521|secp521r1)$/, 'p-521'],
  [/^ed25519(?:ph|ctx)?$/, 'ed25519'], [/^x25519$/, 'x25519'], [/^ed448(?:ph)?$/, 'ed448'], [/^x448$/, 'x448'], [/^bls12_381$|^bls$/, 'bls12-381'],
  [/^ml_kem|^xwing$/i, 'ml-kem'], [/^(?:ml_kem768_x25519|xwing)$/i, 'x25519'], [/^ml_kem\d+_p256$/, 'p-256'], [/^ml_kem\d+_p384$/, 'p-384'], [/^ml_dsa/, 'ml-dsa'], [/^slh_dsa/, 'slh-dsa'],
];
export const KEX = new Set(['x25519', 'x448', 'ml-kem']);
/** curveCall(name, method) → what calling method on a curve or scheme object named name uses */
export function curveCall(name, method) {
  const ids = NOBLE.filter(([re]) => re.test(name)).map(([, p]) => p), agree = /^(?:getSharedSecret|ecdh|encapsulate|decapsulate)$/.test(method);
  return ids.map((p) => {
    const axis = KEX.has(p) || agree ? 'confidentiality' : 'identity';
    if (p === 'secp256k1' && name !== 'schnorr' && /^(?:sign|verify|signAsync|verifyAsync|recoverPublicKey|ecdsaSign|ecdsaVerify|getSharedSecret|ecdh)$/.test(method)) return [agree ? 'ecdh' : 'ecdsa', axis, name + ' ' + method];
    return [p, axis, name + ' ' + method];
  });
}

// crypto-js members: name → [primitive, axis]
export const CJS = table('MD5:md5:integrity SHA1:sha1:integrity SHA256:sha-256:integrity SHA384:sha-384:integrity SHA512:sha-512:integrity SHA3:sha3:integrity HmacMD5:hmac-md5:integrity HmacSHA1:hmac-sha1:integrity HmacSHA256:hmac-sha256:integrity HmacSHA384:hmac-sha384:integrity HmacSHA512:hmac-sha512:integrity AES:aes-unknown:confidentiality TripleDES:3des:confidentiality DES:des:confidentiality RC4:rc4:confidentiality RC4Drop:rc4:confidentiality Rabbit:unknown:confidentiality');

// packages that do one thing: importing one, or depending on it in package.json, is a use of that thing
export const SOLO = table([
  'bcrypt:bcrypt:identity bcryptjs:bcrypt:identity bcrypt-ts:bcrypt:identity @node-rs/bcrypt:bcrypt:identity bcrypt-nodejs:bcrypt:identity',
  'argon2:argon2:identity @node-rs/argon2:argon2:identity argon2-browser:argon2:identity argon2-wasm:argon2:identity argon2-wasm-esm:argon2:identity @phc/argon2:argon2:identity',
  'scrypt-js:scrypt:confidentiality scryptsy:scrypt:confidentiality scrypt:scrypt:confidentiality @noble/hashes/scrypt:scrypt:confidentiality',
  'ed25519:ed25519:identity @noble/ed25519:ed25519:identity @stablelib/ed25519:ed25519:identity ed25519-hd-key:ed25519:identity',
  'x25519:x25519:confidentiality @stablelib/x25519:x25519:confidentiality curve25519-js:x25519:confidentiality',
  'secp256k1:secp256k1:identity @noble/secp256k1:secp256k1:identity tiny-secp256k1:secp256k1:identity @bitcoinerlab/secp256k1:secp256k1:identity ecpair:secp256k1:identity eccrypto:secp256k1:confidentiality eciesjs:secp256k1:confidentiality',
  '@felix/bcrypt:bcrypt:identity @felix/argon2:argon2:identity node-rsa:rsa:identity jsencrypt:rsa-pkcs1:confidentiality openpgp:pgp:identity kbpgp:pgp:identity selfsigned:x509-classic:identity mkcert:x509-classic:identity',
  'md5:md5:integrity md5.js:md5:integrity blueimp-md5:md5:integrity js-md5:md5:integrity spark-md5:md5:integrity ts-md5:md5:integrity crypto-js/md5:md5:integrity',
  'sha1:sha1:integrity js-sha1:sha1:integrity crypto-js/sha1:sha1:integrity @noble/hashes/sha1:sha1:integrity',
  'js-sha256:sha-256:integrity fast-sha256:sha-256:integrity @stablelib/sha256:sha-256:integrity crypto-js/sha256:sha-256:integrity @noble/hashes/sha256:sha-256:integrity',
  'js-sha512:sha-512:integrity @stablelib/sha512:sha-512:integrity crypto-js/sha512:sha-512:integrity @noble/hashes/sha512:sha-512:integrity crypto-js/sha384:sha-384:integrity',
  'js-sha3:sha3:integrity keccak:sha3:integrity sha3:sha3:integrity crypto-js/sha3:sha3:integrity @noble/hashes/sha3:sha3:integrity',
  'blakejs:blake2:integrity blake2b:blake2:integrity blake2:blake2:integrity blake2b-wasm:blake2:integrity @stablelib/blake2b:blake2:integrity @noble/hashes/blake2b:blake2:integrity @noble/hashes/blake2s:blake2:integrity @noble/hashes/blake2:blake2:integrity',
  'blake3:blake3:integrity blake3-wasm:blake3:integrity @noble/hashes/blake3:blake3:integrity @noble/hashes/argon2:argon2:identity',
  'ursa:rsa:identity ursa-optional:rsa:identity keypair:rsa:identity node-gpg:pgp:identity gpg:pgp:identity jwks-rsa:jwt-rs:identity',
  'crypto-js/hmac-md5:hmac-md5:integrity crypto-js/hmac-sha1:hmac-sha1:integrity crypto-js/hmac-sha256:hmac-sha256:integrity crypto-js/hmac-sha384:hmac-sha384:integrity crypto-js/hmac-sha512:hmac-sha512:integrity cookie-signature:hmac-sha256:integrity',
  'crypto-js/aes:aes-unknown:confidentiality aes-js:aes-unknown:confidentiality @stablelib/aes:aes-unknown:confidentiality crypto-js/tripledes:3des:confidentiality crypto-js/rc4:rc4:confidentiality crypto-js/pbkdf2:pbkdf2-sha1:confidentiality',
  'chacha20-poly1305:chacha20-poly1305:confidentiality @stablelib/chacha20poly1305:chacha20-poly1305:confidentiality @stablelib/xchacha20poly1305:chacha20-poly1305:confidentiality tweetnacl-sealedbox-js:nacl-box:confidentiality tweetnacl-sealed-box:nacl-box:confidentiality',
  'simple-peer:dtls-webrtc:confidentiality simple-peer-light:dtls-webrtc:confidentiality peerjs:dtls-webrtc:confidentiality wrtc:dtls-webrtc:confidentiality @roamhq/wrtc:dtls-webrtc:confidentiality node-datachannel:dtls-webrtc:confidentiality werift:dtls-webrtc:confidentiality',
  'mlkem:ml-kem:confidentiality crystals-kyber:ml-kem:confidentiality crystals-kyber-js:ml-kem:confidentiality dilithium-crystals:ml-dsa:identity dilithium-crystals-js:ml-dsa:identity',
].join(' '));
// general libraries, and parts of them, whose import in code says which primitive the code signs or hashes with
export const CODE = table([
  'ethers:secp256k1:identity viem:secp256k1:identity viem/accounts:secp256k1:identity web3:secp256k1:identity web3-eth-accounts:secp256k1:identity bitcoinjs-lib:secp256k1:identity',
  'ethereum-cryptography/secp256k1:secp256k1:identity @ethersproject/wallet:secp256k1:identity @ethersproject/signing-key:secp256k1:identity ethereumjs-util:secp256k1:identity',
  '@ethereumjs/util:secp256k1:identity ethereumjs-wallet:secp256k1:identity @metamask/eth-sig-util:secp256k1:identity bitcoinjs-message:secp256k1:identity bip32:secp256k1:identity @scure/bip32:secp256k1:identity',
  '@solana/web3.js:ed25519:identity @solana/kit:ed25519:identity @solana/keys:ed25519:identity near-api-js:ed25519:identity @stellar/stellar-sdk:ed25519:identity stellar-sdk:ed25519:identity algosdk:ed25519:identity',
  'livekit-client:dtls-webrtc:confidentiality mediasoup-client:dtls-webrtc:confidentiality twilio-video:dtls-webrtc:confidentiality agora-rtc-sdk-ng:dtls-webrtc:confidentiality @daily-co/daily-js:dtls-webrtc:confidentiality',
  'etag:sha1:integrity web-push:p-256:identity ethereum-cryptography/keccak:sha3:integrity ethereum-cryptography/sha256:sha-256:integrity @noble/ciphers/chacha:chacha20-poly1305:confidentiality @noble/ciphers/salsa:xsalsa20-poly1305:confidentiality @noble/ciphers/aes:aes-unknown:confidentiality',
].join(' '));
// cloud KMS key specs and algorithms (AWS, Google Cloud): name → [primitive, axis]
export const KMS = [
  [/^RSAES_OAEP|^RSA_DECRYPT_OAEP/, 'rsa-oaep', 'confidentiality'], [/^RSASSA_PSS|^RSA_SIGN_PSS/, 'rsa-pss', 'identity'], [/^RSASSA_PKCS1|^RSA_SIGN_PKCS1/, 'rsa-pkcs1', 'identity'], [/^RSA_\d/, 'rsa', 'identity'],
  [/^ECDSA|^ECC_NIST|^EC_SIGN_P/, 'ecdsa', 'identity'], [/^ECDSA_SHA_256|P256(?!K)/, 'p-256', 'identity'], [/^ECDSA_SHA_384|P384/, 'p-384', 'identity'], [/^ECDSA_SHA_512|P521/, 'p-521', 'identity'],
  [/SECP256K1|P256K1/, 'secp256k1', 'identity'], [/ED25519/, 'ed25519', 'identity'], [/^SYMMETRIC_DEFAULT|^GOOGLE_SYMMETRIC|^AES_256/, 'aes-256', 'confidentiality'], [/^AES_128/, 'aes-128', 'confidentiality'],
  [/^HMAC_(?:SHA)?256/, 'hmac-sha256', 'integrity'], [/^HMAC_(?:SHA)?384/, 'hmac-sha384', 'integrity'], [/^HMAC_(?:SHA)?512/, 'hmac-sha512', 'integrity'], [/^HMAC_(?:SHA)?1$/, 'hmac-sha1', 'integrity'],
  [/ML_DSA/, 'ml-dsa', 'identity'], [/SLH_DSA/, 'slh-dsa', 'identity'],
];
// what @simplewebauthn/server accepts when the code does not say: EdDSA, ES256 and RS256
export const WEBAUTHN = ['ed25519', 'p-256', 'rsa-pkcs1'];
export const TOTP = ['otplib', '@otplib/core', '@otplib/preset-default', 'speakeasy', '@levminer/speakeasy', 'otpauth', 'totp-generator', 'notp', 'node-2fa'];
/** otp(t, via) → the MAC a one-time-password library computes: the algorithm the file configures, else its default SHA-1 */
export function otp(t, via) {
  const m = /\balgorithm\s*:\s*(?:[\w$.]*?\b|['"`])(sha-?1|sha-?256|sha-?512)\b|\bHashAlgorithms\.(SHA1|SHA256|SHA512)\b/i.exec(t);
  return [[get(HMACS, low(m?.[1] ?? m?.[2] ?? 'sha1').replace('-', '')), 'identity', via + ' (one-time passwords)']];
}

/** cmd(c) → what a command line run from code uses: openssl, ssh-keygen, gpg, the checksum tools, and git pins */
export const CMD = [
  [/\bopenssl\s+(?:req|x509|ca|pkcs12)\b/, 'x509-classic', 'identity'], [/\bopenssl\s+genrsa\b|-newkey\s+rsa\b|-algorithm\s+rsa\b/i, 'rsa', 'identity'],
  [/-algorithm\s+ed25519\b/i, 'ed25519', 'identity'], [/-algorithm\s+ed448\b/i, 'ed448', 'identity'], [/-algorithm\s+x25519\b/i, 'x25519', 'confidentiality'],
  [/-algorithm\s+ml-dsa/i, 'ml-dsa', 'identity'], [/-algorithm\s+ml-kem/i, 'ml-kem', 'confidentiality'], [/\bopenssl\s+ecparam\b|ec_paramgen_curve|-newkey\s+ec\b|-algorithm\s+ec\b/i, 'ecdsa', 'identity'],
  [/(?:-name\s+|ec_paramgen_curve:)(?:prime256v1|secp256r1|p-256)\b/i, 'p-256', 'identity'], [/(?:-name\s+|ec_paramgen_curve:)(?:secp384r1|p-384)\b/i, 'p-384', 'identity'],
  [/(?:-name\s+|ec_paramgen_curve:)(?:secp521r1|p-521)\b/i, 'p-521', 'identity'], [/(?:-name\s+|ec_paramgen_curve:)secp256k1\b/i, 'secp256k1', 'identity'],
  [/\bopenssl\s+dgst\b[^;&|]*?-sha1\b|\bsha1sum\b|\bshasum(?![^;&|]*-a\s*(?:256|384|512))/, 'sha1', 'integrity'], [/\bopenssl\s+dgst\b[^;&|]*?-md5\b|\bmd5sum\b/, 'md5', 'integrity'],
  [/\bopenssl\s+dgst\b[^;&|]*?-sha256\b|\bsha256sum\b|\bshasum\s+-a\s*256\b/, 'sha-256', 'integrity'], [/\bopenssl\s+dgst\b[^;&|]*?-sha384\b|\bsha384sum\b|\bshasum\s+-a\s*384\b/, 'sha-384', 'integrity'],
  [/\bopenssl\s+dgst\b[^;&|]*?-sha512\b|\bsha512sum\b|\bshasum\s+-a\s*512\b/, 'sha-512', 'integrity'], [/\bb2sum\b/, 'blake2', 'integrity'],
  [/\bopenssl\s+enc\b[^;&|]*?-pbkdf2\b/, 'pbkdf2-sha256', 'confidentiality'], [/\bopenssl\s+(?:rsautl|pkeyutl)\b[^;&|]*?-encrypt\b/, 'rsa', 'confidentiality'],
  [/\bssh-keygen\b[^;&|]*?-t\s*rsa\b/, 'ssh-rsa', 'identity'], [/\bssh-keygen\b[^;&|]*?-t\s*ed25519/, 'ssh-ed25519', 'identity'], [/\bssh-keygen\b[^;&|]*?-t\s*ecdsa/, 'ssh-ecdsa', 'identity'], [/\bssh-keygen\b[^;&|]*?-t\s*dsa\b/, 'dsa', 'identity'],
  [/\bgpg2?\b[^;&|]*?(?:--(?:detach-sign|clearsign|sign|verify|import|recv-keys|gen-key|full-gen(?:erate)?-key|quick-gen(?:erate)?-key)\b|\s-[a-z]*s\b)/, 'pgp', 'identity'],
  [/\bgpg2?\b[^;&|]*?(?:--(?:encrypt|decrypt)\b|\s-[a-z]*[ed]\b)/, 'pgp', 'confidentiality'], [/\bgit\s+(?:checkout|reset|fetch)\b[^;&|]*?\b[0-9a-f]{40}\b/, 'git-sha1', 'integrity'],
];
export function cmd(c) {
  const s = String(c), enc = /\bopenssl\s+enc\b[^;&|]*?\s-(aes-?\d+[\w-]*|des3|des-ede3[\w-]*|des[\w-]*|rc4[\w-]*|chacha20[\w-]*)/i.exec(s);
  return [...CMD.filter(([re]) => re.test(s)).map(([, p, axis]) => [p, axis, 'command line']), ...(enc ? [[cipher(enc[1]), 'confidentiality', 'openssl enc ' + low(enc[1])]] : [])];
}

/** files(t, a, as) → what reading the file an expression names uses: an SSH key by its name, a private key kept in the
 *  repository (a relative path, not one under home, an absolute path or the environment), a certificate; as is 'key' or
 *  'cert' when an option says which a .pem file holds */
export function files(t, a, as) {
  const p = [a, ...valuesOf(t, a)].join(' '), out = [], ssh = /\bid_(rsa|ed25519|ecdsa|dsa)(?:_sk)?\b|\bssh_host_(rsa|ed25519|ecdsa|dsa)_key\b/.exec(p);
  if (ssh) out.push([get(SSHKEY, ssh[1] ?? ssh[2]), 'identity', 'SSH key file']);
  const own = !/homedir|process\.env|Deno\.env|Bun\.env|^['"`]?[/~]|\$\{\s*(?:HOME|process)/.test(a), pem = /\.pem\b/i.test(p);
  if (own && !/pub(?:lic)?[\w.-]*\.(?:pem|key)\b/i.test(p) && (/\.(?:key|p12|pfx|p8)(?![\w.])|priv[\w.-]*\.pem|key[\w-]*\.pem/i.test(p) || (pem && as === 'key'))) out.push(['private-key-file', 'confidentiality', 'private key file read from the repository']);
  if (/\.(?:crt|cer|p12|pfx)(?![\w.])|(?:cert|chain|ca)[\w.-]*\.pem/i.test(p) || (pem && as === 'cert')) out.push(['x509-classic', 'identity', 'certificate file']);
  return out;
}

/** sizeHits / helpers for rule bodies */
export const aes = (bits, via) => [[aesOf(bits), 'confidentiality', via + (bits ? ' ' + bits : '')]];
export const HASHCALL = /^(?:create)?(?:hmac)?(md5|sha1|sha224|sha256|sha384|sha512|sha512_256|sha3(?:_\d{3})?|keccak(?:_?\d{3})?|shake(?:128|256)|blake2[bs]|blake3)$/i;

// ── the rules ────────────────────────────────────────────────────────────────────────────────────────────────────────
export const CODE_RULES = [
  // packages imported, required or loaded by a script tag: single-purpose ones, and libraries whose import names a primitive
  [SPEC, (m, t) => {
    const p = pkgOf(m[1]), s = get(SOLO, p) ?? get(SOLO, rootOf(p)) ?? get(CODE, p);
    if (s) return [[s[0], s[1], 'imports ' + p]];
    if (TOTP.includes(rootOf(p))) return otp(t, 'imports ' + p);
    if (p === 'object-hash') return [[hashOf(/\balgorithm\s*:\s*['"\u0060]([\w-]+)['"\u0060]/.exec(t)?.[1] ?? 'sha1') ?? 'unknown', 'integrity', 'imports object-hash']];
    return p === '@simplewebauthn/server' && !/supportedAlgorithmIDs/.test(t) ? WEBAUTHN.map((x) => [x, 'identity', 'WebAuthn default algorithms']) : [];
  }],

  // Node crypto: the algorithm held in a constant, a map, a config key or a template, read where the call takes it
  // only Node's crypto: called on crypto, on a name bound to it, on require('crypto') itself, or bound bare from it (a
  // Redis helper's createHash or a game's createSign is not)
  [/(?<!\bcipher\.)\b(create(?:Hash|Hmac|Sign|Verify|ECDH|(?:De)?[Cc]ipher(?:iv)?)|generateKeyPai[r](?:Sync)?)\(\s*/g, (m, t, i) => {
    const pre = t.slice(Math.max(0, i - 60), i), obj = /([\w$]+)\s*\.\s*$/.exec(pre)?.[1], b = bindOf(t, obj ?? m[1]);
    if (!(b ? b.pkg === 'crypto' : obj === 'crypto' || /\brequire\(\s*['"`](?:node:)?crypto['"`]\s*\)\s*\.\s*$/.test(pre))) return [];
    return node(m[1], t, parts(t, i + m[0].length)[0], i);
  }],
  // one-shot Node calls: hash, sign and verify (the key decides the scheme), diffieHellman, argon2
  [/(?:\b([\w$]+)\.|(?<![\w$.]))(hash|sign|verify|diffieHellman|argon2(?:Sync)?)\(\s*/g, (m, t, i) => {
    const b = bindOf(t, m[1] ?? m[2]);
    if (b ? b.pkg !== 'crypto' : m[1] !== 'crypto') return [];
    const a = parts(t, i + m[0].length), f = m[2];
    if (f === 'hash') return node('createHash', t, a[0], i).map(([p, axis, via]) => [p, axis, via.replace('createHash', 'crypto hash')]);
    if (/^argon2/.test(f)) return [['argon2', 'identity', 'crypto argon2']];
    if (f === 'diffieHellman') { const k = fromKeys(t, table('x25519:x25519 x448:x448 ec:ecdh dh:dh')); return (k.length ? k : [['unknown']]).map(([p]) => [p, 'confidentiality', 'crypto diffieHellman']); }
    const pss = /RSA_PKCS1_PSS_PADDIN[G]/.test(a[2]) ? [['rsa-pss']] : [], held = /^(?:null|undefined)$/.test(a[0]) ? fromKeys(t, table('ed25519:ed25519 ed448:ed448 ml-dsa:ml-dsa slh-dsa:slh-dsa')) : valuesOf(t, a[0]).flatMap((v) => signer(v, t));
    const found = [...pss, ...(held.length ? held : /^(?:null|undefined)$/.test(a[0]) ? [['ed25519']] : [])];
    return (found.length ? found : [['unknown']]).map(([p]) => [p, 'identity', 'crypto ' + f]);
  }],
  // PBKDF2 in every library: the digest named in the call or bound to a name it passes, else the library's default
  [/(?:\b([\w$]+)\.)?\b(pbkdf[2](?:Sync|Async)?|PBKDF2)\(/g, (m, t, i) => {
    const a = parts(t, i + m[0].length), text = [...a, ...a.filter((x) => /^[\w$.]+$/.test(x)).flatMap((x) => valuesOf(t, x))].join(' ');
    const d = /sha-?(1|256|384|512)(?![\da-z])/i.exec(text)?.[1];
    const lib = d ? (d === '1' ? 'pbkdf2-sha1' : 'pbkdf2-sha256') : m[1] === 'misc' ? 'pbkdf2-sha256' : m[1] === 'pkcs5' || m[2] === 'PBKDF2' || from(t, m[1] ?? m[2], /^pbkdf2$/) ? 'pbkdf2-sha1' : 'unknown';
    return [[lib, 'confidentiality', 'PBKDF2' + (d ? ' sha' + d : ' (library default)')]];
  }],
  // HKDF with any digest (Node, @noble/hashes): SHA-2 is HKDF-SHA256's family; over SHA-1 or MD5 it is that HMAC
  [/(?:\b([\w$]+)\.)?\b(hkd[f](?:Sync)?|(?:extract|expand)(?=\(\s*(?:sha|SHA|blake)))\(\s*/g, (m, t, i) => {
    if (!/^hkdf/.test(m[2]) && !from(t, m[2], /hkdf/)) return [];
    const a = parts(t, i + m[0].length)[0], v = [a, ...valuesOf(t, a)].join(' '), d = /sha-?(1|256|384|512)(?![\da-z])|md5/i.exec(v);
    return [[!d ? 'unknown' : d[1] === '1' ? 'hmac-sha1' : d[1] ? 'hkdf-sha256' : 'hmac-md5', 'confidentiality', 'HKDF' + (d ? ' ' + low(d[0]) : '')]];
  }],
  [/\bnew\s+(?:[\w$]+\.)?X509Certificat[e]\(/g, () => [['x509-classic', 'identity', 'X509Certificate']]],
  [/(?:\bconstants\.|\bpadding\s*:\s*)(RSA_PKCS1_(?:PSS_)?PADDIN[G]|RSA_NO_PADDIN[G])\b/g, (m, t, i) => {
    if (/PSS/.test(m[1])) return [['rsa-pss', 'identity', 'RSA-PSS padding']];
    if (/NO_/.test(m[1])) return [['rsa', 'confidentiality', 'RSA without padding']];
    return [['rsa-pkcs1', /Encrypt|Decrypt/.test(t.slice(Math.max(0, i - 200), i)) ? 'confidentiality' : 'identity', 'RSA PKCS#1 v1.5 padding']];
  }],
  [/\b(?:private[E]ncrypt|public[D]ecrypt)\(/g, () => [['rsa-pkcs1', 'identity', 'RSA private-key operation']]],
  // key and certificate files read from disk: SSH keys by name, private keys kept in the repository, certificates
  [/\b(?:readFil[e](?:Sync)?|readTextFil[e](?:Sync)?|Bun\.fil[e])\(\s*/g, (m, t, i) => { const a = parts(t, i + m[0].length)[0]; return files(t, a, ''); }],
  // options that name a key or certificate file (SSH clients, Deno's TLS listener)
  [/(?<![\w$])['"]?(privateKey|privateKeyPath|identityFile|keyPath|keyFile|certFile|certPath|caFile|caPath)['"]?\s*:\s*/g, (m, t, i) => files(t, parts(t, i + m[0].length, true)[0], /^c/.test(m[1]) ? 'cert' : 'key')],
  [/\b(?:cert|ca|pfx|certFile|certChain|certificate)\s*:\s*\[?\s*(?:await\s+)?(?:[\w$]+\.)*(?:readFil[e](?:Sync)?|readTextFil[e](?:Sync)?|fil[e])\(/g, () => [['x509-classic', 'identity', 'TLS certificate loaded']]],
  // TLS options: groups decide classic or hybrid; protocol, cipher and signature settings pinned without groups are classic
  [/(?<![\w$])['"]?(minVersion|maxVersion|ciphers|sigalgs|secureProtocol|secureOptions|ecdhCurve|DEFAULT_MIN_VERSION|DEFAULT_MAX_VERSION|DEFAULT_ECDH_CURVE|DEFAULT_CIPHERS)['"]?\s*[:=]\s*/g, (m, t, i) => {
    if (!has(t, TLSCTX) && !imports(t, /^(?:tls|https|http2|undici|spdy)$/)) return [];
    const e = parts(t, i + m[0].length, true)[0], v = /SSL_OP_NO_/.test(e) ? 'SSLv3' : valuesOf(t, e).join(':'), via = 'TLS ' + m[1], out = [];
    if (/CURVE|ecdh/i.test(m[1])) {
      const g = v.split(/[:,\s]+/);
      if (g.some((x) => /mlkem|kyber/i.test(x))) out.push(['tls-pq-hybrid', 'confidentiality', via + ' hybrid']);
      if (g.some((x) => /^(?:x25519|x448|p-?(?:256|384|521)|prime256v1|secp\w+|ffdhe\d+|brainpool\w+)$/i.test(x))) out.push(['tls-classic', 'confidentiality', via + ' classic']);
      return out;
    }
    if (!/^(?:TLSv1(?:\.[0-3])?|SSLv3)$|ECDHE|DHE|AES|CHACHA20|TLS_|HIGH|DEFAULT|aNULL|ecdsa_|rsa_|ed25519|_method$/i.test(v) || /ecdhCurve/.test(around(t, i))) return [];
    out.push(['tls-classic', 'confidentiality', via]);
    if (/\bRC4\b/i.test(v)) out.push(['rc4', 'confidentiality', via + ' RC4']);
    if (/DES-CBC3|3DES|DES-EDE/i.test(v)) out.push(['3des', 'confidentiality', via + ' 3DES']);
    return out;
  }],

  // WebCrypto: algorithm names written as strings or held in constants, where a SubtleCrypto method takes them
  [/\bsubtle\.(sign|verify|encrypt|decrypt|deriveBits|deriveKey|wrapKey|unwrapKey|importKey|generateKey|encapsulateKey|encapsulateBits|decapsulateKey|decapsulateBits)\(/g, (m, t, i) => {
    const a = parts(t, i + m[0].length);
    return [].concat(SUBTLEPOS[m[1]]).flatMap((k) => {
      const o = a[k] ?? '', len = /\blength\s*:\s*([\w$.]+)/.exec(o)?.[1];
      const bits = m[1] === 'importKey' ? bitsOf(t, a[1] ?? '') : valuesOf(t, len ?? '').find((x) => /^(?:128|192|256)$/.test(x));
      return valuesOf(t, /^\{[^{}]*?\bname\s*:\s*([A-Za-z_$][\w$.]*)/.exec(o)?.[1] ?? o).map((v) => [webAlg(v), v]).filter(([w]) => w).flatMap(([w, v]) => (w[0] === 'aes-unknown' ? aes(bits, 'WebCrypto ' + v.toUpperCase()) : [[w[0], w[1], 'WebCrypto ' + v]]));
    });
  }],
  [/\bsubtle\.digest(?:Sync)?\(\s*/g, (m, t, i) => {
    const vals = valuesOf(t, parts(t, i + m[0].length)[0]).map((v) => [hashOf(v), v]).filter(([p]) => p);
    return vals.length ? vals.map(([p, v]) => [p, 'integrity', 'digest ' + v.toUpperCase()]) : [['unknown', 'integrity', 'digest (algorithm not shown)']];
  }],
  // an algorithm object whose name, length, hash or curve is held in a constant
  [/\bnamedCurve\s*:\s*([A-Za-z_$][\w$]*(?:\.[\w$]+)*)\s*(?=[,}\n])/g, (m, t, i) => valuesOf(t, m[1]).map((v) => get(CURVES, low(v))).filter(Boolean).map((p) => [p, /ECDH|derive/i.test(around(t, i)) ? 'confidentiality' : 'identity', 'curve held in a constant'])],
  [new RegExp(`\\bname\\s*:\\s*${Q}(AES-[A-Z]+|HMAC|PBKDF2)${Q}[^{}]{0,200}?\\b(length|hash)\\s*:\\s*(${ID})\\s*(?=[,}\\n])|\\b(length|hash)\\s*:\\s*(${ID})\\s*,[^{}]{0,200}?\\bname\\s*:\\s*${Q}(AES-[A-Z]+|HMAC|PBKDF2)${Q}`, 'gi'), (m, t) => {
    if (!has(t, SUBTLECTX)) return [];
    const named = (m[1] ?? m[6]).toUpperCase(), vals = valuesOf(t, m[3] ?? m[5]);
    if (/^AES/.test(named)) return aes(vals.find((v) => /^(?:128|192|256)$/.test(v)), 'WebCrypto ' + named);
    return vals.map((v) => (named === 'HMAC' ? get(HMACS, low(v)) : /1$/.test(v) ? 'pbkdf2-sha1' : /^sha-?\d{3}$/i.test(v) ? 'pbkdf2-sha256' : null)).filter(Boolean).map((p) => [p, /^hmac/.test(p) ? 'integrity' : 'confidentiality', 'WebCrypto ' + named + ' hash held in a constant']);
  }],
  [new RegExp(`\\bname\\s*:\\s*(${ID})\\s*,[^{}]{0,200}?\\b${SIBLING}\\s*[:,}]|\\b${SIBLING}\\s*[:,][^{}]{0,200}?\\bname\\s*:\\s*(${ID})\\s*[,}\\n]`, 'g'), (m, t, i) => {
    if (!has(t, SUBTLECTX)) return [];
    const obj = around(t, i), vals = valuesOf(t, m[1] ?? m[2]);
    return vals.flatMap((v) => {
      const w = webAlg(v), h = new RegExp(`\\bhash\\s*:\\s*(?:\\{\\s*name\\s*:\\s*)?${Q}(SHA-1|SHA-256|SHA-384|SHA-512)${Q}`, 'i').exec(obj)?.[1];
      if (/^HMAC$/i.test(v)) return h ? [[get(HMACS, low(h)), 'integrity', 'WebCrypto HMAC ' + h]] : [];
      if (/^PBKDF2$/i.test(v)) return h ? [[/1$/.test(h) ? 'pbkdf2-sha1' : 'pbkdf2-sha256', 'confidentiality', 'WebCrypto PBKDF2 ' + h]] : [];
      if (/^HKDF$/i.test(v)) return [['hkdf-sha256', 'confidentiality', 'WebCrypto HKDF']];
      if (!w) return [];
      return w[0] === 'aes-unknown' ? aes(/\blength\s*:\s*(128|192|256)\b/.exec(obj)?.[1], 'WebCrypto ' + v.toUpperCase()) : [[w[0], w[1], 'WebCrypto ' + v]];
    });
  }],
  // HKDF over SHA-1 (the first rules count every WebCrypto HKDF as HKDF-SHA256)
  [new RegExp(`\\bname\\s*:\\s*${Q}HKDF${Q}`, 'gi'), (m, t, i) => {
    const h = new RegExp(`\\bhash\\s*:\\s*(?:\\{\\s*name\\s*:\\s*)?(${Q}[\\w-]+${Q}|${ID})`).exec(around(t, i));
    return h && valuesOf(t, h[1]).some((v) => /^sha-?1$/i.test(v)) ? [['hmac-sha1', 'confidentiality', 'WebCrypto HKDF SHA-1']] : [];
  }],
  // WebRTC: a peer connection under any name, and the certificate it makes
  [/\bnew\s+(?:(?:[\w$]+\.)+RTCPeerConnection|(?:webkit|moz)RTCPeerConnection)\b|\bRTCPeerConnection\.generateCertificate\(/g, () => [['dtls-webrtc', 'confidentiality', 'WebRTC peer connection']]],
  // WebAuthn: the COSE algorithms a credential is made with or a server accepts
  [/(?<![\w$])['"]?(?:alg['"]?\s*:\s*(-\d{1,3})\b|(?:supportedAlgorithmIDs|cryptoParams)['"]?\s*:\s*\[([^\]]{0,200})\])/g, (m, t, i) => {
    if (m[1] && !/pubKeyCredParams/.test(t.slice(Math.max(0, i - 400), i))) return [];
    return (m[1] ?? m[2]).split(/[\s,]+/).map((n) => get(COSE, n)).filter(Boolean).map((p) => [p, 'identity', 'WebAuthn COSE algorithm']);
  }],

  // JOSE and JWT: every algorithm in a list, an algorithm held in a constant, headers, key imports, library defaults
  [/(?<![\w$])['"]?(algorithms?)['"]?\s*[:=]\s*/g, (m, t, i) => {
    const e = parts(t, i + m[0].length, true)[0];
    if (!has(t, JOSECTX)) return [];   // an algorithms key counts where a JWT library is in use, never on its look alone
    return valuesOf(t, e).filter((v) => /^(?:[HRPE]S(?:256|384|512)|ES256K|EdDSA|Ed25519|Ed448)$/i.test(v)).flatMap(jose);
  }],
  [/(?<![\w$])['"]?(alg|enc)['"]?\s*(?::|=(?![=>]))\s*/g, (m, t, i) => (has(t, JOSECTX) ? valuesOf(t, parts(t, i + m[0].length, true)[0]).flatMap(jose) : [])],
  [/\b(import(?:PKCS8|SPKI|X509|JWK)|generateSecret|generateKeyPai[r])\(\s*/g, (m, t, i) => {
    const a = parts(t, i + m[0].length), x = m[1] === 'importX509' ? [['x509-classic', 'identity', 'JOSE importX509']] : [];
    return [...x, ...valuesOf(t, /^import/.test(m[1]) ? a[1] ?? '' : a[0]).flatMap(jose)];
  }],
  [/(?:\b([\w$]+)\.|(?<![\w$.]))(sign|encode)\(\s*/g, (m, t, i) => {
    if (!from(t, m[1] ?? m[2], /jsonwebtoken|jwt-simple|cloudflare-worker-jwt|^hono\/jwt/)) return [];
    const a = parts(t, i + m[0].length), named = a.slice(2).flatMap((x) => lits(x)).flatMap(jose);
    if (named.length) return named;
    return /algorithm/.test([a[2] ?? '', ...bound(t, a[2] || '\u0000')].join(' ')) ? [] : [['jwt-hs', 'identity', 'JWT signed with the default HS256']];
  }],
  [/\bsetProtectedHeader\(\s*\{([^{}]{0,300})\}/g, (m, t) => entries(m[1]).filter(([k, l]) => /^(?:alg|enc)$/.test(k) && !new RegExp('\\b' + k + '\\s*:').test(m[1]) && l === k).flatMap(([k]) => valuesOf(t, k)).flatMap(jose)],
  [new RegExp(`\\bJWK\\.createKey\\(\\s*${Q}(RSA|EC|OKP)${Q}\\s*,\\s*(?:${Q}([\\w-]+)${Q})?`, 'g'), (m) => (m[1] === 'RSA' ? [['rsa', 'identity', 'node-jose RSA key']] : one(get(CURVES, low(m[2]))).map(([p]) => [p, KEX.has(p) ? 'confidentiality' : 'identity', 'node-jose ' + m[1] + ' key']))],
  // jsrsasign: signature algorithm names, key generation, digests and MACs
  [new RegExp(`${Q}(?:SHA(?:1|224|256|384|512)|MD5)with(RSA|ECDSA|DSA|RSAandMGF1)${Q}`, 'g'), (m, t) => (has(t, /\b(?:KJUR|KEYUTIL)\b/) || imports(t, /^jsrsasign/) ? [[get(table('RSA:rsa-pkcs1 ECDSA:ecdsa DSA:dsa RSAandMGF1:rsa-pss'), m[1]), 'identity', 'jsrsasign ' + m[1]]] : [])],
  [new RegExp(`\\bKEYUTIL\\.generateKeypair\\(\\s*${Q}(RSA|EC)${Q}\\s*,\\s*(?:${Q}([\\w-]+)${Q})?`, 'g'), (m) => (m[1] === 'RSA' ? [['rsa', 'identity', 'jsrsasign RSA key']] : [['ecdsa', 'identity', 'jsrsasign EC key'], ...one(get(CURVES, low(m[2]))).map(([p]) => [p, 'identity', 'jsrsasign curve'])])],
  [new RegExp(`\\bKJUR\\.crypto\\.(MessageDigest|Mac)\\(\\s*\\{[^}]{0,200}?\\balg\\s*:\\s*${Q}(?:Hmac)?([\\w-]+)${Q}|\\bKJUR\\.crypto\\.Util\\.(sha1|sha256|sha512|md5)\\(`, 'g'), (m) => (m[1] === 'Mac' ? one(get(HMACS, low(m[2]))) : one(hashOf(m[2] ?? m[3]))).map(([p]) => [p, 'integrity', 'jsrsasign ' + (m[1] ?? 'Util')])],
  [/\bnew\s+X509\(\)|\.readCertPEM\(|\bKJUR\.asn1\.(?:x509|csr)\b/g, () => [['x509-classic', 'identity', 'jsrsasign certificate']]],

  // node-forge: keys, certificates, ciphers with their key size, digests, HMAC, PSS, PKCS#12 and #7, SSH
  [/\b(pki\.rsa\.(?:generateKeyPair|setPublicKey|setPrivateKey|createKeyPairGenerationState)|pki\.(?:createCertificate|createCertificationRequest|certificateFromPem|certificateFromAsn1|certificationRequestFromPem|createCaStore|verifyCertificateChain|privateKeyFromPem|publicKeyFromPem|privateKeyFromAsn1|publicKeyFromAsn1|decryptRsaPrivateKey|encryptRsaPrivateKey|setRsaPublicKey|setRsaPrivateKey)|pss\.create|pkcs12\.toPkcs12Asn1|pkcs7\.create(?:SignedData|EnvelopedData)|ssh\.(?:privateKeyToOpenSSH|publicKeyToOpenSSH|privateKeyToPutty|getPublicKeyFingerprint))\b/g, (m, t, i) => {
    if (!has(t, FORGECTX)) return [];
    const FORGE = [[/^pki\.rsa|KeyFromPem|KeyFromAsn1|RsaP|^pki\.create/, 'rsa', 'identity'], [/[Cc]ertificat|CaStore|SignedData|^pkcs12/, 'x509-classic', 'identity'], [/^pss/, 'rsa-pss', 'identity'], [/EnvelopedData/, 'rsa', 'confidentiality'], [/^ssh/, 'ssh-rsa', 'identity']];
    const out = FORGE.filter(([re]) => re.test(m[1])).map(([, p, axis]) => [p, axis, 'node-forge ' + m[1]]);
    return /^pkcs12/.test(m[1]) && /['"`]3des['"`]/.test(t.slice(i, i + 300)) ? [...out, ['3des', 'confidentiality', 'node-forge PKCS#12 3DES']] : out;
  }],
  [new RegExp(`\\bcipher\\.create(?:De)?[Cc]ipher\\(\\s*${Q}(AES|3DES|DES)-([\\w-]+)${Q}\\s*,\\s*`, 'g'), (m, t, i) => (m[1] === 'AES' ? aes(bitsOf(t, parts(t, i + m[0].length)[0]), 'node-forge AES-' + m[2]) : [[m[1] === 'DES' ? 'des' : '3des', 'confidentiality', 'node-forge ' + m[1]]])],
  [/\b(?:md|forge)\.(md5|sha1|sha256|sha384|sha512)(?:\.(sha384|sha256))?\.create\(/g, (m, t) => (has(t, FORGECTX) ? [[m[2] === 'sha384' ? 'sha-384' : HASHES[m[1]], 'integrity', 'node-forge ' + m[1]]] : [])],
  [new RegExp(`\\.start\\(\\s*(?:${Q}(md5|sha1|sha256|sha384|sha512)${Q}|(?:forge\\.)?md\\.(md5|sha1|sha256|sha384|sha512)\\.create\\(\\s*\\))`, 'g'), (m, t) => (has(t, /\bhmac\.create\(/) ? [[HMACS[m[1] ?? m[2]], 'integrity', 'node-forge HMAC ' + (m[1] ?? m[2])]] : [])],
  [new RegExp(`\\.(?:encrypt|decrypt)\\([^()\\n]{0,120}?${Q}(RSA-OAEP|RSAES-PKCS1-V1_5)${Q}`, 'g'), (m) => [[m[1] === 'RSA-OAEP' ? 'rsa-oaep' : 'rsa-pkcs1', 'confidentiality', 'RSA ' + m[1]]]],

  // crypto-js under any name, and its AES key size
  [/\b([\w$]+)\.(MD5|SHA1|SHA256|SHA384|SHA512|SHA3|HmacMD5|HmacSHA1|HmacSHA256|HmacSHA384|HmacSHA512|AES|TripleDES|DES|RC4|RC4Drop|Rabbit)\b/g, (m, t) => {
    if (!from(t, m[1], /^crypto-(?:js|es)/)) return [];
    const c = CJS[m[2]];
    return [[c[0], c[1], 'crypto-js ' + m[2]]];
  }],
  [/\b([\w$]+)\.algo\.(?:HMAC\.create\(\s*[\w$.]*?\balgo\.(MD5|SHA1|SHA256|SHA384|SHA512)\b|(MD5|SHA1|SHA256|SHA384|SHA512|SHA3)\.create\()/g, (m, t) => (from(t, m[1], /^crypto-(?:js|es)/) ? [[m[2] ? CJS['Hmac' + m[2]][0] : CJS[m[3]][0], 'integrity', 'crypto-js algo ' + (m[2] ?? m[3])]] : [])],
  [/(?:\b([\w$]+)\.|(?<![\w$.]))AES\.(?:encrypt|decrypt)\(/g, (m, t, i) => {
    if (!from(t, m[1] ?? 'AES', /^crypto-(?:js|es)/)) return [];
    const k = parts(t, i + m[0].length)[1] ?? '', pass = /^['"`]/.test(k) || bound(t, k || '\u0000').some((v) => /^['"`]/.test(v));
    return aes(pass ? '256' : bitsOf(t, k), 'crypto-js AES');
  }],

  // NaCl and libsodium: tweetnacl under any name or destructured, and the libsodium calls the first rules do not read
  [/\b([\w$]+)\.(box|secretbox|sign|scalarMult|hash)\b|(?<![\w$.])(box|secretbox|sign|scalarMult|hash)(?=(?:\.[\w$]+){0,2}\s*\()/g, (m, t) => {
    const b = bindOf(t, m[1] ?? m[3]), name = m[1] ? m[2] : b?.name;
    if (!/^(?:tweetnacl(?:-ts|-es6)?|nacl)(?:\/|$)/.test(b?.pkg ?? '') || !/^(?:\*|box|secretbox|sign|scalarMult|hash)$/.test(b.name)) return [];
    const p = get(table('box:nacl-box:confidentiality secretbox:xsalsa20-poly1305:confidentiality sign:nacl-sign:identity scalarMult:x25519:confidentiality hash:sha-512:integrity'), name);
    return p ? [[p[0], p[1], 'NaCl ' + name]] : [];
  }],
  [/\bcrypto[_](aead_aes256gcm|auth_hmacsha256|auth_hmacsha512256|auth_hmacsha512|auth|hash_sha256|hash_sha512|hash|secretstream_xchacha20poly1305|kdf|pwhash_scryptsalsa208sha256|box|secretbox|core_ed25519)(?![a-z0-9])/g, (m) => {
    const p = get(table('aead_aes256gcm:aes-256 auth_hmacsha256:hmac-sha256 auth_hmacsha512256:hmac-sha512 auth_hmacsha512:hmac-sha512 auth:hmac-sha512 hash_sha256:sha-256 hash_sha512:sha-512 hash:sha-512 secretstream_xchacha20poly1305:chacha20-poly1305 kdf:blake2 pwhash_scryptsalsa208sha256:scrypt box:nacl-box secretbox:xsalsa20-poly1305 core_ed25519:ed25519'), m[1]);
    return [[p, /^(?:hmac|sha|blake)/.test(p) ? 'integrity' : /^ed/.test(p) ? 'identity' : 'confidentiality', 'libsodium ' + m[1]]];
  }],
  // OpenPGP.js under any name or destructured, with the key a generateKey call asks for
  [/(?:\b([\w$]+)\.|(?<![\w$.]))(encrypt|decrypt|sign|verify|generateKey|readKey|readPrivateKey|decryptKey|readSignature|createCleartextMessage)\(\s*/g, (m, t, i) => {
    if (!from(t, m[1] ?? m[2], /^openpgp$|^kbpgp$/)) return [];
    const out = [['pgp', /crypt/.test(m[2]) ? 'confidentiality' : 'identity', 'OpenPGP ' + m[2]]];
    if (m[2] !== 'generateKey') return out;
    const o = parts(t, i + m[0].length)[0], type = new RegExp(`\\b(?:type|curve)\\s*:\\s*${Q}(\\w+)${Q}`, 'g');
    for (const [, v] of o.matchAll(type)) {
      const k = low(v);
      if (k === 'rsa') out.push(['rsa', 'identity', 'OpenPGP RSA key']);
      if (/^(?:ecc|curve25519|ed25519)/.test(k)) out.push(['ed25519', 'identity', 'OpenPGP Curve25519 key'], ['x25519', 'confidentiality', 'OpenPGP Curve25519 key']);
      if (/^(?:curve448|ed448)/.test(k)) out.push(['ed448', 'identity', 'OpenPGP Curve448 key'], ['x448', 'confidentiality', 'OpenPGP Curve448 key']);
      if (/^(?:p256|nistp256)$/.test(k)) out.push(['p-256', 'identity', 'OpenPGP P-256 key']);
      if (/^(?:p384|nistp384)$/.test(k)) out.push(['p-384', 'identity', 'OpenPGP P-384 key']);
      if (/^(?:p521|nistp521)$/.test(k)) out.push(['p-521', 'identity', 'OpenPGP P-521 key']);
      if (k === 'secp256k1') out.push(['secp256k1', 'identity', 'OpenPGP secp256k1 key']);
    }
    return out;
  }],
  [/\b(signingKeys|privateKeys|encryptionKeys|decryptionKeys|verificationKeys)\s*[:,}]/g, (m, t) => (imports(t, /^openpgp$/) ? [['pgp', /cryption/.test(m[1]) ? 'confidentiality' : 'identity', 'OpenPGP ' + m[1]]] : [])],

  // curves and post-quantum schemes called as objects: @noble/curves, @noble/post-quantum, @noble/ed25519 and kin
  [/\b([\w$]+)\.(sign|verify|getSharedSecret|getPublicKey|keygen|encapsulate|decapsulate|aggregateSignatures|aggregatePublicKeys|signAsync|verifyAsync|utils|ecdsaSign|ecdsaVerify|ecdh|signSchnorr|verifySchnorr|recoverPublicKey)\b/g, (m, t) => {
    const b = bindOf(t, m[1]);
    if (!b) return [];
    const name = b.name === '*' ? b.pkg.split('/').pop().replace(/^tiny-/, '') : b.name.split('.').pop();
    return curveCall(name, m[2]);
  }],
  // hash functions called by the name they were imported under (@noble/hashes, js-sha*, hash-wasm, viem, crypto-js parts)
  [/(?<![\w$.])((?:create)?(?:hmac)?(?:md5|sha1|sha224|sha256|sha384|sha512|sha512_256|sha3(?:_\d{3})?|keccak(?:_?\d{3})?|shake(?:128|256)|blake2[bs]|blake3))\s*(?:\.\s*(create|hex|array|arrayBuffer|digest|update|hmac|hash)\s*)?\(/gi, (m, t) => {
    const n = HASHCALL.exec(m[1]);
    if (!bindOf(t, m[1])) return [];
    const h = hashOf(low(n[1]).replace(/^(?:keccak|shake|sha3)_?\d*$/, 'sha3').replace('sha512_256', 'sha512')), mac = /hmac/i.test(m[1]) || low(m[2]) === 'hmac';
    const p = mac ? get(HMACS, low(n[1])) : h;
    return p ? [[p, 'integrity', 'hash function ' + m[1]]] : [];
  }],
  [/(?<![\w$.])hmac(?:\.create)?\(\s*([\w$]+)|\bcreateHMAC\(\s*create(MD5|SHA1|SHA256|SHA384|SHA512)\b/g, (m, t) => (m[2] || bindOf(t, 'hmac') ? one(get(HMACS, low(m[1] ?? m[2]))).map(([p]) => [p, 'integrity', 'HMAC ' + low(m[1] ?? m[2])]) : [])],
  [/(?<![\w$.])(argon2id|argon2i|argon2d|argon2Verify|bcrypt|bcryptVerify|syncScrypt|scryptAsync)\s*\(/g, (m, t) => (/scrypt/i.test(m[1]) ? [['scrypt', 'confidentiality', 'scrypt ' + m[1]]] : bindOf(t, m[1]) ? [[/^argon/.test(m[1]) ? 'argon2' : 'bcrypt', 'identity', 'password hash ' + m[1]]] : [])],

  // elliptic: a curve object made with new, then keys that sign, verify and derive
  [/\.(sign|verify|derive)\(/g, (m, t) => {
    if (!imports(t, /^elliptic$/) || !has(t, ECNEW)) return [];
    return [m[1] === 'derive' ? ['ecdh', 'confidentiality', 'elliptic derive'] : ['ecdsa', 'identity', 'elliptic ' + m[1]]];
  }],
  // Ethereum and Bitcoin libraries: signing with secp256k1, Keccak and SHA-256 helpers
  [/\.(signMessage|signTypedData|_signTypedData|signTransaction|signHash|signDigest|signAuthorization)\(|(?<![\w$])(?:ethers\.(?:utils\.)?|web3\.utils\.|Web3\.utils\.)?(keccak256|solidityPackedKeccak256|solidityKeccak256|soliditySha3|id|hashMessage|sha256|computeHmac|verifyMessage|recoverAddress|ecrecover|ecsign|recoverPersonalSignature|recoverTypedSignature|personalSign)\(/g, (m, t) => {
    const ETH = /^(?:ethers|viem|web3|@ethersproject|ethereumjs|@ethereumjs|@metamask|ethereum-cryptography)/;
    if (!imports(t, ETH) || (m[2] && !/(?:ethers|utils)\.$/.test(t.slice(m.index, m.index + m[0].length - m[2].length - 1)) && !from(t, m[2], ETH))) return [];
    const f = m[1] ?? m[2];
    if (/^(?:keccak256|solidityPackedKeccak256|solidityKeccak256|soliditySha3|id|hashMessage)$/.test(f)) return [['sha3', 'integrity', 'Keccak-256 ' + f]];
    if (f === 'sha256') return [['sha-256', 'integrity', 'sha256 ' + f]];
    if (f === 'computeHmac') return [['unknown', 'integrity', 'computeHmac']];
    return [['secp256k1', 'identity', 'secp256k1 ' + f]];
  }],
  [/\b([\w$]+)\.crypto\.(sha256|hash256|hash160|taggedHash|sha1)\(/g, (m, t) => (from(t, m[1], /^bitcoinjs-lib$/) ? [[m[2] === 'sha1' ? 'sha1' : 'sha-256', 'integrity', 'bitcoinjs ' + m[2]]] : [])],
  [/\bECPair\.(?:fromWIF|makeRandom|fromPrivateKey)\(|\.sign(?:Input|AllInputs|InputHD|AllInputsHD)\(|\bbip32\.(?:fromSeed|fromBase58)\(/g, (m, t) => (imports(t, /^(?:bitcoinjs-lib|ecpair|bip32|tiny-secp256k1)$/) ? [['secp256k1', 'identity', 'Bitcoin signing']] : [])],

  // SSH (ssh2 and its kin): algorithm names in the algorithms object, in a file that uses an SSH library
  [new RegExp(`${Q}((?:curve25519-sha256|ecdh-sha2-nistp|diffie-hellman-|sntrup761x25519|mlkem768x25519|ssh-(?:rsa|ed25519|dss|ed448)|sk-ssh-ed25519|rsa-sha2-|ecdsa-sha2-nistp|aes(?:128|192|256)-(?:ctr|cbc|gcm)|chacha20-poly1305@|3des-cbc|arcfour|hmac-(?:sha2-256|sha2-512|sha1|md5))[\\w@.-]{0,60})${Q}`, 'g'), (m, t) => (imports(t, SSHLIB) ? sshName(m[1]) : [])],
  [new RegExp(`(?<![\\w$])['"]?hostHash['"]?\\s*:\\s*${Q}(md5|sha1|sha256|sha512)${Q}`, 'g'), (m, t) => (imports(t, SSHLIB) ? [[hashOf(m[1]), 'integrity', 'SSH host key hash ' + m[1]]] : [])],

  // Bun: password hashing (argon2id unless bcrypt is chosen) and CryptoHasher (HMAC when given a key)
  [/\bBun\.password\.(?:hash|hashSync|verify|verifySync)\(/g, (m, t, i) => (/bcrypt/.test(parts(t, i + m[0].length).join(' ')) ? [['bcrypt', 'identity', 'Bun.password bcrypt']] : [['argon2', 'identity', 'Bun.password argon2id']])],
  [/\bnew\s+Bun\.CryptoHasher\(\s*/g, (m, t, i) => {
    const a = parts(t, i + m[0].length), vals = valuesOf(t, a[0]), mac = a.length > 1;
    const found = vals.map((v) => (mac ? get(HMACS, low(v)) : hashOf(v))).filter(Boolean);
    return (found.length ? found : ['unknown']).map((p) => [p, 'integrity', 'Bun CryptoHasher' + (mac ? ' HMAC' : '')]);
  }],
  [/\bBun\.(SHA1|MD5|SHA256|SHA384|SHA512|SHA512_256)\b|\bBun\.sha\(/g, (m) => [[m[1] ? hashOf(low(m[1]).replace('_', '-')) : 'sha-512', 'integrity', 'Bun ' + (m[1] ?? 'sha')]]],

  // sjcl: password encryption (AES-CCM, 128-bit unless ks says otherwise, key from PBKDF2-HMAC-SHA256), hashes, HMAC, ECC
  [/\bsjcl\.(?:encrypt|decrypt)\(/g, (m, t, i) => [...aes(/\bks\s*:\s*(128|192|256)\b/.exec(parts(t, i + m[0].length).join(' '))?.[1] ?? '128', 'sjcl'), ['pbkdf2-sha256', 'confidentiality', 'sjcl password key']]],
  [/\bsjcl\.hash\.(sha1|sha256|sha512)\b/g, (m) => [[HASHES[m[1]], 'integrity', 'sjcl ' + m[1]]]],
  [/\bnew\s+sjcl\.misc\.hmac\(([^)\n]{0,200})\)/g, (m) => [[/sha1/.test(m[1]) ? 'hmac-sha1' : /sha512/.test(m[1]) ? 'hmac-sha512' : 'hmac-sha256', 'integrity', 'sjcl HMAC']]],
  [/\bsjcl\.ecc\.(ecdsa|elGamal)\.generateKeys\(\s*([^,)\n]{0,60})/g, (m) => {
    const c = get(table('192:p-256 224:p-256 256:p-256 384:p-384 521:p-521 c192:p-256 c224:p-256 c256:p-256 c384:p-384 c521:p-521 k256:secp256k1'), /(?:curves\.)?(k256|c\d{3}|\d{3})\b/.exec(m[2])?.[1]);
    const axis = m[1] === 'ecdsa' ? 'identity' : 'confidentiality';
    return [[m[1] === 'ecdsa' ? 'ecdsa' : 'ecdh', axis, 'sjcl ' + m[1]], ...one(c).map(([p]) => [p, axis, 'sjcl curve'])];
  }],
  [/\bnew\s+sjcl\.cipher\.aes\(/g, () => [['aes-unknown', 'confidentiality', 'sjcl AES']]],

  // node-rsa padding schemes, JSEncrypt, aes-js, asmCrypto, PASETO
  [new RegExp(`(?<![\\w$])['"]?(encryptionScheme|signingScheme)['"]?\\s*:\\s*${Q}(pkcs1_oaep|pkcs1|pss)(?:-\\w+)?${Q}`, 'g'), (m, t) => (imports(t, /^node-rsa$/) ? [[m[2] === 'pkcs1_oaep' ? 'rsa-oaep' : m[2] === 'pss' ? 'rsa-pss' : 'rsa-pkcs1', m[1] === 'signingScheme' ? 'identity' : 'confidentiality', 'node-rsa ' + m[2]]] : [])],
  [/\bnew\s+JSEncrypt\b/g, () => [['rsa-pkcs1', 'confidentiality', 'JSEncrypt']]],
  [/\b([\w$]+)\.ModeOfOperation\.(ecb|cbc|ctr|cfb|ofb)\(\s*/g, (m, t, i) => (from(t, m[1], /^aes-js$/) ? aes(bitsOf(t, parts(t, i + m[0].length)[0]), 'aes-js ' + m[2]) : [])],
  [/\basmCrypto\.(AES_[A-Z]+|SHA1|SHA256|SHA512|HMAC_SHA1|HMAC_SHA256|HMAC_SHA512|PBKDF2_HMAC_SHA1|PBKDF2_HMAC_SHA256|PBKDF2_HMAC_SHA512|RSA_OAEP\w*|RSA_PSS\w*|RSA_PKCS1_v1_5\w*)\b/g, (m) => {
    const n = m[1], p = /^AES/.test(n) ? 'aes-unknown' : /^PBKDF2_HMAC_SHA1$/.test(n) ? 'pbkdf2-sha1' : /^PBKDF2/.test(n) ? 'pbkdf2-sha256' : /^HMAC_/.test(n) ? HMACS[low(n.slice(5))] : /^RSA_OAEP/.test(n) ? 'rsa-oaep' : /^RSA_PSS/.test(n) ? 'rsa-pss' : /^RSA_PKCS1/.test(n) ? 'rsa-pkcs1' : HASHES[low(n)];
    return [[p, /^(?:aes|pbkdf2|rsa-oaep)/.test(p) ? 'confidentiality' : /^rsa/.test(p) ? 'identity' : 'integrity', 'asmCrypto ' + n]];
  }],
  [/\b(V[1-4])\.(sign|verify|encrypt|decrypt)\(/g, (m, t) => {
    if (!imports(t, /^paseto/)) return [];
    const v = m[1], seal = /crypt/.test(m[2]);
    const p = seal ? (v === 'V1' || v === 'V3' ? 'aes-256' : 'chacha20-poly1305') : v === 'V1' ? 'rsa-pss' : v === 'V3' ? 'p-384' : 'ed25519';
    return [[p, seal ? 'confidentiality' : 'identity', 'PASETO ' + v + ' ' + m[2]]];
  }],

  [new RegExp(`${Q}(RSAES_OAEP_SHA_(?:1|256)|RSASSA_PSS_SHA_\\d+|RSASSA_PKCS1_V1_5_SHA_\\d+|ECDSA_SHA_(?:256|384|512)|RSA_(?:2048|3072|4096)|ECC_NIST_P(?:256|384|521)|ECC_SECG_P256K1|SYMMETRIC_DEFAULT|HMAC_(?:SHA)?(?:1|256|384|512)|ML_DSA_(?:44|65|87)|RSA_(?:SIGN_PSS|SIGN_PKCS1|DECRYPT_OAEP)_\\d+_SHA\\d+|EC_SIGN_(?:P256|P384|SECP256K1)_SHA\\d+|EC_SIGN_ED25519|GOOGLE_SYMMETRIC_ENCRYPTION|PQ_SIGN_ML_DSA_\\d+|PQ_SIGN_SLH_DSA_\\w+|AES_(?:128|256)_(?:GCM|CBC|CTR))${Q}`, 'g'), (m, t) => (imports(t, /kms|keyvault/) ? KMS.filter(([re]) => re.test(m[1])).map(([, p, axis]) => [p, axis, 'KMS ' + m[1]]) : [])],
  // certificates made in code: selfsigned, pem, @peculiar/x509, acme-client, pkijs, mkcert
  [/\bselfsigned\.generate\(|\b(X509CertificateGenerator|Pkcs10CertificateRequestGenerator)\.(?:create|createSelfSigned)\(|\bacme\.crypto\.(createPrivateKey|createPrivateRsaKey|createPrivateEcdsaKey|createCsr)\(/g, (m, t, i) => {
    if (m[2]) return [[/Ecdsa/.test(m[2]) ? 'ecdsa' : /Csr/.test(m[2]) ? 'x509-classic' : 'rsa', 'identity', 'acme-client ' + m[2]]];
    if (m[1]) return [['x509-classic', 'identity', '@peculiar/x509 ' + m[1]]];
    return [['x509-classic', 'identity', 'selfsigned certificate'], [/keyType\s*:\s*['"`]ec/.test(parts(t, i + m[0].length).join(' ')) ? 'ecdsa' : 'rsa', 'identity', 'selfsigned key']];
  }],
  [/\b([\w$]+)\.(createCertificate|createCSR|createPrivateKey|createPkcs12)\(|(?<![\w$.])(createCA|createCert)\(/g, (m, t) => {
    if (m[3] ? !from(t, m[3], /^mkcert$/) : !from(t, m[1], /^pem$/)) return [];
    return [...(/Private/.test(m[2]) ? [] : [['x509-classic', 'identity', 'certificate made with ' + (m[3] ? 'mkcert' : 'pem')]]), ...(/CSR|Pkcs12/.test(m[2]) ? [] : [['rsa', 'identity', 'RSA key made with ' + (m[3] ? 'mkcert' : 'pem')]])];
  }],
  [/\bnew\s+(?:pkijs\.)?(?:Certificate|CertificationRequest)\(/g, (m, t) => (imports(t, /^pkijs$/) ? [['x509-classic', 'identity', 'pkijs certificate']] : [])],

  // commands run from code: exec, spawn, execa and zx with openssl, ssh-keygen, gpg, checksum tools and git
  [new RegExp(`\\b(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|execa|execaSync|execCommand|runCommand)\\s*\\(\\s*(${Q})|\\$(\`)`, 'g'), (m, t, i) => {
    const s = t.slice(i + m[0].length, i + m[0].length + 2000), end = s.indexOf(m[1] ?? m[2]), rest = /^\s*,\s*\[([^\]]{0,400})\]/.exec(s.slice(end + 1));
    return cmd(s.slice(0, Math.max(0, end)) + ' ' + (rest ? lits(rest[1]).join(' ') : ''));
  }],
  // content pinned by a git commit id (raw files, archives, CDN paths), and git object ids computed with SHA-1
  [new RegExp(`${Q}[^'"\`\\n]{0,200}?(?:raw\\.githubusercontent\\.com\\/[\\w.-]+\\/[\\w.-]+\\/|github\\.com\\/[\\w.-]+\\/[\\w.-]+\\/(?:archive|tarball|zipball|raw)\\/|cdn\\.jsdelivr\\.net\\/gh\\/[\\w.-]+\\/[\\w.-]+@|gitlab\\.com\\/[\\w./-]+\\/-\\/(?:raw|archive)\\/)[0-9a-f]{40}(?![0-9a-f])`, 'g'), () => [['git-sha1', 'integrity', 'content pinned by a git commit id']]],
  [new RegExp(`${Q}(?:blob|commit|tree|tag) (?:\\$\\{|${Q}\\s*\\+)`, 'g'), (m, t, i) => (/sha-?1\b/i.test(t.slice(Math.max(0, i - 300), i + 300)) ? [['git-sha1', 'integrity', 'git object id']] : [])],
  // subresource integrity set from code: an integrity option or attribute, and the hash names an SRI plugin uses
  [new RegExp(`(?:\\bintegrity|${Q}integrity${Q})\\s*[:,]\\s*${Q}(sha256|sha384|sha512)-|\\bhashFuncNames\\s*:\\s*\\[([^\\]]{0,100})\\]`, 'g'), (m) => (m[1] ? [m[1]] : m[2].match(/sha(?:256|384|512)/g) ?? []).map((h) => ['sri-' + h, 'integrity', 'subresource integrity ' + h])],
  // a JWK written into the code: its key type and curve
  [new RegExp(`['"]?\\bkty['"]?\\s*:\\s*${Q}(RSA|EC|OKP)${Q}`, 'g'), (m, t, i) => {
    const o = around(t, i), crv = new RegExp(`['"]?\\bcrv['"]?\\s*:\\s*${Q}([\\w-]+)${Q}`).exec(o)?.[1];
    if (m[1] === 'RSA') return /[{,]\s*['"]?n['"]?\s*[:,}]/.test(o) ? [['rsa', 'identity', 'JWK RSA']] : [];
    const p = crv ? get(CURVES, low(crv)) : null;
    return p ? [[p, KEX.has(p) ? 'confidentiality' : 'identity', 'JWK ' + crv]] : [];
  }],
  // a key exported or loaded in an encoding only one key type has: PKCS#1 is RSA, SEC1 is elliptic-curve
  [new RegExp(`\\b(?:create(?:Private|Public)Key|export)\\(\\s*\\{[^{}]{0,300}?\\btype\\s*:\\s*${Q}(pkcs1|sec1)${Q}`, 'g'), (m) => [[m[1] === 'pkcs1' ? 'rsa' : 'ecdsa', 'identity', 'key encoded as ' + m[1]]]],

  // a JWT verified without an algorithms list: a shared secret is HMAC; with jsonwebtoken, a public key is RSA by default
  [/(?:\b([\w$]+)\.|(?<![\w$.]))(verify|jwtVerify)\(\s*/g, (m, t, i) => {
    const b = bindOf(t, m[1] ?? m[2]), fn = m[1] ? m[2] : b?.name, pkg = b?.pkg;
    if (!((pkg === 'jsonwebtoken' && fn === 'verify') || (pkg === 'jose' && fn === 'jwtVerify'))) return [];
    const a = parts(t, i + m[0].length);
    if (/\balgorithms\b/.test([a[2] ?? '', ...bound(t, a[2] || '\u0000')].join(' '))) return [];
    const k = [a[1] ?? '', ...valuesOf(t, a[1] ?? '')].join(' ');
    const pem = /public|cert|pem|jwks|getKey|signingKey|readFile/i.test(k), secret = /secret|hmac|shared|TextEncoder|^\s*['"`]/i.test(k);
    return [[pem ? (pkg === 'jose' ? 'unknown' : 'jwt-rs') : secret ? 'jwt-hs' : 'unknown', 'identity', 'JWT verified without an algorithms list']];
  }],
  // NestJS and Fastify JWT modules given a secret and no algorithm sign and verify with HS256
  [/\b(JwtModule)\.register(?:Async)?\(\s*|\.register\(\s*(?:require\(\s*['"`](@?fastify[/-]jwt)['"`]\s*\)|([\w$]+))\s*,\s*/g, (m, t, i) => {
    if (!m[1] && !m[2] && !from(t, m[3], /^@?fastify[/-]jwt$/)) return [];
    const o = parts(t, i + m[0].length)[0];
    return /\bsecret\s*:/.test(o) && !/\balgorithm|\bprivate\b|\bpublic\b/.test(o) ? [['jwt-hs', 'identity', 'JWT module with a secret (HS256 by default)']] : [];
  }],
  // JOSE algorithm settings under other names (OpenID Connect clients, Auth0 middleware)
  [/(?<![\w$])['"]?(tokenSigningAlg|signingAlg(?:orithm)?|jwsAlg(?:orithm)?|(?:id_token|userinfo)_(?:signed|encrypted)_response_(?:alg|enc)|(?:request_object|token_endpoint_auth)_signing_alg)['"]?\s*[:=]\s*/g, (m, t, i) => valuesOf(t, parts(t, i + m[0].length, true)[0]).flatMap(jose)],
  // a method that takes a JOSE algorithm first (Azure Key Vault, jsrsasign's JWS, JOSE helpers)
  [new RegExp(`\\.(?:sign|verify|signData|verifyData|encrypt|decrypt|wrapKey|unwrapKey)\\(\\s*${Q}((?:RS|PS|ES|HS)(?:256|384|512)K?|EdDSA|RSA-OAEP(?:-256|-384|-512)?|RSA1_5|A(?:128|192|256)(?:KW|GCMKW|GCM))${Q}`, 'g'), (m) => jose(m[1])],
  // XML signatures and encryption (xml-crypto, SAML): algorithm URIs, and SAML's short names
  [new RegExp(`${Q}https?:\\/\\/www\\.w3\\.org\\/(?:2000\\/09\\/xmldsig|2001\\/04\\/xmldsig-more|2001\\/04\\/xmlenc|2009\\/xmlenc11|2007\\/05\\/xmldsig-more|2021\\/04\\/xmldsig-more)(#[\\w-]+)${Q}`, 'g'), (m, t, i) => (imports(t, XMLLIB) || /Algorithm['"]?\s*[:=]\s*$/.test(t.slice(Math.max(0, i - 80), i)) ? byName(XMLSEC, m[1], 'XML signature ') : [])],
  [new RegExp(`(?<![\\w$])['"]?(signatureAlgorithm|digestAlgorithm)['"]?\\s*:\\s*${Q}(sha1|sha256|sha512)${Q}`, 'g'), (m, t) => (imports(t, XMLLIB) ? [m[1] === 'digestAlgorithm' ? [hashOf(m[2]), 'integrity', 'SAML digest ' + m[2]] : ['rsa-pkcs1', 'identity', 'SAML signature RSA-' + m[2]]] : [])],

  // Keygrip (Koa and cookie signing): HMAC with the hash it is given, SHA-1 by default
  [/(?<![\w$.])(?:new\s+)?Keygrip\(\s*/g, (m, t, i) => (imports(t, /^keygrip$/) ? one(get(HMACS, low(valuesOf(t, parts(t, i + m[0].length)[1] ?? '')[0] ?? 'sha1'))).map(([p]) => [p, 'integrity', 'Keygrip HMAC']) : [])],
  // jsSHA: the hash its constructor names, an HMAC when the file sets an HMAC key
  [new RegExp(`\\bnew\\s+([\\w$]+)\\(\\s*${Q}(SHA-1|SHA-224|SHA-256|SHA-384|SHA-512|SHA3-224|SHA3-256|SHA3-384|SHA3-512|SHAKE128|SHAKE256)${Q}`, 'g'), (m, t) => {
    if (!/^jssha$/i.test(m[1]) && !from(t, m[1], /^jssha/)) return [];
    const mac = has(t, /\bsetHMACKey\(|\bgetHMAC\(|\bhmacKey\s*:/) ? get(HMACS, low(m[2])) : undefined;
    return one(mac ?? hashOf(m[2])).map(([x]) => [x, 'integrity', 'jsSHA ' + m[2] + (mac ? ' HMAC' : '')]);
  }],
  // hash.js members; sha.js, create-hash and create-hmac called with an algorithm name
  [/\b([\w$]+)\.(sha1|sha224|sha256|sha384|sha512|ripemd160|md5)\s*\(\s*\)|\b([\w$]+)\.hmac\(\s*[\w$]+\.(sha1|sha256|sha384|sha512)\b/g, (m, t) => (from(t, m[1] ?? m[3], /^hash\.js$/) ? one(m[4] ? get(HMACS, m[4]) : hashOf(m[2])).map(([p]) => [p, 'integrity', 'hash.js ' + (m[2] ?? 'hmac ' + m[4])]) : [])],
  [new RegExp(`(?:\\brequire\\(\\s*${Q}(sha\\.js|create-hash|create-hmac)${Q}\\s*\\)|\\b([\\w$]+))\\(\\s*${Q}([\\w-]+)${Q}`, 'g'), (m, t) => {
    const pkg = m[1] ?? bindOf(t, m[2])?.pkg ?? '';
    if (!/^(?:sha\.js|create-hash|create-hmac)$/.test(pkg)) return [];
    return [[(pkg === 'create-hmac' ? get(HMACS, low(m[3])) : hashOf(m[3])) ?? 'unknown', 'integrity', pkg + ' ' + low(m[3])]];
  }],
  // hash classes made with new (Deno's old std/hash, @aws-crypto: an HMAC when given a secret)
  [/\bnew\s+((?:Sha|SHA)(?:1|256|384|512)|Md5|MD5|Sha3_?(?:224|256|384|512)|Keccak(?:224|256|384|512)?)\(\s*(\))?/g, (m, t) => {
    const b = bindOf(t, m[1]);
    if (!b) return [];
    const n = low(m[1]).replace(/^(?:keccak|sha3_?)\d*$/, 'sha3'), mac = !m[2] && /aws-crypto/.test(b.pkg);
    return one(mac ? get(HMACS, n) : hashOf(n)).map(([p]) => [p, 'integrity', 'hash class ' + m[1] + (mac ? ' HMAC' : '')]);
  }],
  // Cloudflare Workers' DigestStream, Bun's static CryptoHasher.hash, Expo's digest algorithms
  [/\bnew\s+(?:crypto\.)?DigestStream\(\s*|\bBun\.CryptoHasher\.hash\(\s*/g, (m, t, i) => {
    const vals = valuesOf(t, parts(t, i + m[0].length)[0]).map(hashOf).filter(Boolean);
    return (vals.length ? vals : ['unknown']).map((p) => [p, 'integrity', /Bun/.test(m[0]) ? 'Bun CryptoHasher.hash' : 'DigestStream']);
  }],
  [/\bCryptoDigestAlgorithm\.(SHA1|SHA256|SHA384|SHA512|MD5|MD4|MD2)\b/g, (m, t) => (imports(t, /^expo-crypto$/) ? [[hashOf(m[1]) ?? 'unknown', 'integrity', 'expo-crypto ' + m[1]]] : [])],
  // @noble/ciphers AES modes, with the key size the key shows
  [/(?<![\w$.])(gcm|cbc|ctr|siv|gcmsiv|aeskw|ecb|cfb|ofb)\(\s*/g, (m, t, i) => (from(t, m[1], /^@noble\/ciphers/) ? aes(bitsOf(t, parts(t, i + m[0].length)[0]), '@noble/ciphers AES-' + m[1].toUpperCase()) : [])],
  // HPKE (hpke-js): the KEM, KDF and AEAD of a cipher suite
  [/\b(?:KemId|KdfId|AeadId)\.(\w+)|\bnew\s+(Dhkem\w+|HkdfSha\d+|Aes(?:128|256)Gcm|Chacha20Poly1305|MlKem\d+|XWing|HybridkemX25519Kyber768)\(/g, (m, t) => (imports(t, /^@hpke\/|^hpke-js$/) ? HPKE.filter(([re]) => re.test(m[1] ?? m[2])).map(([, p]) => [p, 'confidentiality', 'HPKE ' + (m[1] ?? m[2])]) : [])],
  // a Content-Security-Policy hash source set from code (helmet, a header): an inline script or style pinned by its hash
  [/(["`])[^"`\n]{0,1000}?'sha(?:256|384|512)-[^"`\n]{0,1000}?\1/g, (m, t, i) => (/src|content-security-policy|contentsecuritypolicy|\bcsp\b/i.test(t.slice(Math.max(0, i - 200, t.lastIndexOf('\n', i)), i) + m[0]) ? csp(m[0]) : [])],
];

// an HTML page's own Content-Security-Policy, in a meta tag
export const PAGE_RULES = [
  [/<meta\b[^>]{0,3000}>/gi, (m) => (/http-equiv\s*=\s*["']?content-security-policy/i.test(m[0]) ? csp(m[0]) : [])],
];

// package.json: a dependency on a single-purpose package, a dependency pinned by a git commit, a script that runs a tool
export const inBlock = (t, i, re) => re.test(t.slice(Math.max(0, t.lastIndexOf('{', i) - 40), t.lastIndexOf('{', i)));
export const DEPS = /"(?:dev|peer|optional|bundled?)?[dD]ependencies"\s*:\s*$/;
export const MANIFEST_RULES = [
  [new RegExp(`"(${Object.keys(SOLO).map(esc).join('|')})"\\s*:\\s*"[^"\\n]{0,200}"`, 'g'), (m, t, i) => (inBlock(t, i, DEPS) ? [[SOLO[m[1]][0], SOLO[m[1]][1], 'depends on ' + m[1]]] : [])],
  [/"[@\w./-]{1,214}"\s*:\s*"[^"\n]{0,300}#[0-9a-f]{40}"/g, (m, t, i) => (inBlock(t, i, DEPS) ? [['git-sha1', 'integrity', 'dependency pinned by a git commit id']] : [])],
  [/"[\w:.-]{1,100}"\s*:\s*"([^"\n]{1,400})"/g, (m, t, i) => (inBlock(t, i, /"scripts"\s*:\s*$/) ? cmd(m[1]) : [])],
];

/** the rules, each reading only where it applies: code rules in code (in an HTML page, its script blocks), manifest rules
 *  in package.json */
export const RULES = [
  ...CODE_RULES.map(([re, fn]) => [re, (m, t, i, path) => { MEMO.path = path; const r = code(t, i, path) ? fn(m, t, i, path) : []; return r.length && declared(t, i, m) ? [] : r; }]),
  ...MANIFEST_RULES.map(([re, fn]) => [re, (m, t, i, path) => (/\.json$/i.test(path) ? fn(m, t, i, path) : [])]),
  ...PAGE_RULES.map(([re, fn]) => [re, (m, t, i, path) => (/\.html?$/i.test(path) ? fn(m, t, i, path) : [])]),
];

export default Object.freeze({ NAME, applies, RULES });
