// rules-more.mjs — the ecosystems no other module reads: Perl, Lua and OpenResty, Elixir, Erlang, Haskell and Dart, and
// their manifests (cpanfile and Makefile.PL, rockspecs, mix.exs, rebar.config and .app.src, .cabal and hpack's
// package.yaml, pubspec.yaml).
//   { NAME, applies(kind, path), RULES: [[regex (global), fn(match, text, index, path) → [[primitive, axis, via], ...]], ...] }
// It reads what each library is called with: a Perl module and the options its constructor takes, an OpenResty module
// bound by require and the method called on it, an Erlang :crypto, :public_key or :ssl call and its atoms, a Haskell
// type (Digest SHA256, AES256, HMAC SHA1), a Dart constructor or algorithm string. A name counts only in such a
// position: a match that starts in a doc block (POD, a heredoc, a Lua long string, an Elixir or Dart triple-quoted
// string) or inside a string literal (a log line, help text, a UI label) is words, not a use. An algorithm held in a
// constant, a module attribute, a macro (with parameters or without), a variable, a table field, a hash element or an
// enum value's field is read through its binding, and the value an Elixir pipe feeds a call is its first argument. Pure
// and total: tables are words split when the module loads, and every regex source is written so that this file, read by
// the scanner, shows nothing.
import { table, aesOf } from './lexicon.mjs';

export const NAME = 'more';
const C = 'confidentiality', I = 'integrity', ID = 'identity';
const S = String;
const get = (o, k) => (Object.hasOwn(o, k) ? o[k] : undefined);
const blank = (s) => s.replace(/[^\n]/g, ' ');
/** up(x) → capitals and digits only: 'SHA-256' → 'SHA256' */
const up = (x) => S(x).toUpperCase().replace(/[^A-Z0-9]/g, '');
/** norm(x) → a package name in one spelling: lower case, :: and runs of - _ . as one - */
export const norm = (x) => S(x).trim().toLowerCase().replace(/::|[-_.]+/g, '-');
/** tail(v) → the last name of an expression: 'hmac.ALGOS.SHA256' → 'SHA256', 'Crypt::Rijndael' → 'Rijndael' */
const tail = (v) => (/([\w-]+)[^\w-]*$/.exec(S(v)) ?? ['', ''])[1];

// ── which language a path is read as, and the kind the reader gives it ─────────────────────────────────────────────
const LANGS = [
  [/\.(?:pl|pm|t)$/, 'perl'], [/(?:^|\/)cpanfile$/, 'cpanfile'], [/\.rockspec$/, 'rockspec'], [/\.lua$/, 'lua'],
  [/(?:^|\/)mix\.exs$/, 'mix'], [/\.exs?$/, 'elixir'], [/(?:^|\/)rebar\.config$/, 'rebar'], [/\.app\.src$/, 'appsrc'],
  [/\.(?:erl|hrl|escript)$|(?:^|\/)sys\.config$/, 'erlang'], [/\.cabal$/, 'cabal'], [/\.hs$/, 'haskell'], [/\.dart$/, 'dart'],
  [/(?:^|\/)pubspec\.yaml$/, 'pubspec'], [/(?:^|\/)package\.yaml$/, 'hpack'],
];
/** langOf(path) → 'perl' | 'cpanfile' | 'lua' | 'rockspec' | 'elixir' | 'mix' | 'erlang' | 'rebar' | 'appsrc' | 'haskell' |
 *  'cabal' | 'dart' | 'pubspec' | 'hpack', or '' */
export const langOf = (path) => { const p = S(path).replace(/\\/g, '/').toLowerCase(); return (LANGS.find(([re]) => re.test(p)) ?? [0, ''])[1]; };
const KIND = table('perl:hash cpanfile:hash elixir:hash mix:hash pubspec:hash hpack:hash lua:dash rockspec:dash haskell:dash cabal:dash erlang:pct rebar:pct appsrc:pct dart:js');
/** applies(kind, path) → Perl, Lua, Elixir, Erlang, Haskell and Dart sources and their manifests, each read as its own kind */
export function applies(kind, path) { return get(KIND, langOf(path)) === S(kind); }

// ── what a text holds, worked out once per text ──────────────────────────────────────────────────────────────────────
const MEMO = { t: null, f: new Map() };
function once(t, key, make) {
  if (MEMO.t !== t) { MEMO.t = t; MEMO.f = new Map(); }
  if (!MEMO.f.has(key)) MEMO.f.set(key, make());
  return MEMO.f.get(key);
}
/** tri(t, q) → every block opened by three quotes q blanked to the next three (an Elixir or Erlang doc, a Dart string) */
function tri(t, q) {
  const qq = q + q + q;
  let out = '', at = 0;
  for (let i = t.indexOf(qq); i !== -1; i = t.indexOf(qq, at)) {
    const j = t.indexOf(qq, i + 3), end = j === -1 ? t.length : j + 3;
    out += t.slice(at, i) + blank(t.slice(i, end)); at = end;
  }
  return out + t.slice(at);
}
/** heredocs(t) → the body of every Perl heredoc blanked, to its terminator line (or to the end when it has none) */
function heredocs(t) {
  const re = /<<~?(?:[ \t]*(["'])([A-Za-z_]\w*)\1|([A-Za-z_]\w*))[^\n]*\n/g;
  let out = '', at = 0, m;
  while ((m = re.exec(t)) !== null) {
    const from = m.index + m[0].length, end = new RegExp(`^[ \\t]*${m[2] ?? m[3]}[ \\t]*$`, 'm').exec(t.slice(from));
    const to = end ? from + end.index : t.length;
    out += t.slice(at, from) + blank(t.slice(from, to)); at = to; re.lastIndex = to;
  }
  return out + t.slice(at);
}
/** longs(t) → every Lua long string [[ … ]] or [==[ … ]==] blanked */
function longs(t) {
  const re = /\[(=*)\[/g;
  let out = '', at = 0, m;
  while ((m = re.exec(t)) !== null) {
    const j = t.indexOf(']' + m[1] + ']', m.index), to = j === -1 ? t.length : j + m[1].length + 2;
    out += t.slice(at, m.index) + blank(t.slice(m.index, to)); at = to; re.lastIndex = to;
  }
  return out + t.slice(at);
}
/** quotes(t) → the inside of every Perl q{…} and qq{…} string blanked: to the bracket that closes it (nested), or the
 *  mark that repeats (q|…|), or the end of the text */
function quotes(t) {
  const re = /(?<![$@%&\w>-])qq?\s*([{([<|/!#])/g, pair = { '{': '}', '(': ')', '[': ']', '<': '>' };
  let out = '', at = 0, m;
  while ((m = re.exec(t)) !== null) {
    const open = m[1], close = pair[open] ?? open, from = m.index + m[0].length, br = new RegExp(`[\\${open}\\${close}]`, 'g');
    let d = 0, to = t.length, x;
    br.lastIndex = from;
    while ((x = br.exec(t)) !== null) {
      if (x[0] !== close) { d++; continue; }
      if (d === 0) { to = x.index; break; }
      d--;
    }
    out += t.slice(at, from) + blank(t.slice(from, to)); at = to; re.lastIndex = to;
  }
  return out + t.slice(at);
}
const DOCS = {
  perl: (t) => quotes(heredocs(t.replace(/^=[a-zA-Z][^]*?(?:^=cut\b[^\n]*|(?![^]))/gm, blank).replace(/^__(?:END|DATA)__\b[^]*/m, blank))),
  elixir: (t) => tri(tri(t, '"'), "'"), erlang: (t) => tri(t, '"'), dart: (t) => tri(tri(t, '"'), "'"), lua: longs,
};
// the string literals of each language: a quoted string runs to its quote or the end of its line; what a language
// writes with a quote that is not a string (an Erlang $" character, a Haskell 'c' character) is kept as code
const DQ = String.raw`"(?:[^"\\\n]|\\[^\n]?)*(?:"|(?=\n)|$)`, SQ = DQ.replace(/"/g, "'");
const STRS = {
  perl: new RegExp(`((?!))|${DQ}|${SQ}`, 'g'), elixir: new RegExp(`((?!))|${DQ}|${SQ}`, 'g'), lua: new RegExp(`((?!))|${DQ}|${SQ}`, 'g'),
  dart: new RegExp(`((?!))|${DQ}|${SQ}`, 'g'), erlang: new RegExp(`(\\$\\\\?[^\\n])|${DQ}`, 'g'), haskell: new RegExp(`('(?:\\\\[^\\n']{1,8}|[^'\\\\\\n])')|${DQ}`, 'g'),
};
const FAMILY = table('perl:perl elixir:elixir mix:elixir erlang:erlang lua:lua haskell:haskell dart:dart');
/** code(t, lang) → the text with its doc blocks and the inside of its string literals blanked (the opening quote kept) */
const docs = (t, lang) => once(t, 'docs ' + lang, () => (get(DOCS, get(FAMILY, lang)) ?? S)(t));
export const code = (t, lang) => once(t, 'code ' + lang, () => docs(t, lang).replace(get(STRS, get(FAMILY, lang)) ?? /(?!)/g, (m, keep) => (keep ? m : m[0] + blank(m.slice(1)))));
/** live(t, i, lang) → position i is code: not in a doc block, not inside a string literal */
export const live = (t, i, lang) => code(t, lang)[i] === t[i];
/** has(t, lang, re) → the code (docs and strings blanked) matches re, worked out once */
const has = (t, lang, re) => once(t, 'has ' + lang + re.source, () => re.test(code(t, lang)));

// ── reading a call ───────────────────────────────────────────────────────────────────────────────────────────────────
/** args(t, j) → the text from j to the bracket that closes the one opened just before j (at most 2000 characters) */
export function args(t, j) {
  const w = t.slice(j, j + 2000);
  let d = 0, k = 0;
  for (const c of w) {
    if ('([{'.includes(c)) d++;
    else if (')]}'.includes(c)) { if (d === 0) break; d--; }
    k++;
  }
  return w.slice(0, k);
}
/** split(a) → the top-level comma-separated parts of an argument list, strings and brackets kept whole */
export function split(a) {
  const out = [''];
  let d = 0;
  for (const tok of S(a).match(/"(?:[^"\\]|\\.)*"?|'(?:[^'\\]|\\.)*'?|[([{]|[)\]}]|,|[^"'()[\]{},]+/g) ?? []) {
    if (tok === ',' && d === 0) { out.push(''); continue; }
    d += '([{'.includes(tok) ? 1 : ')]}'.includes(tok) ? -1 : 0;
    out[out.length - 1] += tok;
  }
  return out.map((x) => x.trim());
}
/** literal(s, lang) → what a written value holds: a string, an atom (:sha256, :"tlsv1.2", an Erlang atom), a number */
function literal(s, lang) {
  const m = /^(?:<<)?"([^"\n]*)"(?:>>)?$|^'([^'\n]*)'$|^:"([^"\n]*)"$|^:([A-Za-z_]\w*)$|^(-?\d+)$/.exec(s);
  if (m) return m[1] ?? m[2] ?? m[3] ?? m[4] ?? m[5];
  return lang === 'erlang' && /^[a-z]\w*$/.test(s) ? s : undefined;
}
// how each language binds a name to a value: a Perl my/our/constant, an Elixir attribute, variable, keyword or
// one-line function, an Erlang macro (-define(N, v) or -define(N(), v)) or variable, an assignment elsewhere. A value
// is a literal, or a name with its call brackets or subscripts ($CFG{cipher}, $conf->{alg}, conf["mode"], opts[:digest]).
const VALUE = String.raw`(<<"[^"\n]{0,80}">>|"[^"\n]{0,120}"|'[^'\n]{0,120}'|:"[^"\n]{1,60}"|(?::|[$@?])?[A-Za-z_](?:[\w.:]*\w)?[?!]?(?:\([^()\n]{0,120}\)|(?:->)?\{[^{}\n]{0,60}\}|\[[^[\]\n]{0,60}\])*|-?\d+)`;
const BIND = {
  perl: (n, v) => `(?:\\$|\\b)${n}\\s*(?:=(?![=~>])|=>|,)\\s*${v}`,
  elixir: (n, v) => `(?:@${n}\\s+|\\b${n}\\s*(?:=(?![=~>])|:\\s|\\\\\\\\)\\s*|\\bdefp?\\s+${n}(?:\\(\\s*\\))?\\s*,\\s*do:\\s*)${v}`,
  erlang: (n, v) => `(?:-define\\(\\s*${n}\\s*(?:\\(\\s*\\))?\\s*,\\s*|\\b${n}\\s*=(?![=:<>])\\s*|\\b${n}\\(\\)\\s*->\\s*)${v}`,
};
const binder = (lang) => get(BIND, get(FAMILY, lang)) ?? ((n, v) => `\\b${n}\\s*(?:=(?![=>])|:(?!:))\\s*${v}`);
// a name, read through what it is bound to: never the last argument of a call that has arguments
const bindOf = (t, lang, s) => {
  const n = /^[^(]*?([A-Za-z_]\w*)(?:\(\s*\))?\W*$/.exec(s);
  if (!n) return undefined;
  return once(t, 'bind ' + lang + ' ' + n[1], () => (new RegExp(binder(lang)(n[1], VALUE)).exec(docs(t, lang)) ?? [])[1]);
};
/** raw(t, lang, e) → what a value is: a list, map or tuple written in place, or the one a name is bound to, read whole
 *  (-define(GROUPS, [...]), @ciphers [...], groups = {...}, my @groups = (...), ~w(...)), else its value */
function raw(t, lang, e) {
  const x = S(e ?? '').trim(), n = /^[?@$]?([A-Za-z_]\w*)(?:\(\s*\))?$/.exec(x), d = docs(t, lang);
  const b = n ? once(t, 'raw ' + lang + ' ' + n[1], () => new RegExp(binder(lang)(n[1], '(~[wW][([{]|[%#]?\\{|[[(])')).exec(d)) : null;
  return /^[[{(%#~]/.test(x) ? x : b ? b[1] + args(d, b.index + b[0].length) : S(val(t, lang, x));
}
/** deep(t, l, x) → a list or tuple written in a call, with each of its parts read through its binding as well (a list or a
 *  value; a part bound to what a call returns is not that call's arguments) */
const deep = (t, l, x) => { const s = S(x); return s + ' ' + split(s.replace(/^\s*[[{]|[\]}]\s*$/g, '')).map((y) => raw(t, l, y)).filter((r) => !/^[^[{(%#~][^]*\(/.test(r)).join(' '); };
/** refs(t, l, s) → what the macros (?GROUPS), attributes and arrays (@ciphers) written in s are bound to, and the names
 *  its groups settings are given */
const refs = (t, l, s) => [...S(s).matchAll(/[?@][A-Za-z_]\w*(?:\(\s*\))?|\b(?:supported_groups|eccs)\b\W{1,4}([A-Za-z_]\w*(?:\(\s*\))?)/g)].map((m) => raw(t, l, m[1] ?? m[0])).join(' ');

// a member read from a structure the same file sets, per language; undefined when s is not such a member
/** plField(t, s) → a Perl hash element: $CFG{cipher} from our %CFG = (cipher => ...), $conf->{digest} from my $conf =
 *  { ... }, CFG->{alg} from use constant CFG => { ... } */
function plField(t, s) {
  const m = /^\$?(\w+)\s*(?:->\s*)?\{\s*(['"]?)(\w+)\2\s*\}$/.exec(s), d = docs(t, 'perl');
  const b = m ? new RegExp(`\\b${m[1]}\\s*(?:=(?![=~>])|=>)\\s*[({]`).exec(d) : null;
  return b ? opt(args(d, b.index + b[0].length), m[3]) : undefined;
}
/** luaField(t, s) → a table field: conf.key_bits from local conf = { key_bits = 128 }, M.config.mode from M.config =
 *  { mode = "gcm" }, conf["mode"] the same, a field of a table inside the table */
function luaField(t, s) {
  const p = S(s).replace(/\[\s*(["'])([\w-]+)\1\s*\]/g, '.$2').split('.'), d = docs(t, 'lua');
  const at = (n) => { const b = new RegExp(`\\b${p.slice(0, n).join('\\s*\\.\\s*')}\\s*=\\s*\\{`).exec(d); return b ? p.slice(n).reduce((o, k) => (o === undefined ? o : opt(o, k)), '{' + args(d, b.index + b[0].length) + '}') : undefined; };
  return /^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+$/.test(p.join('.')) ? at(2) ?? at(1) : undefined;
}
/** exField(t, s) → a key of the keyword list or map a module attribute holds: @opts[:digest], @cfg.cipher */
function exField(t, s) {
  const m = /^@(\w+)(?:\[\s*:(\w+)\s*\]|\.(\w+))$/.exec(s);
  return m ? opt(raw(t, 'elixir', '@' + m[1]), m[2] ?? m[3]) : undefined;
}
/** erlField(t, s) → what a macro with parameters stands for: -define(ALG(Kind), sha256) for ?ALG(x), and a body that is
 *  one of its parameters read as the argument given for it */
function erlField(t, s) {
  const m = /^\?([A-Za-z_]\w*)\s*\(([^]*)\)$/.exec(s);
  const d = m ? new RegExp(`-define\\(\\s*${m[1]}\\s*\\(([^()]*)\\)\\s*,\\s*${VALUE}`).exec(docs(t, 'erlang')) : null;
  if (!d) return undefined;
  const k = split(d[1]).indexOf(d[2]);
  return k === -1 ? d[2] : split(m[2])[k];
}
/** dartField(t, s) → an enum value's field (Curve.k1.id from enum Curve { k1('secp256k1'); const Curve(this.id); }, or
 *  k1(id: '…')), an enum value's name (Curve.secp256k1.name), a field of a name bound to an enum value */
function dartField(t, s) {
  const m = /^([A-Za-z_]\w*)\.([A-Za-z_]\w*)(?:\.([A-Za-z_]\w*))?$/.exec(s);
  if (!m) return undefined;
  if (m[3] === undefined) { const b = S(bindOf(t, 'dart', m[1])); return /^[A-Z]\w*\.\w+$/.test(b) ? b + '.' + m[2] : undefined; }
  const d = docs(t, 'dart'), e = new RegExp(`\\benum\\s+${m[1]}\\b[^{]*\\{`).exec(d), body = e ? args(d, e.index + e[0].length) : '';
  const item = new RegExp(`(?:^|[\\s,])${m[2]}\\s*\\(`).exec(body), a = item ? args(body, item.index + item[0].length) : '';
  const at = split((new RegExp(`\\b${m[1]}\\s*\\(([^()]*)\\)`).exec(body) ?? [])[1] ?? '').findIndex((x) => new RegExp(`(?:^|\\s)this\\.${m[3]}$`).test(x));
  return opt(a, m[3]) ?? split(a)[at] ?? (m[3] === 'name' ? "'" + m[2] + "'" : undefined);
}
const FIELD = { perl: plField, lua: luaField, elixir: exField, erlang: erlField, dart: dartField };
const NOFIELD = () => undefined;
/** val(t, lang, e) → what an argument holds: its literal, else the literal of the member or name it is bound to (three
 *  steps at most), else the default an Application.get_env / compile_env / Keyword.get call gives, else the expression */
export function val(t, lang, e) {
  let s = S(e ?? '').trim();
  for (const step of [1, 2, 3]) {
    const l = literal(s, lang);
    if (l !== undefined) return l;
    const d = /^(?:Application\.(?:get|fetch|compile)_env!?|Keyword\.get|Map\.get|application:get_env|proplists:get_value|maps:get)\s*\(([^]*)\)$/.exec(s);
    const b = d ? split(d[1])[2] : (get(FIELD, get(FAMILY, lang)) ?? NOFIELD)(t, s) ?? bindOf(t, lang, s);
    if (b === undefined) return s;
    s = b.trim();
  }
  return literal(s, lang) ?? s;
}

// ── names ────────────────────────────────────────────────────────────────────────────────────────────────────────────
const INTEG = /^(?:sha|md5|blake|hmac)/, CONF = /^(?:aes|chacha|xsalsa|nacl-box|x25519|x448|ml-kem|dh|ecdh|rc4|des|3des|tls|bcrypt|argon2|scrypt|pbkdf2|hkdf|rsa-oaep|private)/;
/** axisOf(p) → integrity for hashes and MACs, confidentiality for ciphers, agreement, TLS, KDFs and key files, else identity */
export const axisOf = (p) => (INTEG.test(p) ? I : CONF.test(p) ? C : ID);
/** h(p, via, axis) → one hit; via never carries an opening bracket */
const h = (p, via, axis) => [p, axis ?? axisOf(p), S(via).replace(/[(\n]/g, ' ').slice(0, 80)];
const hs = (ps, via, axis) => ps.filter(Boolean).map((p) => h(p, via, axis));
const HASH = table('MD5:md5 SHA:sha1 SHA1:sha1 SHA224:sha-256 SHA256:sha-256 SHA384:sha-384 SHA2:sha-256 BLAKE3:blake3');
/** hashOf(x) → the hash an algorithm name stands for (SHA-1, MD5, the SHA-2s, SHA-3, BLAKE2, BLAKE3), else undefined */
export const hashOf = (x) => { const n = up(tail(x)); return get(HASH, n) ?? (/^SHA512/.test(n) ? 'sha-512' : /^(?:SHA3|SHAKE)/.test(n) ? 'sha3' : /^BLAKE2/.test(n) ? 'blake2' : undefined); };
const HMAC = table('MD5:hmac-md5 SHA:hmac-sha1 SHA1:hmac-sha1 SHA224:hmac-sha256 SHA256:hmac-sha256 SHA384:hmac-sha384 SHA512:hmac-sha512 SHA2:hmac-sha256');
/** hmacOf(x) → HMAC over that hash, else undefined */
export const hmacOf = (x) => get(HMAC, up(tail(x)).replace(/^HMAC/, ''));
/** pbk(x) → PBKDF2 over that digest: SHA-1 (also MD5, and none named), a SHA-2 or SHA-3, else unknown */
export const pbk = (x) => { const n = up(tail(x)).replace(/^HMAC/, ''); return /^(?:SHA1?|MD5)?$/.test(n) ? 'pbkdf2-sha1' : /^SHA\d/.test(n) ? 'pbkdf2-sha256' : 'unknown'; };
/** cipherName(x) → the cipher a name stands for (aes_256_cbc, AES/CBC, Crypt::Rijndael, des_ede3, rc4, chacha20), else undefined */
export function cipherName(x) {
  const n = S(x).toLowerCase().replace(/_/g, '-'), a = /^(?:aes|rijndael)\D*?(128|192|256)/.exec(n);
  if (a) return aesOf(a[1]);
  if (/^(?:aes|rijndael)/.test(n)) return 'aes-unknown';
  if (/^(?:des-?ede|des3|3des|tripledes|desede|tdea)/.test(n)) return '3des';
  if (/^des/.test(n)) return 'des';
  if (/^(?:rc4|arcfour|arc4)/.test(n)) return 'rc4';
  return /^x?chacha20/.test(n) ? 'chacha20-poly1305' : undefined;
}
const CURVE = table('P256:p-256 P256R1:p-256 SECP256R1:p-256 PRIME256V1:p-256 NISTP256:p-256 P384:p-384 P384R1:p-384 SECP384R1:p-384 NISTP384:p-384 P521:p-521 P521R1:p-521 SECP521R1:p-521 NISTP521:p-521 SECP256K1:secp256k1 P256K1:secp256k1 X25519:x25519 CURVE25519:x25519 X448:x448 CURVE448:x448 ED25519:ed25519 EDWARDS25519:ed25519 ED448:ed448');
/** curveOf(x) → the curve a name stands for (prime256v1, :secp256r1, SEC_p256r1, Curve_P256R1, ECCurve_secp256k1), else undefined */
export const curveOf = (x) => get(CURVE, up(x).replace(/^(?:SEC|CURVE|ECCURVE)(?=[PSXE])/, ''));
const JOSE = table('RSAOAEP:rsa-oaep RSAOAEP256:rsa-oaep RSAOAEP384:rsa-oaep RSAOAEP512:rsa-oaep RSA15:rsa-pkcs1 A128KW:aes-128 A192KW:aes-192 A256KW:aes-256 A128GCMKW:aes-128 A192GCMKW:aes-192 A256GCMKW:aes-256 A128GCM:aes-128 A192GCM:aes-192 A256GCM:aes-256 A128CBCHS256:aes-128:hmac-sha256 A192CBCHS384:aes-192:hmac-sha384 A256CBCHS512:aes-256:hmac-sha512 EDDSA:jwt-eddsa ED25519:jwt-eddsa ED448:jwt-eddsa');
/** jose(x) → what a JOSE algorithm name stands for: a JWT signature, a JWE key wrap or content cipher */
export function jose(x) {
  const n = up(x), s = /^(HS|RS|ES|PS)(?:256|384|512)K?$/.exec(n);
  if (s) return ['jwt-' + s[1].toLowerCase()];
  if (/^ECDHES/.test(n)) return ['ecdh'];
  if (/^PBES2HS/.test(n)) return ['pbkdf2-sha256'];
  return [].concat(get(JOSE, n) ?? []);
}
const jwt = (names, via) => names.flatMap((x) => jose(x).map((p) => h(p, via + ' ' + S(x).slice(0, 20), /^jwt/.test(p) ? ID : undefined)));
/** strs(s) → the text of each string literal written in s */
const strs = (s) => [...S(s).matchAll(/"((?:[^"\\\n]|\\.){0,300})"|'((?:[^'\\\n]|\\.){0,300})'/g)].map((m) => m[1] ?? m[2]);
/** opt(a, key) → the value written for a key in an argument list or a table (key => v, key: v, key = v, {key, v}) */
const opt = (a, key) => (new RegExp(`(?:^|[\\s,({\\[])['"]?-?:?${key}['"]?\\s*(?:=>|=(?!=)|:(?!:)|,)\\s*(\\[[^\\]]{0,300}\\]|\\{[^}]{0,300}\\}|${VALUE.slice(1, -1)})`).exec(S(a)) ?? [])[1];

// AES whose size the call does not show takes the one key size the file makes its keys at (a key named so, from a
// random generator or a length option, at 16, 24 or 32 bytes); two sizes, or none, leave it unknown
const KEYSZ = /\b\w*key\w*\s*(?:=>?|:|<-)\s*[^\n;]{0,80}?\b(?:strong_rand_bytes|random_bytes|rand_bytes|urandom|nextBytes|fromSecureRandom|fromLength|Uint8List|getRandomBytes|randomBytes)\s*\(\s*(16|24|32)\s*\)|\b-?(?:keysize|key_?size|key_?len(?:gth)?|key_?bytes|secretKeyLength)['"]?\s*(?:=>|=|:)\s*(16|24|32)\b/gi;
const keySize = (t) => once(t, 'keysize', () => { const s = new Set([...t.matchAll(KEYSZ)].map((m) => m[1] ?? m[2])); return s.size === 1 ? aesOf(S(Number([...s][0]) * 8)) : 'aes-unknown'; });
const sized = (t, p) => (p === 'aes-unknown' ? keySize(t) : p);

// ── private keys and certificates loaded from files ──────────────────────────────────────────────────────────────────
/** keyPath(s) → a path inside the repository to a private key file: relative, no variable in it, a key file's name */
export const keyPath = (s) => !/^(?:\/|~|[A-Za-z]:[\\/]|\\\\|[a-z]+:\/\/)|\$\{|\$[A-Za-z_]|#\{|%[A-Z_]+%|\s/.test(S(s)) && (/^(?!.*pub(?:lic)?[_.-]?key)(?:.*key[\w.-]*\.pem|.*priv[\w.-]*\.pem|.*\.key|.*\.p8|.*id_(?:rsa|ed25519|ecdsa|dsa))$/i.test(S(s).split(/[\\/]/).pop()) || /(?:^|[\\/])(?:keys?|private|secrets?)[\\/](?![^\\/]*(?:pub|cert|crt|chain|bundle|ca[._-]))[^\\/]+\.pem$/i.test(S(s)));
// what loads a key from a file on its line: a setting or call named for a key, or a file read
const LOADS = /(?:key|priv|pem|private|identity)\w*['"]?\s*(?:=>|=|:|,|\()\s*(?:[$@]?[\w.]+\s*,\s*)?$/i;
const READS = /\b(?:File\.read!?|File\.open|File\.stream!|io\.open|open|read_file|slurp|path|readFile\w*|readAsString\w*|readAsBytes\w*|loadString|load|Path\.(?:join|expand)|app_dir|priv_dir|file:read_file|filename:join|File|credentialLoadX509\w*|tlsSettings\w*|readKeyFile|readSignedObject|new_private_key|from_pem_file|import_key|auth_publickey|new)\s*[(\s]/;
const ENV = /\b(?:get_env|getenv|fetch_env|System\.env|environment|ENV)\b/;
const keyFile = (t, i, lit, via) => {
  const line = t.slice(t.lastIndexOf('\n', i) + 1, i);
  return keyPath(lit) && (LOADS.test(line) || READS.test(line)) && !ENV.test(line) ? [h('private-key-file', via, C)] : [];
};

// ── single-purpose libraries, by package or module name (norm): a manifest that declares one, or code that loads one,
// relies on that primitive; a general crypto library (CryptX, Crypt::CBC, Crypt::JWT, jose, joken, x509, plug_crypto,
// comeonin, crypto, cryptography, pointycastle, encrypt, cryptonite, luaossl, lua-resty-openssl) is not a use ─────────
const DEPS = table([
  // Perl (CPAN)
  'digest-md5:md5 digest-perl-md5:md5 digest-sha1:sha1 digest-sha256:sha-256 digest-sha3:sha3 digest-blake2:blake2 crypt-digest-md5:md5 crypt-digest-sha1:sha1 crypt-digest-sha256:sha-256 crypt-digest-sha384:sha-384 crypt-digest-sha512:sha-512 crypt-digest-sha3-256:sha3 crypt-digest-sha3-512:sha3 crypt-digest-blake2b-256:blake2 crypt-digest-blake2s-256:blake2',
  'digest-hmac-sha1:hmac-sha1 digest-hmac-md5:hmac-md5 crypt-des:des crypt-des-ede3:3des crypt-tripledes:3des crypt-rc4:rc4 crypt-rc4-xs:rc4 crypt-rijndael:aes-unknown crypt-openssl-aes:aes-unknown crypt-cipher-aes:aes-unknown crypt-authenc-chacha20poly1305:chacha20-poly1305',
  'crypt-openssl-rsa:rsa crypt-rsa:rsa crypt-pk-rsa:rsa crypt-openssl-dsa:dsa crypt-dsa:dsa crypt-pk-dsa:dsa crypt-pk-dh:dh crypt-dh:dh crypt-dh-gmp:dh crypt-openssl-ec:ecdsa crypt-openssl-ecdsa:ecdsa crypt-pk-ecc:ecdsa crypt-ed25519:ed25519 crypt-pk-ed25519:ed25519 crypt-curve25519:x25519 crypt-pk-x25519:x25519 bitcoin-crypto:secp256k1',
  'crypt-eksblowfish-bcrypt:bcrypt crypt-bcrypt:bcrypt authen-passphrase-blowfishcrypt:bcrypt crypt-argon2:argon2 crypt-scryptkdf:scrypt crypt-pbkdf2:pbkdf2-sha1 crypt-passwdmd5:md5 authen-passphrase-md5crypt:md5',
  'crypt-openpgp:pgp gnupg-interface:pgp crypt-gpg:pgp mail-gnupg:pgp gnupg:pgp crypt-openssl-x509:x509-classic crypt-x509:x509-classic crypt-openssl-pkcs10:x509-classic crypt-openssl-ca:x509-classic',
  // Elixir and Erlang (Hex), Lua (LuaRocks), Haskell (Hackage), Dart (pub)
  'bcrypt-elixir:bcrypt bcrypt:bcrypt erlpass:bcrypt argon2-elixir:argon2 argon2:argon2 pbkdf2-elixir:pbkdf2-sha256 pbkdf2:pbkdf2-sha1 ed25519:ed25519 curve25519:x25519 ex-secp256k1:secp256k1 libsecp256k1:secp256k1 curvy:secp256k1 blake3:blake3 blake2:blake2 eblake2:blake2 rsa-ex:rsa sha3:sha3 scrypt:scrypt',
  'lua-argon2:argon2 md5:md5 sha1:sha1 lua-resty-rsa:rsa',
  'cryptohash-md5:md5 cryptohash-sha1:sha1 cryptohash-sha256:sha-256 cryptohash-sha512:sha-512 puremd5:md5 rsa:rsa ed25519-donna:ed25519 secp256k1-haskell:secp256k1',
  'dbcrypt:bcrypt flutter-bcrypt:bcrypt dargon2:argon2 dargon2-flutter:argon2 dargon2-core:argon2 ed25519-edwards:ed25519 ed25519-hd-key:ed25519 x25519:x25519 fast-rsa:rsa',
].join(' '));
/** dep(name) → the primitive a single-purpose library stands for, else undefined */
export const dep = (name) => get(DEPS, norm(name));
/** deps(names, via) → a hit for each single-purpose library named; a password library keeps secrets (confidentiality) */
const deps = (names, via) => names.flatMap((n) => { const p = dep(n); return p ? [h(p, via + ' ' + S(n).trim().slice(0, 50), /passwd|passphrase/i.test(n) ? C : undefined)] : []; });

/** on(langs, re, fn) → a rule for those languages that answers only where its match starts in code */
const on = (langs, re, fn) => [re, (m, t, i, path) => { const l = langOf(path); return langs.test(l) && live(t, i, l) ? fn(m, t, i, l) : []; }];
/** man(langs, re, fn) → a manifest rule: those files only, comments already blanked by the reader */
const man = (langs, re, fn) => [re, (m, t, i, path) => { const l = langOf(path); return langs.test(l) ? fn(m, t, i, l) : []; }];
/** block(t, i) → the bracketed list or table position i sits in (the text between its brackets, at most 3000 characters
 *  back), or the line it is on when no bracket holds it */
export function block(t, i) {
  const w = t.slice(Math.max(0, i - 3000), i);
  let d = 0, k = w.length;
  for (const c of [...w].reverse()) {
    if (')]}'.includes(c)) d++;
    else if ('([{'.includes(c)) { if (d === 0) return w.slice(k) + args(t, i); d--; }
    k--;
  }
  return w.split('\n').pop() + t.slice(i).split('\n')[0];
}
const HYBRID = /mlkem|kyber/i;
/** tls(t, i, via, l) → a TLS setting: one hybrid entry when its list offers ML-KEM (written there, or in a macro, attribute
 *  or name the list reads), else the classic handshake it pins */
const tls = (t, i, via, l) => { const b = block(t, i); return [h(HYBRID.test(b + refs(t, l, b)) ? 'tls-pq-hybrid' : 'tls-classic', via, C)]; };
/** vars(t, lang, re) → each variable a file binds to a value made by re (a constructor), with the name of what made it */
const vars = (t, lang, re) => once(t, 'vars ' + re.source, () => new Map([...docs(t, lang).matchAll(new RegExp(`[$]?([A-Za-z_]\\w*)\\s*=\\s*(?:new\\s+)?(${re.source})`, 'g'))].map((m) => [m[1], m[2]])));

// ── Perl ─────────────────────────────────────────────────────────────────────────────────────────────────────────────
const PERL = /^perl$/;
const NOTSUB = (t, i) => !/\bsub\s+$/.test(t.slice(Math.max(0, i - 12), i));
/** plFn(f) → the primitive a Perl digest function stands for: sha256_hex, hmac_sha1, md5_base64, md5_sum, hmac_sha1_sum */
const plFn = (f) => { const m = /^(hmac_)?(sha(?:1|224|256|384|512|512224|512256|3_\d+)|md5)(?:_hex|_base64|_b64u?|_sum|_bytes)?$/.exec(f); return m ? (m[1] ? hmacOf(m[2]) : hashOf(m[2])) : undefined; };
const DIGESTS = /\b(?:Digest::(?:SHA|MD5|SHA1|SHA3|HMAC_SHA1|HMAC_MD5)|Crypt::Digest|Mojo::Util)\b/;
/** digestNew(mod, a, t) → the hash an OO digest is made for: Digest::SHA->new(256), Digest->new('SHA-1'), Crypt::Digest::SHA256 */
function digestNew(mod, a, t) {
  const v = val(t, 'perl', split(a)[0]), arg = /^\d+$/.test(v) ? 'SHA' + v : v;
  if (/^Digest::SHA(?:::PurePerl)?$/.test(mod)) return a.trim() ? hashOf(arg) ?? 'unknown' : 'sha1';
  if (/^(?:Digest|Crypt::Digest)$/.test(mod)) return hashOf(arg) ?? 'unknown';
  return hashOf(mod.replace(/^Digest::/, ''));
}
const PKCLS = /Crypt::OpenSSL::RSA|Crypt::PK::(?:RSA|ECC|Ed25519|X25519|DSA|DH)|Crypt::OpenPGP|GnuPG::Interface|Mail::GnuPG|Crypt::GPG/;
const PSS = (t) => has(t, 'perl', /->\s*use_pkcs1_pss_padding\b/);
/** pkCall(cls, method, a, t) → what a method of a Perl key object does: encrypt, sign, agree or make a key */
function pkCall(cls, method, a, t) {
  const p = split(a), pad = (k) => S(val(t, 'perl', p[k] ?? '')).toLowerCase();
  if (cls === 'Crypt::OpenSSL::RSA') {
    if (/^(?:encrypt|decrypt)$/.test(method)) return [h(has(t, 'perl', /->\s*use_pkcs1_padding\b/) ? 'rsa-pkcs1' : 'rsa-oaep', 'Crypt::OpenSSL::RSA ' + method, C)];
    return [h(/^(?:sign|verify)$/.test(method) && PSS(t) ? 'rsa-pss' : 'rsa-pkcs1', 'Crypt::OpenSSL::RSA ' + method, ID)];
  }
  if (cls === 'Crypt::PK::RSA') {
    if (/^(?:encrypt|decrypt)$/.test(method)) return [h(pad(1) === 'v1.5' ? 'rsa-pkcs1' : pad(1) === 'none' ? 'rsa' : 'rsa-oaep', 'Crypt::PK::RSA ' + method, C)];
    return [h(/^(?:sign|verify)_/.test(method) ? (pad(2) === 'v1.5' ? 'rsa-pkcs1' : 'rsa-pss') : 'rsa', 'Crypt::PK::RSA ' + method, ID)];
  }
  if (cls === 'Crypt::PK::ECC') {
    const agree = has(t, 'perl', /\bshared_secret\b/), c = curveOf(val(t, 'perl', p[0] ?? ''));
    if (method === 'generate_key') return hs([c ?? (agree ? 'ecdh' : 'ecdsa')], 'Crypt::PK::ECC ' + p[0], agree ? C : ID);
    return [method === 'shared_secret' ? h('ecdh', 'Crypt::PK::ECC shared_secret', C) : h('ecdsa', 'Crypt::PK::ECC ' + method, ID)];
  }
  const own = dep(cls);
  return [h(own, cls + ' ' + method, own === 'pgp' && /crypt/.test(method) ? C : undefined)];
}
const PKFN = table('rsa:rsa ecc:ecdsa ed25519:ed25519 x25519:x25519 dsa:dsa dh:dh');
// Crypt::CBC: the cipher it is built on, the key size it is told, and the key derivation its passphrase goes through
const CBC_KDF = table('opensslv1:md5 opensslv2:sha-256');
function cbc(a, t) {
  const v = (k) => { const x = opt(a, k); return x === undefined ? undefined : S(val(t, 'perl', x)); }, two = split(a);
  const named = /=>/.test(a), cipher = named ? v('cipher') ?? 'Crypt::Cipher::AES' : val(t, 'perl', two[1] ?? 'AES');
  const c = cipherName(S(cipher).replace(/^(?:Crypt::)?(?:OpenSSL::|Cipher::)?/, ''));
  const ks = named ? v('keysize') : undefined, size = /^(?:16|24|32)$/.test(ks) ? aesOf(S(Number(ks) * 8)) : 'aes-unknown';
  const kdf = named ? v('pbkdf') : undefined, hasher = named ? v('hasher') ?? 'HMACSHA2' : '';
  const k = kdf === 'pbkdf2' ? pbk(hasher) : get(CBC_KDF, S(kdf));
  return [...(c ? [h(c === 'aes-unknown' ? sized(t, size) : c, 'Crypt::CBC ' + S(cipher).slice(0, 40), C)] : []), ...(k ? [h(k, 'Crypt::CBC key derivation ' + kdf, C)] : [])];
}
/** cryptOf(s) → the scheme a crypt(3) salt names: $1$ MD5, $5$ SHA-256, $6$ SHA-512, $2b$ bcrypt */
const CRYPT = table('1:md5 5:sha-256 6:sha-512 2:bcrypt 2a:bcrypt 2b:bcrypt 2x:bcrypt 2y:bcrypt');
const cryptOf = (s) => { const m = /^\\?\$(2[abxy]?|1|5|6)\\?\$/.exec(S(s)); return m ? get(CRYPT, m[1]) : undefined; };
const PL_VALUE = new RegExp(`^\\s*${VALUE}`);
const plValue = (t, j) => (PL_VALUE.exec(t.slice(j, j + 300)) ?? [])[1];

const PERL_RULES = [
  // modules loaded, and the digest functions a use line imports
  on(PERL, /^[ \t]*(?:use|require)[ \t]+([A-Z]\w*(?:::\w+)+)\b([^;\n]*)/gm, (m) => {
    const p = dep(m[1]), q = /\bqw\s*[([{/]([^)\]}/]*)/.exec(m[2]), names = [...(q ? q[1].split(/\s+/) : []), ...strs(m[2])];
    return [...(p && p !== 'aes-unknown' ? deps([m[1]], 'Perl') : []), ...names.filter(plFn).map((f) => h(plFn(f), 'Perl ' + m[1] + ' ' + f))];
  }),
  // Digest::SHA, Digest::MD5, Crypt::Digest and Mojo::Util functions: qualified, or imported by the file
  on(PERL, /(?<![$@%&>:\w])(Digest::(?:SHA(?:::PurePerl)?|SHA1|SHA3|MD5|HMAC_SHA1|HMAC_MD5)::|Crypt::Digest::\w+::|Mojo::Util::)?((?:hmac_)?(?:sha(?:1|224|256|384|512|512224|512256|3_224|3_256|3_384|3_512)|md5)(?:_hex|_base64|_b64u?|_sum|_bytes)?)\b(?=\s*[($@'"\\])/g,
    (m, t, i) => ((m[1] || has(t, 'perl', DIGESTS)) && NOTSUB(t, i) ? [h(plFn(m[2]), 'Perl ' + m[2])] : [])),
  on(PERL, /\b(Digest::(?:SHA(?:::PurePerl)?|SHA1|SHA256|SHA3|MD5|BLAKE2\w*|BLAKE3)|Crypt::Digest(?:::\w+)?|Digest)\s*->\s*new\b(\s*\()?/g,
    (m, t, i) => [h(digestNew(m[1], m[2] ? args(t, i + m[0].length) : '', t), m[1] + ' new', I)]),
  on(PERL, /\bnew\s+(Digest::(?:SHA(?:::PurePerl)?|SHA1|SHA256|SHA3|MD5|BLAKE2\w*)|Crypt::Digest(?:::\w+)?)\b(\s*\()?/g,
    (m, t, i) => [h(digestNew(m[1], m[2] ? args(t, i + m[0].length) : '', t), m[1] + ' new', I)]),
  on(PERL, /\b(Digest::HMAC_SHA1|Digest::HMAC_MD5|Digest::HMAC|Crypt::Mac::HMAC)\s*->\s*new\s*\(/g, (m, t, i) => {
    const p = split(args(t, i + m[0].length)), x = /_(SHA1|MD5)$/.exec(m[1]);
    return [h((x ? hmacOf(x[1]) : hmacOf(val(t, 'perl', p[m[1] === 'Digest::HMAC' ? 1 : 0] ?? ''))) ?? 'unknown', m[1], I)];
  }),
  on(PERL, /(?<![$@%&>:\w])(Crypt::Mac::HMAC::|Digest::HMAC::)?hmac(?:_hex|_b64u?)?\s*\(/g, (m, t, i) => {
    const crypt = /Crypt/.test(m[1] ?? '') || has(t, 'perl', /\bCrypt::Mac::HMAC\b/), digest = /Digest/.test(m[1] ?? '') || has(t, 'perl', /\bDigest::HMAC\b/);
    const p = split(args(t, i + m[0].length));
    return crypt ? [h(hmacOf(val(t, 'perl', p[0])) ?? 'unknown', 'Crypt::Mac::HMAC', I)] : digest ? [h(hmacOf(p[2] ?? 'md5') ?? 'unknown', 'Digest::HMAC', I)] : [];
  }),
  // ciphers
  on(PERL, /\bCrypt::CBC\s*->\s*new\s*\(|\bnew\s+Crypt::CBC\s*\(/g, (m, t, i) => cbc(args(t, i + m[0].length), t)),
  on(PERL, /\b(new\s+)?(Crypt::(?:Rijndael|OpenSSL::AES|Cipher::AES|Cipher::DES_EDE|Cipher::DES|DES_EDE3|DES|TripleDES|RC4(?:::XS)?|Cipher|Mode::\w+|AuthEnc::\w+))\b(\s*->\s*new\b)?(\s*\()?/g, (m, t, i) => {
    if (!(m[1] || m[3])) return [];
    const mod = m[2], a = split(m[4] ? args(t, i + m[0].length) : '');
    const c = /^Crypt::(?:Cipher|Mode::\w+|AuthEnc::(?:GCM|CCM|EAX|OCB))$/.test(mod) ? cipherName(val(t, 'perl', a[0])) : /ChaCha/.test(mod) ? 'chacha20-poly1305' : cipherName(mod.replace(/^Crypt::(?:OpenSSL::|Cipher::)?/, ''));
    return c ? [h(sized(t, c), mod, C)] : [];
  }),
  on(PERL, /(?<![$@%&>:\w])(gcm|ccm|eax|ocb|chacha20poly1305)_(?:encrypt_authenticate|decrypt_verify)\s*\(/g,
    (m, t, i) => { const c = m[1] === 'chacha20poly1305' ? 'chacha20-poly1305' : cipherName(val(t, 'perl', split(args(t, i + m[0].length))[0])); return c ? [h(sized(t, c), 'CryptX ' + m[1], C)] : []; }),
  on(PERL, /(?<![$@%&>:\w])RC4\s*\(/g, (m, t) => (has(t, 'perl', /\bCrypt::RC4\b/) ? [h('rc4', 'Crypt::RC4', C)] : [])),
  // public keys: constructors, the padding and hash a key object is set to, and its methods
  on(PERL, /\b(Crypt::OpenSSL::RSA|Crypt::PK::(?:RSA|ECC|Ed25519|X25519|DSA|DH)|Crypt::RSA(?:::(?:ES|SS)::\w+)?|Crypt::OpenSSL::(?:DSA|EC|ECDSA|X509|PKCS10|CA)|Crypt::X509|Crypt::OpenPGP|GnuPG::Interface|Mail::GnuPG|Crypt::GPG|Crypt::Ed25519|Crypt::Curve25519|Authen::Passphrase::(?:BlowfishCrypt|MD5Crypt|SaltedDigest)|Crypt::PBKDF2|Crypt::Eksblowfish::Bcrypt|Bitcoin::Crypto(?:::\w+)+)\s*->\s*(\w+)/g, (m, t, i) => {
    const mod = m[1], a = args(t, t.indexOf('(', i + m[0].length) + 1), rsa = /^Crypt::RSA::(ES|SS)::(\w+)/.exec(mod);
    if (rsa) return [h(/OAEP/.test(rsa[2]) ? 'rsa-oaep' : /PSS/.test(rsa[2]) ? 'rsa-pss' : 'rsa-pkcs1', mod, rsa[1] === 'ES' ? C : ID)];
    if (mod === 'Crypt::PBKDF2') { const c = opt(a, 'hash_class'); return [h(c === undefined ? 'pbkdf2-sha1' : pbk(val(t, 'perl', c)), 'Crypt::PBKDF2', C)]; }
    if (mod === 'Authen::Passphrase::SaltedDigest') return [h(hashOf(val(t, 'perl', opt(a, 'algorithm') ?? '')) ?? 'unknown', mod, C)];
    return [h(dep(mod) ?? 'secp256k1', mod + ' ' + m[2], /^(?:bcrypt|md5)$/.test(S(dep(mod))) ? C : undefined)];
  }),
  on(PERL, /->\s*use_(pkcs1_oaep|pkcs1_pss|pkcs1|no|sslv23)_padding\b/g, (m, t) => (has(t, 'perl', /\bCrypt::OpenSSL::RSA\b/) ? [h(get(table('pkcs1_oaep:rsa-oaep pkcs1_pss:rsa-pss pkcs1:rsa-pkcs1 no:rsa sslv23:rsa-pkcs1'), m[1]), 'Crypt::OpenSSL::RSA ' + m[1] + ' padding', m[1] === 'pkcs1_pss' ? ID : C)] : [])),
  on(PERL, /->\s*use_(md5|sha1|sha224|sha256|sha384|sha512|ripemd160|whirlpool)_hash\b/g, (m, t) => (has(t, 'perl', /\bCrypt::OpenSSL::RSA\b/) ? hs([PSS(t) ? 'rsa-pss' : 'rsa-pkcs1', /^(?:md5|sha1)$/.test(m[1]) ? hashOf(m[1]) : null], 'Crypt::OpenSSL::RSA ' + m[1] + ' signature', ID) : [])),
  on(PERL, /\$(\w+)\s*->\s*(encrypt|decrypt|private_encrypt|public_decrypt|sign|verify|sign_message|verify_message|sign_hash|verify_hash|shared_secret|generate_key|clearsign|detach_sign)\b(\s*\()?/g, (m, t, i) => {
    const cls = vars(t, 'perl', PKCLS).get(m[1]);
    return cls ? pkCall(cls, m[2], m[3] ? args(t, i + m[0].length) : '', t) : [];
  }),
  on(PERL, /(?<![$@%&>:\w])(rsa|ecc|ed25519|x25519|dsa|dh)_(encrypt|decrypt|sign_message|verify_message|sign_hash|verify_hash|shared_secret)\s*\(/g, (m, t, i) => {
    if (!has(t, 'perl', /\bCrypt::PK::/)) return [];
    if (m[1] === 'rsa') return pkCall('Crypt::PK::RSA', m[2], split(args(t, i + m[0].length)).slice(1).join(','), t);
    if (m[1] === 'ecc') return [m[2] === 'shared_secret' ? h('ecdh', 'Crypt::PK::ECC ecc_shared_secret', C) : h('ecdsa', 'Crypt::PK::ECC ecc_' + m[2], ID)];
    return [h(get(PKFN, m[1]), 'Crypt::PK ' + m[1] + '_' + m[2])];
  }),
  on(PERL, /\bCrypt::(Ed25519|Curve25519)::\w+|(?<![$@%&>:\w])curve25519_(?:secret_key|public_key|shared_secret)\s*\(/g, (m) => [h(m[1] === 'Ed25519' ? 'ed25519' : 'x25519', m[1] ? 'Crypt::' + m[1] : 'Crypt::Curve25519')]),
  // NaCl / libsodium
  on(/^(?:perl|lua)$/, /(?<![$@%&>:\w])crypto_(bo[x]|secretbo[x]|sign)(?:_open)?\s*\(/g, (m) => [h(get(table('box:nacl-box secretbox:xsalsa20-poly1305 sign:nacl-sign'), m[1]), 'libsodium ' + m[1])]),
  on(PERL, /(?:\bCrypt::NaCl::Sodium\s*->\s*|->\s*)(box|secretbox|sign|aead|generichash|scalarmult|auth|pwhash)\s*(?:\(\s*\)|;)/g, (m, t) => (has(t, 'perl', /\bCrypt::NaCl::Sodium\b/) ? [h(get(table('box:nacl-box secretbox:xsalsa20-poly1305 sign:nacl-sign aead:chacha20-poly1305 generichash:blake2 scalarmult:x25519 auth:hmac-sha512 pwhash:scrypt'), m[1]), 'Crypt::NaCl::Sodium ' + m[1])] : [])),
  // password hashing and key derivation
  on(PERL, /(?<![$@%&>:\w])(?:Crypt::Argon2::)?argon2(?:id|i|d)?_(?:pass|verify|raw|needs_rehash)\s*\(/g, (m, t) => (/::/.test(m[0]) || has(t, 'perl', /\bCrypt::Argon2\b/) ? [h('argon2', 'Crypt::Argon2', C)] : [])),
  on(PERL, /(?<![$@%&>:\w])(?:Crypt::(?:Eksblowfish::Bcrypt|Bcrypt)::)?bcrypt(?:_hash|_check|_needs_rehash)?\s*\(/g, (m, t) => (/::/.test(m[0]) || has(t, 'perl', /\bCrypt::(?:Eksblowfish::Bcrypt|Bcrypt)\b/) ? [h('bcrypt', 'Perl bcrypt', C)] : [])),
  on(PERL, /(?<![$@%&>:\w])(?:Crypt::ScryptKDF::)?scrypt_(?:hash|raw|hex|b64|hash_verify)\s*\(/g, (m, t) => (/::/.test(m[0]) || has(t, 'perl', /\bCrypt::ScryptKDF\b/) ? [h('scrypt', 'Crypt::ScryptKDF', C)] : [])),
  on(PERL, /(?<![$@%&>:\w])(?:Crypt::KeyDerivation::)?(pbkdf2|hkdf|hkdf_extract|hkdf_expand)\s*\(/g, (m, t, i) => {
    if (!(/::/.test(m[0]) || has(t, 'perl', /\bCrypt::KeyDerivation\b/))) return [];
    const p = split(args(t, i + m[0].length));
    if (m[1] === 'pbkdf2') return [h(pbk(val(t, 'perl', p[3] ?? 'SHA256')), 'Crypt::KeyDerivation pbkdf2', C)];
    return [h(/^SHA(?:2|3)?\d*$/.test(up(val(t, 'perl', p[2] ?? 'SHA256'))) ? 'hkdf-sha256' : 'unknown', 'Crypt::KeyDerivation ' + m[1], C)];
  }),
  on(PERL, /(?<![$@%&>:\w])(?:unix|apache)_md5_crypt\s*\(/g, () => [h('md5', 'Crypt::PasswdMD5', C)]),
  on(PERL, /(?<![$@%&>:\w])crypt\s*\(/g, (m, t, i) => { const s = split(args(t, i + m[0].length))[1] ?? '', p = cryptOf(strs(s)[0]) ?? cryptOf(val(t, 'perl', s)); return p ? [h(p, 'crypt ' + p, C)] : []; }),
  // JSON Web Tokens
  on(PERL, /(?<![$@%&>:\w])(?:Crypt::JWT::|JSON::WebToken::)?(encode_jwt|decode_jwt)\s*\(/g, (m, t, i) => {
    if (!has(t, 'perl', /\b(?:Crypt::JWT|JSON::WebToken)\b/)) return [];
    const a = args(t, i + m[0].length), p = split(a);
    if (!/=>/.test(a)) return jwt([p[2] ? val(t, 'perl', p[2]) : 'HS256'], 'JSON::WebToken');
    return jwt(['alg', 'enc', 'accepted_alg', 'accepted_enc'].flatMap((k) => { const v = opt(a, k); return v === undefined ? [] : /^[[{]/.test(v) ? strs(v) : [val(t, 'perl', v)]; }), 'Crypt::JWT');
  }),
  on(PERL, /\bJSON::WebToken\s*->\s*(encode|decode)\s*\(/g, (m, t, i) => { const p = split(args(t, i + m[0].length)); return m[1] === 'encode' ? jwt([p[2] ? val(t, 'perl', p[2]) : 'HS256'], 'JSON::WebToken') : []; }),
  on(PERL, /\bMojo::JWT\s*->\s*new\b(\s*\()?/g, (m, t, i) => { const v = m[1] ? opt(args(t, i + m[0].length), 'algorithm') : undefined; return jwt([v === undefined ? 'HS256' : val(t, 'perl', v)], 'Mojo::JWT'); }),
  // TLS: IO::Socket::SSL, LWP ssl_opts, Mojo, AnyEvent::TLS, Net::SSLeay
  on(PERL, /(['"]?)\b(SSL_cipher_list|SSL_ciphersuites|SSL_version|SSL_ecdh_curve|SSL_cert_file|SSL_ca_file|tls_ciphers|tls_version|tls_cert|tls_ca|cipher_list|cert_file|ca_file)\1\s*=>/g, (m, t, i) => {
    const v = plValue(t, i + m[0].length);
    if (v === undefined || /^undef/.test(v)) return [];
    return /cert|ca_/.test(m[2]) ? [h('x509-classic', 'Perl TLS ' + m[2], ID)] : /ecdh_curve/.test(m[2]) ? [h(HYBRID.test(S(val(t, 'perl', v))) ? 'tls-pq-hybrid' : 'tls-classic', 'Perl TLS ' + m[2], C)] : tls(t, i, 'Perl TLS ' + m[2], 'perl');
  }),
  on(PERL, /\b(?:Net::SSLeay::)?(CTX_set_cipher_list|CTX_set_ciphersuites|set_cipher_list|CTX_set1_groups_list|CTX_set1_curves_list|set1_groups_list|CTX_use_certificate_file|CTX_use_certificate_chain_file|use_certificate_file|CTX_load_verify_locations|CTX_set_min_proto_version|CTX_tlsv1_2_new|CTX_tlsv1_3_new)\s*\(/g, (m, t, i) => {
    if (!has(t, 'perl', /\bNet::SSLeay\b/)) return [];
    if (/certificate|verify/.test(m[1])) return [h('x509-classic', 'Net::SSLeay ' + m[1], ID)];
    const groups = /groups|curves/.test(m[1]) ? args(t, i + m[0].length) : [...t.matchAll(/set1_(?:groups|curves)_list\s*\(/g)].map((x) => args(t, x.index + x[0].length)).join(',');
    return [h(HYBRID.test(deep(t, 'perl', groups)) ? 'tls-pq-hybrid' : 'tls-classic', 'Net::SSLeay ' + m[1], C)];
  }),
  on(PERL, /->\s*(cert|ca)\s*\(\s*['"]/g, (m, t) => (has(t, 'perl', /\bMojo::UserAgent\b/) ? [h('x509-classic', 'Mojo::UserAgent ' + m[1], ID)] : [])),
  // prerequisites in Makefile.PL and Build.PL
  on(PERL, /(['"])([A-Z]\w*(?:::\w+)+)\1\s*=>\s*['"\d]/g, (m, t, i) => (/\b(?:PREREQ_PM|[A-Z_]*_REQUIRES|requires|recommends|build_requires|test_requires|configure_requires)\s*=>\s*\{[^{}]*$/.test(t.slice(Math.max(0, i - 3000), i)) ? deps([m[2]], 'Perl prerequisite') : [])),
];

// ── Lua and OpenResty ────────────────────────────────────────────────────────────────────────────────────────────────
// a module's role, by the name it is required as; a variable bound to a require is read as that module
const LUAMOD = table([
  'resty.sha1:hash:sha1 resty.sha224:hash:sha224 resty.sha256:hash:sha256 resty.sha384:hash:sha384 resty.sha512:hash:sha512 resty.md5:hash:md5',
  'resty.hmac:hmac resty.aes:aes resty.rsa:rsa resty.jwt:jwt luajwt:jwt jwt:jwt',
  'resty.openssl.digest:digest resty.openssl.cipher:cipher resty.openssl.hmac:ohmac resty.openssl.mac:mac resty.openssl.pkey:pkey resty.openssl.kdf:kdf',
  'resty.openssl.x509:x509 resty.openssl.x509.csr:x509 resty.openssl.x509.chain:x509 resty.openssl.x509.store:x509',
  'openssl.digest:digest openssl.cipher:cipher openssl.hmac:ohmac openssl.pkey:pkey openssl.kdf:kdf openssl.x509:x509 openssl.x509.csr:x509 openssl.x509.chain:x509 openssl.x509.store:x509 openssl.ssl.context:sslctx',
  '_openssl.digest:digest _openssl.cipher:cipher _openssl.hmac:ohmac _openssl.pkey:pkey ngx.ssl:ngxssl ssl:luasec',
  'md5:hash:md5 sha1:sha1lib sha2:sha2lib bcrypt:bcrypt argon2:argon2 crypto:luacrypto crypto.hmac:luahmac',
].join(' '));
const luaMods = (t) => once(t, 'luamods', () => new Map([...docs(t, 'lua').matchAll(/\b([A-Za-z_]\w*)\s*=\s*require\s*\(?\s*["']([\w.-]+)["']\s*\)?((?:\.[A-Za-z_]\w*)*)/g)].map((m) => [m[1], m[2] + m[3]])));
/** luaRole(t, callee) → [role, arg] of the module a callee names: through the variable its head is bound to, or a
 *  module the file requires under its own name */
/** luaObjs(t) → each variable bound to an object a module makes (local d = digest.new(...)), with that module's path */
const luaObjs = (t) => once(t, 'luaobjs', () => new Map([...docs(t, 'lua').matchAll(/\b([A-Za-z_]\w*)\s*=\s*([A-Za-z_][\w.]*)\s*[:.]\s*new\b/g)].map((m) => [m[1], m[2]])));
function luaRole(t, callee) {
  const mods = luaMods(t), through = (path) => { const [head, ...rest] = path.split('.'), b = mods.get(head); return b === undefined ? undefined : [b, ...rest].join('.'); };
  const obj = /\./.test(callee) ? undefined : luaObjs(t).get(callee), named = docs(t, 'lua').includes('"' + callee + '"') || docs(t, 'lua').includes("'" + callee + "'");
  return [].concat(get(LUAMOD, through(callee) ?? (obj === undefined ? undefined : through(obj)) ?? (named ? callee : '')) ?? []);
}
/** luaArgs(t, j) → what a Lua call is given: (args), a {table} or a "string" written right after the callee */
const luaArgs = (t, j) => (t[j] === '(' ? args(t, j + 1) : t[j] === '{' ? '{' + args(t, j + 1) + '}' : strs(t.slice(j, j + 300))[0] ?? '');
/** luaTable(t, e) → a table given directly, or the table a variable or a field (conf.rsa) is bound to in this file */
const luaTable = (t, e) => { const s = S(e).trim(), n = /^[A-Za-z_]\w*$/.exec(s), b = n ? new RegExp(`\\b${s}\\s*=\\s*\\{`).exec(docs(t, 'lua')) : null; return b ? '{' + args(t, b.index + b[0].length) + '}' : luaField(t, s) ?? s; };
const luaVal = (t, x) => S(val(t, 'lua', x ?? ''));
const firstOf = (t, p, fn) => p.map((x) => fn(luaVal(t, x))).find(Boolean);
const LUAPKEY = table('RSA:rsa EC:ecdsa ED25519:ed25519 X25519:x25519 ED448:ed448 X448:x448 DH:dh DSA:dsa');
/** luaTls(tbl, via, t) → what a luasec or ssl context table pins: the handshake (its curves read through their names),
 *  and certificates it loads */
function luaTls(tbl, via, t) {
  const v = (k) => opt(tbl, k), set = ['protocol', 'ciphers', 'ciphersuites', 'curve', 'curves_list'].some((k) => v(k) !== undefined);
  return [...(set ? [h(HYBRID.test(deep(t, 'lua', S(v('curve')) + ',' + S(v('curves_list')))) ? 'tls-pq-hybrid' : 'tls-classic', via, C)] : []), ...(v('certificate') ?? v('cafile')) !== undefined ? [h('x509-classic', via + ' certificate', ID)] : []];
}
/** luaCall(role, arg, method, a, t) → what a method of a Lua crypto module does with what it is given */
function luaCall([role, arg], method, a, t, i) {
  const p = split(a), via = 'Lua ' + role + ' ' + method;
  if (role === 'hash') return /^(?:new|sumhexa|sum|tohex)$/.test(method) ? [h(hashOf(arg), 'Lua ' + arg, I)] : [];
  if (role === 'hmac') return method === 'new' ? [h(p[1] ? hmacOf(luaVal(t, p[1])) ?? 'unknown' : 'hmac-md5', 'resty.hmac ' + tail(p[1] ?? 'md5'), I)] : [];
  if (role === 'aes') {
    if (method !== 'new') return [];
    // aes.cipher(size, mode): no size is 128; a size read through a local or a table field; one not read takes the file's
    const c = p[2] && p[2] !== 'nil' ? luaVal(t, p[2]) : 'cipher()', call = /(?:^|\.)cipher\s*\(/.exec(c), kdf = p[3] && p[3] !== 'nil' ? luaVal(t, p[3]) : 'hash.md5';
    const size = call ? luaVal(t, split(args(c, call.index + call[0].length))[0]) : '', d = /^\{/.test(kdf) ? null : hashOf(/hash\.(\w+)/.exec(kdf)?.[1] ?? kdf);
    return hs([!call ? 'aes-unknown' : /^(?:nil)?$/.test(size) ? 'aes-128' : sized(t, aesOf(size)), d], 'resty.aes', C);
  }
  if (role === 'rsa') {
    if (method === 'generate_rsa_keys') return [h('rsa', 'resty.rsa generate_rsa_keys', ID)];
    if (method !== 'new') return [];
    const o = luaTable(t, p[0] ?? ''), pad = S(opt(o, 'padding')), alg = opt(o, 'algorithm');
    if (/OAEP/.test(pad)) return [h('rsa-oaep', 'resty.rsa OAEP', C)];
    return alg === undefined ? [h('rsa-pkcs1', 'resty.rsa PKCS1', C)] : hs(['rsa-pkcs1', /^(?:md5|sha1?)$/i.test(luaVal(t, alg)) ? hashOf(luaVal(t, alg)) : null], 'resty.rsa sign ' + luaVal(t, alg), ID);
  }
  if (role === 'digest') return /^(?:new|digest|get)$/.test(method) ? [h(a.trim() ? firstOf(t, p, hashOf) ?? 'unknown' : 'sha1', via, I)] : [];
  if (role === 'cipher') return /^(?:new|get|encrypt|decrypt|cipher)$/.test(method) ? [h(firstOf(t, p, cipherName) ?? 'unknown', via, C)] : [];
  if (role === 'ohmac' || role === 'luahmac') return /^(?:new|hmac|digest)$/.test(method) ? [h(firstOf(t, p, hmacOf) ?? (role === 'ohmac' ? 'hmac-sha1' : 'unknown'), via, I)] : [];
  if (role === 'mac') return method === 'new' ? (/CMAC/i.test(luaVal(t, p[1])) ? hs([cipherName(luaVal(t, p[2]))], via, I) : [h(hmacOf(luaVal(t, p[3])) ?? 'unknown', via, I)]) : [];
  if (role === 'pkey') {
    if (method !== 'new') return [];
    const o = luaTable(t, p[0] ?? ''), table1 = /^\{/.test(o), s0 = luaVal(t, p[0]);
    if (!(table1 || !a.trim() || get(LUAPKEY, up(s0)))) return [];
    const type = up(table1 ? luaVal(t, opt(o, 'type') ?? 'RSA') : a.trim() ? s0 : 'RSA'), k = get(LUAPKEY, type);
    const agree = has(t, 'lua', /:\s*derive\s*\(/), c = curveOf(luaVal(t, table1 ? opt(o, 'curve') ?? '' : p[1] ?? ''));
    return k === 'ecdsa' ? hs([c ?? (agree ? 'ecdh' : 'ecdsa')], via + ' EC', agree ? C : ID) : hs([k], via + ' ' + type);
  }
  if (role === 'kdf') {
    if (method !== 'derive') return [];
    const o = luaTable(t, p[0] ?? ''), type = up(tail(luaVal(t, opt(o, 'type') ?? ''))), md = luaVal(t, opt(o, 'md') ?? 'sha1');
    return type === 'PBKDF2' ? [h(pbk(md), via + ' PBKDF2', C)] : type === 'HKDF' ? [h(/^SHA(?:2|3)?\d+/.test(up(md)) ? 'hkdf-sha256' : 'unknown', via + ' HKDF', C)] : type === 'SCRYPT' ? [h('scrypt', via + ' scrypt', C)] : [];
  }
  if (role === 'x509') return [h('x509-classic', via, ID)];
  if (role === 'sslctx') {
    if (/^(?:setCertificate|setCertificateChain|setStore)$/.test(method)) return [h('x509-classic', via, ID)];
    // a context's key exchange: the groups this call sets, else those set on the same context (the name new is bound to, or
    // the object a setting is called on), read through their names
    const own = method === 'new' ? (/([A-Za-z_]\w*)\s*=\s*$/.exec(t.slice(Math.max(0, i - 120), i)) ?? [])[1] : /^[A-Za-z_]\w*/.exec(t.slice(i, i + 80))?.[0];
    const groups = /^set(?:Groups|CurvesList|Curve)$/.test(method) ? a : own ? [...t.matchAll(new RegExp(`\\b${own}\\s*:\\s*set(?:Groups|CurvesList|Curve)\\s*\\(`, 'g'))].map((x) => args(t, x.index + x[0].length)).join(',') : '';
    return /^(?:new|setCipherList|setCipherSuites|setGroups|setCurvesList|setCurve)$/.test(method) ? [h(HYBRID.test(deep(t, 'lua', groups) + (method === 'new' ? t.slice(i, i + 300).split('\n')[0] : '')) ? 'tls-pq-hybrid' : 'tls-classic', via, C)] : [];
  }
  if (role === 'ngxssl') return /^(?:set_der_cert|set_cert|parse_pem_cert|cert_pem_to_der)$/.test(method) ? [h('x509-classic', 'ngx.ssl ' + method, ID)] : [];
  if (role === 'luasec') return /^(?:wrap|newcontext)$/.test(method) ? luaTls(luaTable(t, p[1] ?? p[0] ?? ''), 'luasec ' + method, t) : [];
  if (role === 'jwt') {
    if (method === 'encode') return jwt([p[2] ? luaVal(t, p[2]) : 'HS256'], 'Lua jwt encode');
    if (method === 'set_alg_whitelist') return jwt([...a.matchAll(/\b((?:HS|RS|ES|PS)\d{3})\b/g)].map((x) => x[1]), 'resty.jwt whitelist');
    return method === 'sign' ? jwt([luaVal(t, opt(luaTable(t, p[1] ?? ''), 'alg') ?? '')], 'resty.jwt sign') : [];
  }
  if (role === 'sha1lib') return /^(?:hmac|hmac_binary)$/.test(method) ? [h('hmac-sha1', 'sha1.lua hmac', I)] : /^(?:sha1|hex|binary)$/.test(method) ? [h('sha1', 'sha1.lua', I)] : [];
  if (role === 'sha2lib') return method === 'hmac' ? [h(hmacOf(tail(p[0] ?? '')) ?? 'unknown', 'sha2 hmac', I)] : hashOf(method) ? [h(hashOf(method), 'sha2 ' + method, I)] : [];
  if (role === 'luacrypto') return method === 'digest' ? [h(firstOf(t, p, hashOf) ?? 'unknown', via, I)] : /^(?:encrypt|decrypt)$/.test(method) ? [h(firstOf(t, p, cipherName) ?? 'unknown', via, C)] : [];
  return /^(?:digest|verify|hash_encoded|hash_raw|verify_encoded|salt)$/.test(method) ? [h(role, 'Lua ' + role + ' ' + method, C)] : [];
}
const LUAREQ = table('resty.sha1:sha1 resty.sha224:sha-256 resty.sha256:sha-256 resty.sha384:sha-384 resty.sha512:sha-512 resty.md5:md5 md5:md5 sha1:sha1 bcrypt:bcrypt argon2:argon2 resty.rsa:rsa');
const LUA = /^lua$/;
const LUA_RULES = [
  on(LUA, /\brequire\s*\(?\s*["']([\w.-]+)["']/g, (m) => { const p = get(LUAREQ, m[1]); return p ? [h(p, 'Lua require ' + m[1])] : []; }),
  on(LUA, /\b([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*[:.]\s*([A-Za-z_]\w*)\s*(?=[({"'])/g, (m, t, i) => {
    const r = luaRole(t, m[1]);
    return r.length ? luaCall(r, m[2], luaArgs(t, i + m[0].length), t, i) : [];
  }),
  on(LUA, /\brequire\s*\(?\s*["']([\w.-]+)["']\s*\)?\s*[:.]\s*([A-Za-z_]\w*)\s*(?=[({"'])/g, (m, t, i) => {
    const r = [].concat(get(LUAMOD, m[1]) ?? []);
    return r.length ? luaCall(r, m[2], luaArgs(t, i + m[0].length), t, i) : [];
  }),
  on(LUA, /\bngx\.(md5|md5_bin|sha1_bin|hmac_sha1)\s*\(/g, (m) => [h(m[1] === 'hmac_sha1' ? 'hmac-sha1' : hashOf(m[1].replace(/_bin$/, '')), 'ngx.' + m[1], I)]),
  on(LUA, /\b(?:alg|algorithm)\s*=\s*["']([A-Za-z]{2}\d{3}|EdDSA)["']/g, (m, t) => (/require\s*\(?\s*["'][\w.-]*jwt[\w.-]*["']/.test(docs(t, 'lua')) ? jwt([m[1]], 'Lua JWT') : [])),
];

// ── Elixir and Erlang: :crypto, :public_key, :ssl and the libraries on them ──────────────────────────────────────────
const BEAM = /^(?:elixir|mix|erlang)$/, EX = /^(?:elixir|mix)$/;
/** piped(t, i) → what an Elixir pipe hands the call at i as its first argument (:hmac |> :crypto.mac(...)): the plain
 *  value written before |>, '' when it is not one; undefined when no pipe feeds the call */
function piped(t, i) {
  const w = t.slice(Math.max(0, i - 200), i), m = /\|>\s*$/.exec(w);
  return m ? (/(?:^|[^\w:@."?!])(:"[^"\n]*"|:[A-Za-z_]\w*|@[A-Za-z_]\w*|"[^"\n]*"|[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*(?:\(\s*\))?)\s*$/.exec(w.slice(0, m.index)) ?? ['', ''])[1] : undefined;
}
/** macroArgs(t, i, p) → the arguments of a call written inside an Erlang macro with parameters, each parameter read as
 *  what the first use of the macro gives it: -define(MAC(Alg, K, D), crypto:mac(hmac, Alg, K, D)) used as ?MAC(sha256, ...) */
function macroArgs(t, i, p) {
  const w = t.slice(Math.max(0, i - 2000), i), k = w.lastIndexOf('-define('), d = /^-define\(\s*([A-Za-z_]\w*)\s*\(([^()]*)\)\s*,/.exec(w.slice(k));
  if (!d || !args(w, k + 8).startsWith(w.slice(k + 8))) return p;
  const params = split(d[2]), use = new RegExp(`\\?${d[1]}\\s*\\(`).exec(code(t, 'erlang')), given = use ? split(args(t, use.index + use[0].length)) : [];
  return p.map((x) => given[params.indexOf(x)] ?? x);
}
/** beamArgs(t, i, j) → the arguments of the call at i whose list starts at j: a piped value first, macro parameters read */
const beamArgs = (t, i, j) => { const x = piped(t, i), p = macroArgs(t, i, split(args(t, j))); return x === undefined ? p : [x, ...p]; };
const bv = (t, l, x) => S(val(t, l, x ?? '')).toLowerCase();
const CURVE_ATOM = /\b(secp\d+[rk]1|prime\d+v1|brainpool\w+|x25519|x448|ed25519|ed448)\b/i;
/** keyed(t, l, c, key) → AES of the size its key shows (a literal, or a random generator of 16, 24 or 32 bytes the key
 *  is bound to), else of the one size the file makes keys at */
function keyed(t, l, c, key) {
  if (c !== 'aes-unknown') return c;
  const v = S(val(t, l, key ?? '')), n = /\(\s*(16|24|32)\s*\)/.exec(v)?.[1] ?? (/^(?:.{16}|.{24}|.{32})$/.test(v) && v !== S(key ?? '').trim() ? S(v.length) : null);
  return n ? aesOf(S(Number(n) * 8)) : sized(t, c);
}
function beamCrypto(f, p, t, l) {
  const v = (k) => bv(t, l, p[k]), via = 'crypto ' + f;
  if (/^hash(?:_init|_xof)?$/.test(f)) return [h(hashOf(v(0)) ?? 'unknown', via + ' ' + v(0), I)];
  if (/^mac(?:_init|N)?$/.test(f)) return v(0) === 'hmac' ? [h(hmacOf(v(1)) ?? 'unknown', via + ' ' + v(1), I)] : v(0) === 'cmac' ? hs([cipherName(v(1))], via + ' cmac', I) : [];
  if (/^hmac(?:_init|_n)?$/.test(f)) return [h(hmacOf(v(0)) ?? 'unknown', via + ' ' + v(0), I)];
  if (/^(?:crypto_one_time(?:_aead)?|crypto_init|crypto_one_time_aead_init|crypto_dyn_iv_init|block_encrypt|block_decrypt|stream_init)$/.test(f)) { const c = cipherName(v(0)); return c ? [h(keyed(t, l, c, p[1]), via + ' ' + v(0), C)] : []; }
  if (f === 'generate_key') {
    if (v(0) === 'ecdh') {
      const c = curveOf(v(1)), agree = has(t, l, /compute_key\s*\(\s*:?ecdh\b/), sign = has(t, l, /\bsign\s*\(\s*:?ecdsa\b/);
      if (/^x(?:25519|448)$/.test(S(c))) return [h(c, via + ' ' + v(1), C)];
      return [...(agree || !sign ? hs([c ?? 'ecdh'], via + ' ecdh ' + v(1), C) : []), ...(sign ? hs([c ?? 'ecdsa'], via + ' ecdsa ' + v(1), ID) : [])];
    }
    return v(0) === 'eddsa' ? [h(curveOf(v(1)) ?? 'ed25519', via + ' eddsa', ID)] : v(0) === 'rsa' ? [h('rsa', via + ' rsa', ID)] : v(0) === 'dh' ? [h('dh', via + ' dh', C)] : [];
  }
  if (/^(?:sign|verify)$/.test(f)) {
    const weak = /^(?:sha|md5)$/.test(v(1)) ? hashOf(v(1)) : null, c = curveOf(CURVE_ATOM.exec(deep(t, l, p[3]))?.[1] ?? '');
    const sigs = v(0) === 'ecdsa' ? [c ?? 'ecdsa'] : v(0) === 'rsa' ? [/pss/.test(deep(t, l, p[4])) ? 'rsa-pss' : 'rsa-pkcs1'] : v(0) === 'eddsa' ? [c ?? 'ed25519'] : v(0) === 'dss' ? ['dsa'] : [];
    return sigs.length ? hs([...sigs, weak], via + ' ' + v(0), ID) : [];
  }
  if (f === 'compute_key') { const c = curveOf(CURVE_ATOM.exec(deep(t, l, p[3]))?.[1] ?? ''); return v(0) === 'ecdh' ? hs([c ?? 'ecdh'], via + ' ecdh', C) : v(0) === 'dh' ? [h('dh', via + ' dh', C)] : v(0) === 'eddh' ? [h('x25519', via + ' eddh', C)] : []; }
  if (f === 'pbkdf2_hmac') return [h(pbk(v(0)), via + ' ' + v(0), C)];
  if (/^(?:public_encrypt|private_decrypt)$/.test(f)) return [h(/oaep/.test(deep(t, l, p[3])) ? 'rsa-oaep' : 'rsa-pkcs1', via, C)];
  return /^(?:private_encrypt|public_decrypt)$/.test(f) ? [h('rsa-pkcs1', via, ID)] : [];
}
/** pkFamily(t, l) → the kind of key a file's :public_key calls take, by what the file shows of it */
function pkFamily(t, l) {
  const d = docs(t, l), ed = /\bed(?:25519|448)\b|eddsa/i.test(d), e = /ECPrivateKey|ECPoint|namedCurve/.test(d), r = /RSAPrivateKey|RSAPublicKey|\{\s*:?rsa\s*,|rsa_pkcs1|rsa_pss/.test(d);
  return r ? 'rsa' : ed ? 'ed25519' : e ? 'ecdsa' : 'rsa';
}
function beamPk(f, p, t, l) {
  const via = 'public_key ' + f;
  if (/^(?:sign|verify)$/.test(f)) {
    const fam = pkFamily(t, l), w = bv(t, l, p[1]), weak = /^(?:sha|md5)$/.test(w) ? hashOf(w) : null;
    return hs([fam === 'rsa' && has(t, l, /rsa_pkcs1_pss_padding/) ? 'rsa-pss' : fam === 'rsa' && /RSAPrivateKey|RSAPublicKey|\{\s*:?rsa\s*,|rsa_pkcs1/.test(docs(t, l)) ? 'rsa-pkcs1' : fam, weak], via + ' ' + w, ID);
  }
  if (f === 'generate_key') {
    const a = deep(t, l, p[0]), c = curveOf(CURVE_ATOM.exec(a)?.[1] ?? '');
    return /^\{\s*:?rsa\b/.test(a) ? [h('rsa', via + ' rsa', ID)] : c ? hs([c], via + ' ' + c) : /DHParameter/.test(a) ? [h('dh', via + ' dh', C)] : [];
  }
  if (/^(?:encrypt_public|decrypt_private)$/.test(f)) return [h(/oaep/.test(p.slice(2).map((x) => deep(t, l, x)).join(' ')) ? 'rsa-oaep' : 'rsa-pkcs1', via, C)];
  if (/^(?:encrypt_private|decrypt_public)$/.test(f)) return [h('rsa-pkcs1', via, ID)];
  if (/^(?:cacerts_get|cacerts_load|pkix_(?:sign|verify|test_root_cert|test_data|decode_cert|encode|path_validation|is_self_signed|issuer_id|crls_validate|verify_hostname|normalize_name|subject_id))$/.test(f)) return [h('x509-classic', via, ID)];
  return f === 'compute_key' ? [h('ecdh', via, C)] : [];
}
const BEAMVAL = new RegExp(`^\\s*(\\[[^\\]]{0,600}\\]|${VALUE.slice(1, -1)})`);
const ENACL = [[/^(?:box|unbox|box_seal|box_seal_open|box_beforenm|box_afternm|box_open_afternm|box_keypair|seal_box|unseal_box)/, 'nacl-box'], [/^secret(?:box|unbox)/, 'xsalsa20-poly1305'], [/^(?:crypto_sign_ed25519\w*|sign_ed25519\w*)$/, 'ed25519'], [/^(?:sign|valid_signature|verify)/, 'nacl-sign'], [/^aead_/, 'chacha20-poly1305'], [/^pwhash/, 'argon2'], [/^generichash/, 'blake2'], [/^(?:kx_|curve25519|scalarmult)/, 'x25519']];
const EXLIB = table('Ed25519:ed25519 Curve25519:x25519 ExSecp256k1:secp256k1 Curvy:secp256k1 libsecp256k1:secp256k1 Blake3:blake3 Blake2:blake2');
const JOSECTX = /\b(?:joken|jose|guardian|jose_\w+)\b/i;
const BEAM_RULES = [
  on(BEAM, /(?<![\w.:])(?::(crypto|public_key)\.|(crypto|public_key):)([a-z_]\w*)\s*\(/g, (m, t, i, l) => ((m[1] ?? m[2]) === 'crypto' ? beamCrypto : beamPk)(m[3], beamArgs(t, i, i + m[0].length), t, l)),
  // TLS options, wherever they are written: :ssl.connect / listen, Cowboy, Bandit, Phoenix https, Mint, Finch, sys.config
  on(BEAM, /(?<![\w:])(?:\{\s*:?(versions|protocol_version|ciphers|eccs|supported_groups|certfile|cacertfile|cipher_suite)\s*,|(versions|protocol_version|ciphers|eccs|supported_groups|certfile|cacertfile|cipher_suite):\s)/g, (m, t, i, l) => {
    const key = m[1] ?? m[2], v = raw(t, l, BEAMVAL.exec(t.slice(i + m[0].length, i + m[0].length + 700))?.[1]);
    if (/^(?:nil|undefined|false|\[\s*\])$/.test(v)) return [];
    if (/certfile/.test(key)) return [h('x509-classic', 'TLS ' + key, ID)];
    if (/version/.test(key)) return /tlsv1|dtlsv1|sslv3/i.test(v) ? tls(t, i, 'TLS versions', l) : [];
    if (key === 'ciphers') return /cipher_suites|ecdhe|_gcm|aes|chacha|rsa|tls_/i.test(v) && !/Cloak/.test(v) ? tls(t, i, 'TLS ciphers', l) : [];
    if (key === 'cipher_suite') return /^:?(?:strong|compatible)$/.test(v) ? [h('tls-classic', 'TLS cipher_suite ' + v.replace(':', ''), C)] : [];
    return CURVE_ATOM.test(v) || HYBRID.test(v) ? [h(HYBRID.test(v) ? 'tls-pq-hybrid' : 'tls-classic', 'TLS ' + key, C)] : [];
  }),
  // Plug.Crypto, Phoenix.Token, signed and encrypted cookie sessions
  on(EX, /\b(?:Plug\.Crypto\.)?(MessageVerifier|KeyGenerator|MessageEncryptor)\.(sign|verify|generate|encrypt|decrypt)\b/g, (m, t, i, l) => {
    if (!has(t, l, /\bPlug\.Crypto\b/)) return [];
    const j = t.indexOf('(', i + m[0].length), p = /^\s*\(/.test(t.slice(i + m[0].length)) ? beamArgs(t, i, j + 1) : [];
    if (m[1] === 'MessageVerifier') return [h(p[2] ? hmacOf(bv(t, l, p[2])) ?? 'unknown' : 'hmac-sha256', 'Plug.Crypto.MessageVerifier', I)];
    if (m[1] === 'KeyGenerator') { const d = opt(p.slice(2).join(','), 'digest'); return [h(d === undefined ? 'pbkdf2-sha256' : pbk(bv(t, l, d)), 'Plug.Crypto.KeyGenerator', C)]; }
    return [h('aes-256', 'Plug.Crypto.MessageEncryptor', C)];
  }),
  on(EX, /\b(Plug\.Crypto|Phoenix\.Token)\.(sign|verify|encrypt|decrypt)\b/g, (m) => (/sign|verify/.test(m[2]) ? [h('hmac-sha256', m[1] + ' ' + m[2], I), h('pbkdf2-sha256', m[1] + ' key derivation', C)] : [h('aes-256', m[1] + ' ' + m[2], C), h('pbkdf2-sha256', m[1] + ' key derivation', C)])),
  on(EX, /\bstore:\s*:cookie\b/g, (m, t, i) => [h('hmac-sha256', 'Plug.Session signed cookie', I), h('pbkdf2-sha256', 'Plug.Session key derivation', C), ...(/\bencryption_salt:/.test(block(t, i)) ? [h('aes-256', 'Plug.Session encrypted cookie', C)] : [])]),
  // password hashing
  on(EX, /\b(?:Comeonin\.)?(Bcrypt|Argon2|Pbkdf2)\.(hash_pwd_salt|verify_pass|add_hash|check_pass|no_user_verify|gen_salt|hashpwsalt|checkpw|dummy_checkpw|Base\.\w+)\b/g, (m, t, i, l) => {
    if (m[1] !== 'Pbkdf2') return [h(m[1].toLowerCase(), m[1] + ' ' + m[2], C)];
    const a = /^\s*\(/.test(t.slice(i + m[0].length)) ? args(t, t.indexOf('(', i + m[0].length) + 1) : '', d = opt(a, 'digest');
    return [h(d !== undefined && /^sha1?$/.test(bv(t, l, d)) ? 'pbkdf2-sha1' : 'pbkdf2-sha256', 'Pbkdf2 ' + m[2], C)];
  }),
  on(BEAM, /(?<![\w.:])(?::(bcrypt|pbkdf2|erlpass)\.|(bcrypt|pbkdf2|erlpass):)(hashpw|gen_salt|hash|match|change|pbkdf2)\s*\(/g, (m, t, i, l) => ((m[1] ?? m[2]) === 'pbkdf2' ? [h(pbk(tail(raw(t, l, beamArgs(t, i, i + m[0].length)[0]))), 'pbkdf2 ' + m[3], C)] : [h('bcrypt', (m[1] ?? m[2]) + ' ' + m[3], C)])),
  on(EX, /\bconfig\s+:(bcrypt_elixir|argon2_elixir|pbkdf2_elixir)\b/g, (m) => deps([m[1]], 'config')),
  // libsodium (enacl, Kcl) and single-purpose libraries
  on(BEAM, /(?<![\w.:])(?::enacl\.|enacl:|Kcl\.)(\w+)\s*\(/g, (m) => { const e = ENACL.find(([re]) => re.test(m[1])); return e ? [h(e[1], 'libsodium ' + m[1])] : []; }),
  on(BEAM, /(?<![\w.])(?::|\b)(Ed25519|Curve25519|ExSecp256k1|Curvy|libsecp256k1|Blake3|Blake2)[.:]([a-z_]\w*)\s*\(/g, (m) => [h(get(EXLIB, m[1]), m[1] + ' ' + m[2])]),
  on(EX, /\bCloak\.Ciphers\.AES\.(GCM|CTR)\b/g, (m, t, i) => { const k = /decode64!?\s*\(\s*"([A-Za-z0-9+/]{43}=|[A-Za-z0-9+/]{22}==)"/.exec(block(t, i)); return [h(k ? (k[1].length === 44 ? 'aes-256' : 'aes-128') : 'aes-unknown', 'Cloak AES.' + m[1], C)]; }),
  // JSON Web Tokens: Joken, JOSE, Guardian
  on(EX, /\bJoken\.Signer\.create\s*\(/g, (m, t, i, l) => jwt([bv(t, l, beamArgs(t, i, i + m[0].length)[0]).toUpperCase()], 'Joken')),
  on(BEAM, /\b(signer_alg|allowed_algos|alg)\s*:\s*/g, (m, t, i, l) => { if (!has(t, l, JOSECTX)) return []; const v = raw(t, l, BEAMVAL.exec(t.slice(i + m[0].length, i + m[0].length + 700))?.[1]); return jwt(/^\[/.test(v) ? strs(v) : [v], m[1]); }),
  on(BEAM, /(["'])(alg|enc)\1\s*(?:>>)?\s*=>\s*/g, (m, t, i, l) => (has(t, l, JOSECTX) || /jose/.test(docs(t, l)) ? jwt([S(val(t, l, BEAMVAL.exec(t.slice(i + m[0].length, i + m[0].length + 300))?.[1] ?? ''))], 'JOSE ' + m[2]) : [])),
  on(BEAM, /\bverify_strict\s*\(/g, (m, t, i) => jwt(strs(split(args(t, i + m[0].length))[1] ?? ''), 'JOSE verify_strict')),
  on(BEAM, /\b(?:JOSE\.JWK\.generate_key|jose_jwk:generate_key)\s*\(/g, (m, t, i, l) => {
    const a = args(t, i + m[0].length), k = /^\s*\{\s*:?(\w+)\s*,\s*([^}]*)\}/.exec(a), c = curveOf(S(val(t, l, split(k?.[2] ?? '')[0])));
    return !k ? [] : k[1] === 'rsa' ? [h('rsa', 'JOSE.JWK rsa', ID)] : c ? hs([c], 'JOSE.JWK ' + c) : [];
  }),
  on(EX, /\bdefault_signer:\s*"/g, (m, t, i, l) => (has(t, l, JOSECTX) ? [h('jwt-hs', 'Joken default signer HS256', ID)] : [])),
  on(EX, /\buse\s+Guardian\b/g, (m, t, i, l) => (has(t, l, /allowed_algos/) ? [] : [h('jwt-hs', 'Guardian default HS512', ID)])),
  // the X509 library
  on(EX, /\bX509\.(Certificate|CSR|PrivateKey)\.(\w+)/g, (m, t, i, l) => {
    if (m[1] !== 'PrivateKey') return [h('x509-classic', 'X509.' + m[1] + ' ' + m[2], ID)];
    if (m[2] === 'new_rsa') return [h('rsa', 'X509.PrivateKey new_rsa', ID)];
    const c = curveOf(bv(t, l, beamArgs(t, i, t.indexOf('(', i) + 1)[0]));
    return m[2] === 'new_ec' ? hs([c ?? 'ecdsa'], 'X509.PrivateKey new_ec', ID) : [];
  }),
];

// ── Haskell: cryptonite / crypton, cryptohash, jose, tls, x509 ───────────────────────────────────────────────────────
const HS = /^haskell$/;
const HSMOD = table([
  'Crypto.Hash.MD5:md5 Crypto.Hash.SHA1:sha1 Crypto.Hash.SHA256:sha-256 Crypto.Hash.SHA512:sha-512 Crypto.Hash.SHA3:sha3 Data.Digest.Pure.MD5:md5',
  'Crypto.KDF.BCrypt:bcrypt Crypto.BCrypt:bcrypt Crypto.KDF.Argon2:argon2 Crypto.Argon2:argon2 Crypto.KDF.Scrypt:scrypt Crypto.Scrypt:scrypt',
  'Crypto.PubKey.Ed25519:ed25519 Crypto.PubKey.Ed448:ed448 Crypto.PubKey.Curve25519:x25519 Crypto.PubKey.Curve448:x448 Crypto.Sign.Ed25519:ed25519 Crypto.Secp256k1:secp256k1',
  'Crypto.PubKey.RSA.PSS:rsa-pss Crypto.PubKey.RSA.OAEP:rsa-oaep Crypto.PubKey.RSA.PKCS15:rsa-pkcs1 Crypto.PubKey.RSA:rsa Codec.Crypto.RSA:rsa Crypto.PubKey.DSA:dsa Crypto.PubKey.DH:dh',
  'Crypto.PubKey.ECC.ECDSA:ecdsa Crypto.PubKey.ECDSA:ecdsa Crypto.PubKey.ECC.DH:ecdh Crypto.Cipher.TripleDES:3des Crypto.Cipher.DES:des Crypto.Cipher.RC4:rc4 Crypto.Cipher.ChaChaPoly1305:chacha20-poly1305',
  'Data.X509:x509-classic Data.X509.Validation:x509-classic Data.X509.CertificateStore:x509-classic Data.X509.File:x509-classic',
].join(' '));
const HSCRYPTO = /^import\s+(?:qualified\s+)?Crypto\./m;
/** hsType(t, x) → a hash type, read through a type synonym (type HashAlg = SHA1) */
const hsType = (t, x) => hashOf(x) ?? hashOf((new RegExp(`\\btype\\s+${x}\\s*=\\s*([A-Z]\\w*)`).exec(docs(t, 'haskell')) ?? [])[1] ?? '');
/** hsName(t, x) → a constructor, or the one a top-level binding of that name holds (digestAlg = SHA256), else undefined */
const hsName = (t, x) => (/^[A-Z]/.test(x) ? x : (new RegExp(`^${x}\\s*=\\s*([A-Z]\\w*)\\s*$`, 'm').exec(docs(t, 'haskell')) ?? [])[1]);
/** hsAlias(t) → each module a file imports qualified, by its alias */
const hsAlias = (t) => once(t, 'hsalias', () => new Map([...docs(t, 'haskell').matchAll(/^import\s+qualified\s+([A-Z][\w.]*)\s+as\s+([A-Z]\w*)/gm)].map((m) => [m[2], m[1]])));
const HS_RULES = [
  on(HS, /\b([A-Z]\w*)\.(hmac|hmaclazy|hash|hashlazy)\b/g, (m, t) => {
    const mod = /^Crypto\.Hash\.(MD5|SHA1|SHA224|SHA256|SHA384|SHA512)$/.exec(hsAlias(t).get(m[1]) ?? '');
    return mod ? [/^hmac/.test(m[2]) ? h(hmacOf(mod[1]), 'cryptohash ' + mod[1] + ' hmac', I) : h(hashOf(mod[1]), 'cryptohash ' + mod[1], I)] : [];
  }),
  on(HS, /\b(sha1|sha224|sha256|sha384|sha512|hmacSha1|hmacSha224|hmacSha256|hmacSha384|hmacSha512)\b(?=\s+[\w(])/g, (m, t) => (has(t, 'haskell', /^import\s+(?:qualified\s+)?Data\.Digest\.Pure\.SHA\b/m) ? [/^hmac/.test(m[1]) ? h(hmacOf(m[1].slice(4)), 'SHA package ' + m[1], I) : h(hashOf(m[1]), 'SHA package ' + m[1], I)] : [])),
  on(HS, /^import\s+(?:qualified\s+)?([A-Z][\w.]*)/gm, (m) => { const p = get(HSMOD, m[1]); return p ? [h(p, 'Haskell ' + m[1])] : []; }),
  on(HS, /\b(?:hashWith|hashInitWith|hashLazyWith)\s+\(?\s*([A-Za-z_][\w']*)|\b(?:hash|hashlazy|hashWith)\s*@\(?([A-Z]\w*)|\bDigest\s+\(?([A-Z]\w*)\b/g, (m, t) => {
    const x = hsName(t, m[1] ?? m[2] ?? m[3]);
    if (!has(t, 'haskell', HSCRYPTO) || x === undefined) return [];
    const p = hsType(t, x);
    return p || !m[3] ? [h(p ?? 'unknown', 'Haskell hash ' + x, I)] : [];
  }),
  on(HS, /\bHMAC\s+\(?([A-Z]\w*)\b|\bhmac(?:Lazy)?\s*@\(?([A-Z]\w*)/g, (m, t) => { const x = m[1] ?? m[2], p = hmacOf(x) ?? hmacOf(S(hsType(t, x))); return has(t, 'haskell', HSCRYPTO) && p ? [h(p, 'Haskell HMAC ' + x, I)] : []; }),
  on(HS, /\bAES(128|192|256)\b/g, (m, t) => (has(t, 'haskell', /^import\s+(?:qualified\s+)?Crypto\.Cipher\.AES\b/m) ? [h(aesOf(m[1]), 'Haskell AES' + m[1], C)] : [])),
  on(HS, /\b(DES_EDE3|DES_EDE2|DES_EEE3|DES_EEE2)\b/g, (m, t) => (has(t, 'haskell', /Crypto\.Cipher\.TripleDES/) ? [h('3des', 'Haskell ' + m[1], C)] : [])),
  on(HS, /\b(defaultPSSParams|defaultOAEPParams)\b/g, (m, t) => (has(t, 'haskell', HSCRYPTO) ? [m[1] === 'defaultPSSParams' ? h('rsa-pss', 'Haskell PSS', ID) : h('rsa-oaep', 'Haskell OAEP', C)] : [])),
  on(HS, /\b(SEC_p\d+[rk]1|Curve_P\d+R1|Curve_X25519|Curve_X448|Curve_Edwards25519|Curve_Edwards448)\b/g, (m, t) => {
    const c = curveOf(m[1]), agree = has(t, 'haskell', /Crypto\.PubKey\.ECC\.DH|\becdh\b/);
    return has(t, 'haskell', HSCRYPTO) && c ? hs([c], 'Haskell curve ' + m[1], /^x/.test(c) || agree ? C : ID) : [];
  }),
  on(HS, /\bprfHMAC\s+\(?([A-Za-z_][\w']*)|\bfastPBKDF2_(SHA1|SHA256|SHA512)\b/g, (m, t) => { const x = m[2] ?? hsName(t, m[1]); return has(t, 'haskell', HSCRYPTO) && x ? [h(pbk(x), 'Haskell PBKDF2 ' + x, C)] : []; }),
  on(HS, /\bPRK\s+\(?([A-Z]\w*)|\b(?:HKDF\.)?extract(?:Skip)?\s*@\(?([A-Z]\w*)/g, (m, t) => (has(t, 'haskell', /Crypto\.KDF\.HKDF/) ? [h(/^sha-/.test(S(hsType(t, m[1] ?? m[2]))) ? 'hkdf-sha256' : 'unknown', 'Haskell HKDF', C)] : [])),
  on(HS, /\b(?:HS|RS|ES|PS)(?:256|384|512)\b|\bEdDSA\b|\b(?:EncodeHMACSecret|hmacSecret)\b|\b(?:EncodeRSAPrivateKey|readRsaSecret)\b/g, (m, t) => (has(t, 'haskell', /^import\s+(?:qualified\s+)?(?:Crypto\.JWT|Crypto\.JOSE|Jose\.|Web\.JWT)/m) ? jwt([/HMAC|hmac/.test(m[0]) ? 'HS256' : /RSA|Rsa/.test(m[0]) ? 'RS256' : m[0]], 'Haskell JOSE') : [])),
  on(HS, /\b(RSAGenParam|ECGenParam\s+\(?([A-Z]\w*)|OKPGenParam\s+\(?([A-Z]\w*))/g, (m, t) => {
    if (!has(t, 'haskell', /Crypto\.JOSE|Crypto\.JWT/)) return [];
    const c = curveOf(m[2] ?? m[3] ?? '');
    return m[2] === undefined && m[3] === undefined ? [h('rsa', 'jose genJWK RSA', ID)] : c ? hs([c], 'jose genJWK ' + c) : [];
  }),
  on(HS, /\bsupported(Groups|Ciphers|Versions)\s*=/g, (m, t, i) => (has(t, 'haskell', /Network\.TLS/) ? tls(t, i, 'Haskell tls ' + m[1], 'haskell') : [])),
  on(HS, /\b(credentialLoadX509(?:Chain)?|tlsSettings(?:Chain|Memory)?|readSignedObject|readCertificateStore|readCertificates)\b/g, (m, t) => (has(t, 'haskell', /Network\.TLS|WarpTLS|Data\.X509/) ? [h('x509-classic', 'Haskell ' + m[1], ID)] : [])),
];

// ── Dart and Flutter: crypto, cryptography, pointycastle, encrypt, dart_jsonwebtoken, jose, bcrypt, dart:io ───────────
const DART = /^dart$/;
const imports = (t) => once(t, 'imports', () => new Set([...docs(t, 'dart').matchAll(/^\s*(?:import|export)\s+['"](?:package:(\w+)\/|(dart:io)['"])/gm)].map((m) => m[1] ?? m[2])));
const uses = (t, re) => [...imports(t)].some((p) => re.test(p));
/** callee(t, i) → the name of the call whose brackets position i sits in, '' when none */
function callee(t, i) {
  const w = t.slice(Math.max(0, i - 400), i);
  let d = 0, k = w.length;
  for (const c of [...w].reverse()) {
    k--;
    if (c === ')') d++;
    else if (c === '(') { if (d === 0) return (/([A-Za-z_][\w.]*)\s*$/.exec(w.slice(0, k)) ?? ['', ''])[1]; d--; }
  }
  return '';
}
/** dartBytes(t, e) → the byte length of a key written in Dart: Key.fromUtf8 / fromLength / fromSecureRandom / fromBase64,
 *  Uint8List(n), utf8.encode('…'), a string literal, or a name bound to one of them */
function dartBytes(t, e) {
  let s = S(e).trim();
  const n = /^[A-Za-z_]\w*$/.exec(s) ? new RegExp(`\\b${s}\\s*=\\s*([^;\\n]{1,200})`).exec(docs(t, 'dart')) : null;
  if (n) s = n[1].trim();
  const len = /(?:fromLength|fromSecureRandom|Uint8List)\s*\(\s*(\d+)\s*\)/.exec(s), lit = strs(s)[0];
  if (len) return Number(len[1]);
  if (lit === undefined) return undefined;
  return /fromBase64|base64/.test(s) ? Math.floor((lit.replace(/=+$/, '').length * 3) / 4) : lit.length;
}
/** dname(t, e) → the text a Dart argument names: a string literal, or the constant a name is bound to; else undefined */
const dname = (t, e) => { const v = S(val(t, 'dart', e)); return v === S(e).trim() ? undefined : v; };
const dartAes = (n) => (n === 16 ? 'aes-128' : n === 24 ? 'aes-192' : n === 32 ? 'aes-256' : undefined);
const SKIPHASH = /^(?:\w+\.)?(?:Hmac|HMac|Ecdsa\.\w+|RsaPss|RsaSsaPkcs1v15|Pbkdf2|Hkdf|RSASigner|PSSSigner|ECDSASigner|PBKDF2KeyDerivator|HKDFKeyDerivator|OAEPEncoding|DSASigner|Signer|HMac\.withDigest)$/;
const PC = /^pointycastle$/, CG = /^cryptography(?:_flutter)?$/;
/** forHmac(t, i) → the hash at i is bound to a name an Hmac is given (final h = sha256; Hmac(h, key)): that is the HMAC */
const forHmac = (t, i) => { const b = /\b([A-Za-z_]\w*)\s*=\s*(?:\w+\s*\.\s*)?$/.exec(t.slice(Math.max(0, i - 120), i)); return b ? new RegExp(`\\bHmac\\s*\\(\\s*${b[1]}\\s*,`).test(t) : false; };
/** pcKey(t) → AES of the size every KeyParameter in a pointycastle file is given, else of the one key size the file shows */
const pcKey = (t) => { const s = new Set([...t.matchAll(/\bKeyParameter\s*\(\s*([^()]*(?:\([^()]*\))?[^()]*)\)/g)].map((m) => dartBytes(t, m[1]))); return s.size === 1 ? dartAes([...s][0]) ?? keySize(t) : keySize(t); };
const DART_RULES = [
  on(DART, /^\s*import\s+['"]package:(\w+)\//gm, (m) => deps([m[1]], 'Dart package')),
  // package:crypto
  on(DART, /\b(md5|sha1|sha224|sha256|sha384|sha512|sha512224|sha512256)\s*\.\s*(convert|startChunkedConversion|bind)\b/g, (m, t) => (uses(t, /^crypto$/) ? [h(hashOf(m[1]), 'package:crypto ' + m[1], I)] : [])),
  on(DART, /\bHmac\s*\(\s*(?:(?:\w+\s*\.\s*)?(md5|sha1|sha224|sha256|sha384|sha512|sha512224|sha512256)\b|([A-Za-z_]\w*)\s*,)/g, (m, t) => { const x = m[1] ?? S(val(t, 'dart', m[2])); return uses(t, /^crypto$/) ? hs([hmacOf(x)], 'package:crypto Hmac ' + x, I) : []; }),
  on(DART, /(?<=[=?(,:]\s*(?:\w+\s*\.\s*)?)(md5|sha1|sha224|sha256|sha384|sha512)(?=\s*[,;)\]}:])/g, (m, t, i) => (uses(t, /^crypto$/) && !/^(?:\w+\.)?Hmac$/.test(callee(t, i)) && !forHmac(t, i) ? [h(hashOf(m[1]), 'package:crypto ' + m[1], I)] : [])),
  // package:cryptography
  on(DART, /\b(Sha1|Sha224|Sha256|Sha384|Sha512|Blake2b|Blake2s)\s*\(\s*\)/g, (m, t, i) => (uses(t, CG) && !SKIPHASH.test(callee(t, i)) ? [h(hashOf(m[1]), 'cryptography ' + m[1], I)] : [])),
  on(DART, /\bHmac\s*\.\s*(sha1|sha224|sha256|sha384|sha512)\s*\(\s*\)|\bHmac\s*\(\s*(?:\w+\s*\.\s*)?(Sha1|Sha224|Sha256|Sha384|Sha512)\s*\(\s*\)\s*\)/g, (m, t, i) => (uses(t, CG) && !/^(?:\w+\.)?(?:Pbkdf2|Hkdf)$/.test(callee(t, i)) ? [h(hmacOf(m[1] ?? m[2]), 'cryptography Hmac ' + (m[1] ?? m[2]), I)] : [])),
  on(DART, /\b(AesGcm|AesCbc|AesCtr)\s*\.\s*with(128|192|256)bits\b/g, (m, t) => (uses(t, CG) ? [h(aesOf(m[2]), 'cryptography ' + m[1] + ' ' + m[2], C)] : [])),
  on(DART, /\bX?[Cc]hacha20\s*(?:\.\s*poly1305Aead\b|\()/g, (m, t) => (uses(t, CG) ? [h('chacha20-poly1305', 'cryptography ChaCha20-Poly1305', C)] : [])),
  on(DART, /\b(Ed25519|X25519)\s*\(\s*\)/g, (m, t) => (uses(t, CG) ? [h(m[1].toLowerCase(), 'cryptography ' + m[1])] : [])),
  on(DART, /\b(Ecdsa|Ecdh)\s*\.\s*(p256|p384|p521)\b/g, (m, t) => (uses(t, CG) ? hs([curveOf(m[2])], 'cryptography ' + m[1] + ' ' + m[2], m[1] === 'Ecdh' ? C : ID) : [])),
  on(DART, /\b(RsaPss|RsaSsaPkcs1v15)\s*\(/g, (m, t) => (uses(t, CG) ? [h(m[1] === 'RsaPss' ? 'rsa-pss' : 'rsa-pkcs1', 'cryptography ' + m[1], ID)] : [])),
  on(DART, /\b(Pbkdf2|Hkdf)\s*(?:\.\s*(hmacSha1|hmacSha256|hmacSha512))?\s*\(/g, (m, t, i) => {
    if (!uses(t, CG)) return [];
    const a = args(t, i + m[0].length), x = m[2] ?? (/Sha(1|224|256|384|512)\b|\bsha(1|224|256|384|512)\b/.exec(a) ?? []).slice(1).find(Boolean);
    if (m[1] === 'Hkdf') return [h(x && x !== '1' ? 'hkdf-sha256' : 'unknown', 'cryptography Hkdf', C)];
    return [h(x ? pbk(/^\d/.test(x) ? 'SHA' + x : x) : 'unknown', 'cryptography Pbkdf2', C)];
  }),
  on(DART, /\bArgon2(?:id|i|d)\s*\(/g, (m, t) => (uses(t, CG) ? [h('argon2', 'cryptography Argon2', C)] : [])),
  // pointycastle
  on(DART, /\b(?:Digest|Mac|KeyDerivator|BlockCipher|PaddedBlockCipher|AEADBlockCipher|AEADCipher|StreamCipher|Signer|AsymmetricBlockCipher)\s*\(\s*(?:(['"])([^'"\n]{1,60})\1|([A-Za-z_][\w.]*)\s*\))/g, (m, t) => {
    if (!uses(t, PC)) return [];
    const kind = /^\w+/.exec(m[0])[0], name = m[2] ?? dname(t, m[3]) ?? '', parts = name.split('/'), via = 'pointycastle ' + name;
    if (kind === 'Digest') return hs([hashOf(name)], via, I);
    if (kind === 'Mac') return /\/HMAC$/i.test(name) ? hs([hmacOf(parts[0])], via, I) : [];
    if (kind === 'KeyDerivator') return /PBKDF2/i.test(name) ? [h(pbk(parts[0]), via, C)] : /HKDF/i.test(name) ? [h('hkdf-sha256', via, C)] : /scrypt/i.test(name) ? [h('scrypt', via, C)] : /argon2/i.test(name) ? [h('argon2', via, C)] : [];
    if (kind === 'Signer') return hs(/PSS/i.test(name) ? ['rsa-pss'] : /ECDSA/i.test(name) ? ['ecdsa'] : /RSA/i.test(name) ? ['rsa-pkcs1', /^(?:SHA-1|MD5)$/i.test(parts[0]) ? hashOf(parts[0]) : null] : [], via, ID);
    if (kind === 'AsymmetricBlockCipher') return /^RSA/i.test(name) ? [h(/OAEP/i.test(name) ? 'rsa-oaep' : /PKCS1/i.test(name) ? 'rsa-pkcs1' : 'rsa', via, C)] : [];
    const c = cipherName(parts[0]);
    return c ? [h(c === 'aes-unknown' ? pcKey(t) : c, via, C)] : [];
  }),
  on(DART, /\b(SHA1|SHA224|SHA256|SHA384|SHA512|SHA512t|SHA3|MD5|Blake2b)Digest\s*\(/g, (m, t, i) => (uses(t, PC) && !SKIPHASH.test(callee(t, i)) ? hs([hashOf(m[1])], 'pointycastle ' + m[1] + 'Digest', I) : [])),
  on(DART, /\bHMac\s*(?:\.\s*withDigest)?\s*\(\s*(SHA1|SHA224|SHA256|SHA384|SHA512|MD5|SHA3)Digest\b/g, (m, t, i) => (uses(t, PC) && !/^(?:PBKDF2KeyDerivator|ECDSASigner)$/.test(callee(t, i)) ? [h(hmacOf(m[1]) ?? 'hmac-sha256', 'pointycastle HMac ' + m[1], I)] : [])),
  on(DART, /\b(PBKDF2KeyDerivator|HKDFKeyDerivator)\s*\(\s*(?:HMac\s*(?:\.\s*withDigest)?\s*\(\s*)?(\w+?)Digest\b/g, (m, t) => (uses(t, PC) ? [h(m[1] === 'HKDFKeyDerivator' ? 'hkdf-sha256' : pbk(m[2]), 'pointycastle ' + m[1] + ' ' + m[2], C)] : [])),
  on(DART, /\b(Scrypt|Argon2BytesGenerator)\s*\(/g, (m, t) => (uses(t, PC) ? [h(m[1] === 'Scrypt' ? 'scrypt' : 'argon2', 'pointycastle ' + m[1], C)] : [])),
  on(DART, /\b(AESEngine|AESFastEngine|AESLightEngine|DESedeEngine|DESEngine|RC4Engine|ChaCha7539Engine|ChaCha20Engine|ChaCha20Poly1305)\s*\(/g, (m, t) => (uses(t, PC) ? [h(/^AES/.test(m[1]) ? pcKey(t) : cipherName(m[1].replace(/Engine$|7539/g, '')), 'pointycastle ' + m[1], C)] : [])),
  on(DART, /\b(RSAKeyGenerator|RSAKeyGeneratorParameters|RSASigner|PSSSigner|OAEPEncoding|PKCS1Encoding|ECDSASigner|ECDHBasicAgreement|RSAEngine)\b(?:\s*\.\s*\w+)?\s*\(/g, (m, t, i) => {
    if (!(uses(t, PC) || (m[1] === 'RSASigner' && uses(t, /^encrypt$/)))) return [];
    const k = m[1], a = args(t, t.indexOf('(', i + k.length) + 1), weak = /^\s*(?:SHA1|MD5)Digest\b|RSASignDigest\s*\.\s*SHA1\b/.exec(a);
    if (k === 'RSASigner') return hs(['rsa-pkcs1', weak ? hashOf(/MD5/.test(weak[0]) ? 'md5' : 'sha1') : null], 'RSASigner', ID);
    if (k === 'RSAEngine') return /^(?:OAEPEncoding|PKCS1Encoding)/.test(callee(t, i)) || /OAEPEncoding|PKCS1Encoding|RSASigner|PSSSigner/.test(t) ? [] : [h('rsa', 'pointycastle RSAEngine', C)];
    return [h(get(table('RSAKeyGenerator:rsa RSAKeyGeneratorParameters:rsa PSSSigner:rsa-pss OAEPEncoding:rsa-oaep PKCS1Encoding:rsa-pkcs1 ECDSASigner:ecdsa ECDHBasicAgreement:ecdh'), k), 'pointycastle ' + k, /Encoding|Agreement/.test(k) ? C : ID)];
  }),
  on(DART, /\bECDomainParameters\s*\(\s*([^,()\s]+)|\bECCurve_(\w+)\s*\(/g, (m, t) => {
    const n = m[2] ?? S(val(t, 'dart', m[1])), c = curveOf(n), agree = /ECDHBasicAgreement/.test(t);
    return uses(t, PC) && c ? hs([c], 'pointycastle curve ' + n, agree ? C : ID) : [];
  }),
  // package:encrypt
  on(DART, /\bAES\s*\(\s*([^,()]+(?:\([^()]*\))?)/g, (m, t) => (uses(t, /^encrypt$/) ? [h(dartAes(dartBytes(t, m[1])) ?? keySize(t), 'encrypt AES', C)] : [])),
  on(DART, /\bEncrypter\s*\(\s*(RSA|Fernet)\s*\(/g, (m, t, i) => (uses(t, /^encrypt$/) ? (m[1] === 'Fernet' ? [h('aes-128', 'encrypt Fernet', C), h('hmac-sha256', 'encrypt Fernet', I)] : [h(/RSAEncoding\s*\.\s*OAEP/.test(args(t, i + m[0].length)) ? 'rsa-oaep' : 'rsa-pkcs1', 'encrypt RSA', C)]) : [])),
  // JSON Web Tokens
  on(DART, /\bJWTAlgorithm\s*\.\s*(HS256|HS384|HS512|RS256|RS384|RS512|ES256K?|ES384|ES512|PS256|PS384|PS512|EdDSA)\b/g, (m, t) => (uses(t, /jsonwebtoken|jwt/) ? jwt([m[1]], 'JWTAlgorithm') : [])),
  on(DART, /\.\s*sign\s*\(\s*(SecretKey|RSAPrivateKey|ECPrivateKey|EdDSAPrivateKey)\s*\(/g, (m, t, i) => (uses(t, /jsonwebtoken/) && !/\balgorithm\s*:/.test(args(t, t.indexOf('(', i) + 1)) ? jwt([get(table('SecretKey:HS256 RSAPrivateKey:RS256 ECPrivateKey:ES256 EdDSAPrivateKey:EdDSA'), m[1])], 'dart_jsonwebtoken default') : [])),
  on(DART, /\bJWT\s*\.\s*(?:verify|tryVerify)\s*\(\s*[^,()]+,\s*(SecretKey|RSAPublicKey|ECPublicKey|EdDSAPublicKey)\s*\(/g, (m, t) => (uses(t, /jsonwebtoken/) ? jwt([get(table('SecretKey:HS256 RSAPublicKey:RS256 ECPublicKey:ES256 EdDSAPublicKey:EdDSA'), m[1])], 'JWT.verify') : [])),
  on(DART, /\b(?:(?:algorithm|alg)\s*:|JsonWebKey\s*\.\s*generate\s*\()\s*(?:(['"])([\w+-]+)\1|([A-Za-z_]\w*)(?=\s*[,)}\]]))/g, (m, t) => (uses(t, /^(?:jose|jaguar_jwt|corsac_jwt|dart_jsonwebtoken)$/) ? jwt([m[2] ?? dname(t, m[3]) ?? ''], 'Dart JOSE') : [])),
  // basic_utils and webcrypto
  on(DART, /\b(CryptoUtils|X509Utils)\s*\.\s*(\w+)\s*\(/g, (m, t) => {
    if (!uses(t, /^basic_utils$/)) return [];
    if (m[1] === 'X509Utils') return [h('x509-classic', 'basic_utils X509Utils ' + m[2], ID)];
    const x = /^(?:generateRSAKeyPair|rsaPrivateKeyFromPem\w*|rsaPublicKeyFromPem\w*)$/.test(m[2]) ? 'rsa' : /^(?:rsaSign|rsaVerify)$/.test(m[2]) ? 'rsa-pkcs1' : /^(?:generateEcKeyPair|ecSign|ecVerify|ecPrivateKeyFromPem|ecPublicKeyFromPem)$/.test(m[2]) ? 'ecdsa' : hashOf(/^get(Sha1|Sha256|Md5)Thumbprint/.exec(m[2])?.[1] ?? '');
    return x ? [h(x, 'basic_utils ' + m[2], /^(?:sha|md5)/.test(x) ? I : ID)] : [];
  }),
  on(DART, /\b(HmacSecretKey|Pbkdf2SecretKey|HkdfSecretKey)\s*\.\s*(?:importRawKey|importJsonWebKey|generateKey)\s*\(|\bHash\s*\.\s*(sha1|sha256|sha384|sha512)\s*\.\s*digest/g, (m, t, i) => {
    if (!uses(t, /^webcrypto$/)) return [];
    if (m[2]) return [h(hashOf(m[2]), 'webcrypto hash ' + m[2], I)];
    const own = /\bHash\s*\.\s*(sha\d+)/.exec(args(t, i + m[0].length))?.[1], derive = /\bderiveBits\s*\([^)]*?\bHash\s*\.\s*(sha\d+)/.exec(t)?.[1];
    if (m[1] === 'HmacSecretKey') return [h(hmacOf(own ?? '') ?? 'unknown', 'webcrypto HMAC', I)];
    return m[1] === 'Pbkdf2SecretKey' ? [h(derive ? pbk(derive) : 'unknown', 'webcrypto PBKDF2', C)] : [h(derive && derive !== 'sha1' ? 'hkdf-sha256' : 'unknown', 'webcrypto HKDF', C)];
  }),
  on(DART, /\b(AesGcmSecretKey|AesCbcSecretKey|AesCtrSecretKey|EcdsaPrivateKey|EcdhPrivateKey|RsassaPkcs1V15PrivateKey|RsaPssPrivateKey|RsaOaepPrivateKey)\s*\.\s*generateKey\s*\(\s*(?:EllipticCurve\s*\.\s*(p256|p384|p521)|(128|192|256))?/g, (m, t) => {
    if (!uses(t, /^webcrypto$/)) return [];
    const k = m[1], via = 'webcrypto ' + k;
    if (/^Aes/.test(k)) return [h(aesOf(m[3]), via, C)];
    if (/^Ec/.test(k)) return hs([curveOf(m[2] ?? 'p256')], via, k === 'EcdhPrivateKey' ? C : ID);
    return [h(k === 'RsaOaepPrivateKey' ? 'rsa-oaep' : k === 'RsaPssPrivateKey' ? 'rsa-pss' : 'rsa-pkcs1', via, k === 'RsaOaepPrivateKey' ? C : ID)];
  }),
  // passwords, and certificates a TLS context loads
  on(DART, /\b(?:BCrypt|DBCrypt\s*\(\s*\)|FlutterBcrypt)\s*\.\s*(hashpw|checkpw|gensalt|hashPw|verify|hashPwWithSalt|saltWithRounds)\b/g, () => [h('bcrypt', 'Dart bcrypt', C)]),
  on(DART, /\b(?:DArgon2Flutter|argon2|Argon2)\s*\.\s*(hashPasswordString|hashPasswordBytes|verifyHashString|verifyHashBytes)\b/g, () => [h('argon2', 'Dart argon2', C)]),
  on(DART, /\.\s*(useCertificateChain|useCertificateChainBytes|setTrustedCertificates|setTrustedCertificatesBytes)\s*\(/g, (m, t) => (uses(t, /^dart:io$/) ? [h('x509-classic', 'SecurityContext ' + m[1], ID)] : [])),
];

// ── manifests ────────────────────────────────────────────────────────────────────────────────────────────────────────
/** parentKey(t, i) → the key a YAML line at i sits under (the nearest line above it that is less indented, or a key line
 *  at its own depth above a list item) */
export function parentKey(t, i) {
  const n = /^[ \t]*/.exec(t.slice(i))[0].length, item = /^[ \t]*-/.test(t.slice(i, i + 200));
  for (const l of t.slice(Math.max(0, i - 8000), i).split('\n').reverse()) {
    const d = /^[ \t]*/.exec(l)[0].length, key = /^[ \t]*([\w.-]+)[ \t]*:/.exec(l);
    if (/^\s*$/.test(l) || d > n) continue;
    if (d < n) return key ? key[1] : '';
    if (item && key) return key[1];
  }
  return '';
}
const MANIFEST_RULES = [
  man(/^cpanfile$/, /^[ \t]*(?:requires|recommends|suggests|test_requires|build_requires|configure_requires|author_requires)\s*\(?\s*(['"])([\w:]+)\1/gm, (m) => deps([m[2]], 'cpanfile')),
  man(/^rockspec$/, /\bdependencies\s*=\s*\{/g, (m, t, i) => deps(strs(args(t, i + m[0].length)).map((s) => /^[\w.-]+/.exec(s.trim())?.[0] ?? ''), 'rockspec')),
  man(/^mix$/, /\{\s*:(\w+)\s*,/g, (m) => deps([m[1]], 'mix dependency')),
  man(/^rebar$/, /\{\s*deps\s*,\s*\[/g, (m, t, i) => deps([...args(t, i + m[0].length).matchAll(/\{\s*([a-z]\w*)\s*,|(?:^|[[,])\s*([a-z]\w*)\s*(?=[,\]]|$)/g)].map((x) => x[1] ?? x[2]), 'rebar dependency')),
  man(/^appsrc$/, /\{\s*applications\s*,\s*\[/g, (m, t, i) => deps(args(t, i + m[0].length).match(/[a-z]\w*/g) ?? [], 'application')),
  man(/^cabal$/, /^[ \t]*build-depends[ \t]*:/gim, (m, t, i) => deps(t.slice(i + m[0].length, i + 4000).split(/\n(?=[ \t]*[\w-]+[ \t]*:|\S)/)[0].split(/[,\n]/).map((s) => /^\s*([A-Za-z][\w-]*)/.exec(s)?.[1] ?? ''), 'build-depends')),
  man(/^hpack$/, /^[ \t]*-[ \t]+([A-Za-z][\w-]*)/gm, (m, t, i) => (/^name[ \t]*:/m.test(t) && /^(?:library|executables?|tests|benchmarks|ghc-options|source-dirs)[ \t]*:/m.test(t) && parentKey(t, i) === 'dependencies' ? deps([m[1]], 'hpack dependency') : [])),
  man(/^pubspec$/, /^[ \t]+([A-Za-z_]\w*)[ \t]*:/gm, (m, t, i) => (/^(?:dev_)?dependencies$|^dependency_overrides$/.test(parentKey(t, i)) ? deps([m[1]], 'pub package') : [])),
];

// a private key loaded from a path inside the repository, in any of these languages
const KEY_RULE = on(/^(?:perl|lua|elixir|mix|erlang|haskell|dart)$/, /(["'])([\w.\/\\-]{1,200}?(?:\.key|\.pem|\.p8|id_(?:rsa|ed25519|ecdsa|dsa)))\1/g, (m, t, i) => keyFile(t, i, m[2], 'private key file'));

/** every rule: Perl, Lua, Elixir and Erlang, Haskell, Dart, the manifests, and key files loaded from the repository */
export const RULES = [...PERL_RULES, ...LUA_RULES, ...BEAM_RULES, ...HS_RULES, ...DART_RULES, ...MANIFEST_RULES, KEY_RULE];

export default Object.freeze({ NAME, applies, RULES });
