// rules-python.mjs — Python, Ruby and PHP: the calls their crypto libraries are made with, read through the imports
// that bind them and the constants that hold an algorithm's name.
//   { NAME, applies(kind, path), RULES: [[regex (global), fn(match, text, index, path) → [[primitive, axis, via], ...]], ...] }
// It reads code only. A match that starts inside a string, a docstring, a heredoc, a Ruby =begin block, a PHP '#'
// comment or the HTML around a PHP block is not a use: the reader blanks the comments it knows, and the rest is blanked
// here. A name written in a string counts only where it sits in an algorithm-taking position: an argument of a call
// the file binds to a crypto library, or a setting whose key takes an algorithm. Manifests (requirements files,
// Gemfile, composer.json) are read by the config rules. Names are written as tables of words, so this file reads to a
// scanner as data. Pure and total.
// An algorithm's name is often not written where it is used: it sits in a constant, a dict, hash or array read by key,
// a class attribute, an Enum member, a default argument, a dataclass field, a setting read with a fallback, an
// f-string or interpolated string with constant parts, or a helper's parameter. vals() follows those through the
// file's own assignments; a Jupyter notebook reaches this module as the Python its code cells hold (x.ipynb.py).
// An ERB view (x.html.erb, read as a page) is Ruby only inside its tags, the way a PHP file is PHP only inside its blocks.
import { table, aesOf, cipherOf, CURVES, JWT, nearest } from './lexicon.mjs';

export const NAME = 'python';

/** applies(kind, path) → Python and Ruby files (read as '#' files), PHP files (read as C-like), ERB views (pages) */
export function applies(kind, path) {
  return /^(?:hash .*\.(?:py|rb)|js .*\.php|html .*\.erb)$/is.test(String(kind) + ' ' + String(path));
}

const own = (o, k) => (Object.hasOwn(o, k) ? o[k] : undefined);
const C = 'confidentiality', I = 'integrity', ID = 'identity';
/** langOf(path) → 'py' | 'rb' | 'php' by the path's extension, an ERB view as Ruby */
const langOf = (path) => String(path).split('.').pop().toLowerCase().replace(/^erb$/, 'rb');
/** clean(s) → text taken from the code, fit for a via: word characters and a few marks, at most 40 */
const clean = (s) => String(s).replace(/[^\w.:@+ -]/g, '').slice(0, 40);

// ── reading the code ─────────────────────────────────────────────────────────────────────────────────────────────────
// one text at a time: what is worked out about it (its code, its imports, its constants) is kept until the next text;
// a value asked for again while it is still being worked out (a name set from itself) is found empty
let memoText = null, memoMap = new Map();
function memo(t, key, make) {
  if (memoText !== t) { memoText = t; memoMap = new Map(); }
  if (!memoMap.has(key)) { memoMap.set(key, []); memoMap.set(key, make()); }
  return memoMap.get(key);
}
const DEAD = '\u0000';
const blank = (s) => s.replace(/[^\n]/g, DEAD);
// heredoc bodies (Ruby <<~EOS, PHP <<<EOS) and Ruby =begin blocks, read line by line: the body is blanked through its
// closing line, or to the end of the file when it never closes; the line that opens a heredoc stays code
const OPENS = { rb: /<<[~-]?(['"`]?)([A-Z_]\w*)\1|^=begin\b/, php: /<<<[ \t]*(['"]?)([A-Za-z_]\w*)\1[ \t]*$/ };
function bodies(t, l) {
  let close = null;
  return t.split('\n').map((line) => {
    if (close) { if (close.test(line)) close = null; return blank(line); }
    const o = OPENS[l].exec(line);
    if (o) close = o[2] ? new RegExp(`^[ \\t]*${o[2]}\\b`) : /^=end\b/;
    return o && !o[2] ? blank(line) : line;
  }).join('\n');
}
// strings, and in PHP its '#' comments and the HTML between ?> and <?php; a Ruby "#{…}" inside a string is code
const STR = {
  py: /[rRbBuUfF]{0,2}(?:"""[\s\S]*?(?:"""|$)|'''[\s\S]*?(?:'''|$)|"(?:\\.|[^"\\\n])*"?|'(?:\\.|[^'\\\n])*'?)/g,
  rb: /"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|%r(?:\{[^}\n]*\}|\[[^\]\n]*\]|\([^)\n]*\)|\|[^|\n]*\|)|(?<=(?:[=!]~|[(,=]|\b(?:when|if|unless|match|scan|sub|gsub))[ \t]*)\/(?![\s=])(?:\\.|[^/\\\n])+\//g,
  php: /'(?:\\[\s\S]|[^'\\])*'|"(?:\\[\s\S]|[^"\\])*"|#(?!\[)[^\n]*|\?>[\s\S]*?(?:<\?(?:php\b|=)|$)/g,
};
/** liveOf(t, l) → the text with every character that is not code replaced by DEAD (newlines kept, same length) */
function liveOf(t, l) {
  return memo(t, 'live ' + l, () => {
    let s = l === 'py' ? t : bodies(t, l);
    if (l === 'php') { const k = s.search(/<\?(?:php\b|=)/), cut = k === -1 ? s.length : k; s = blank(s.slice(0, cut)) + s.slice(cut); }
    return s.replace(STR[l], (m) => (l === 'rb' ? m.replace(/#\{[^}\n]*\}|[^\n]/g, (x) => (x.length > 1 ? x : DEAD)) : blank(m)));
  });
}
/** has(t, l, re) → whether the file's code (its strings and comments aside) shows re, worked out once per text */
const has = (t, l, re) => memo(t, 'has ' + l + ' ' + re.source, () => re.test(liveOf(t, l)));
// an ERB view's Ruby: the code inside each <% %>, <%= %> and <%- -%> tag, which ends a statement (its close reads as
// ';'); the page around the tags, their own marks, <%# %> comments, <%% escapes and a '#' comment inside a tag are blank.
// One view at a time is kept, apart from memo, so the rules of one view share what is worked out about its Ruby.
// A tag's body never runs past the next '<%', so a tag left open costs no more than the text to the next one.
const ERB_TAG = /<%(?!%)([=#-]?)((?:[^%<]|%(?!>)|<(?!%))*?)(-?%>)|[^\n<]+|[^\n]/g;
let erbIn = null, erbOut = '';
function erbOf(t) {
  if (erbIn !== t) {
    erbIn = t;
    erbOut = t.replace(ERB_TAG, (m, mark, code, close) => (close ? blank('<%' + mark) + (mark === '#' ? blank(code) : code.replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|#[^\n]*/g, (s) => (s[0] === '#' ? blank(s) : s))) + ';' + blank(close.slice(1)) : blank(m)));
  }
  return erbOut;
}
/** codeOf(t, path) → the text a rule reads: an ERB view's Ruby, any other file as it is */
const codeOf = (t, p) => (/\.erb$/i.test(p) ? erbOf(t) : t);
// R(langs, re, fn) → a rule that runs on those languages, and only when the match starts in code
const R = (langs, re, fn) => [re, (m, t, i, path) => { const p = String(path), l = langOf(p), s = codeOf(t, p); return langs.includes(l) && liveOf(s, l)[i] !== DEAD ? fn(m, s, i, l, p) : []; }];
// RS(re, fn) → a rule for a string: it runs when the string itself sits in code (what comes before it is code)
const RS = (re, fn) => [re, (m, t, i, path) => { const p = String(path), l = langOf(p), s = codeOf(t, p), live = liveOf(s, l); return live[i - 1] !== DEAD ? fn(m, live, i, l, s) : []; }];

// Python imports: local name → what it is bound to ('import hmac as _hmac' → _hmac: hmac; 'from a.b import c as d' → d: a.b.c)
function imports(t) {
  return memo(t, 'imports', () => {
    const out = new Map(), code = liveOf(t, 'py');
    for (const m of code.matchAll(/^[ \t]*import[ \t]+([\w. \t,]+)/gm)) {
      for (const part of m[1].split(',')) {
        const [mod, as] = part.trim().split(/\s+as\s+/), head = mod.split('.')[0];
        out.set(as ?? head, as ? mod : head);
      }
    }
    for (const m of code.matchAll(/^[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]+(\([^)]*\)|[^\n]*)/gm)) {
      for (const part of m[2].replace(/[()\\]/g, ' ').split(',')) {
        const [name, as] = part.trim().split(/\s+as\s+/);
        if (/^\w+$/.test(name)) out.set(as ?? name, m[1] + '.' + name);
      }
    }
    return out;
  });
}
/** fq(t, dotted) → the dotted name with its first part read through the imports, Cryptodome read as Crypto */
const fq = (t, dotted) => { const parts = dotted.split('.'); return [imports(t).get(parts[0]) ?? parts[0], ...parts.slice(1)].join('.').replace(/^Cryptodome\./, 'Crypto.'); };

// args(t, j, line) → the top-level arguments of the call whose list starts at j (just past its '('), trimmed; at most
// 2000 characters are read. With line set, a list written without parentheses (Ruby) stops at the end of its line or
// statement.
const TOK = /'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"|[^'"()[\]{},;\n]+|[\s\S]/g;
function args(t, j, line) {
  const out = [];
  let depth = 0, cur = '';
  for (const [tok] of t.slice(j, j + 2000).matchAll(TOK)) {
    if (')]}'.includes(tok)) { if (!depth) break; depth--; }
    if ('([{'.includes(tok)) depth++;
    if (line && !depth && /^[\n;]$/.test(tok)) break;
    if (tok === ',' && !depth) { out.push(cur.trim()); cur = ''; } else cur += tok;
  }
  out.push(cur.trim());
  return out.filter(Boolean);
}
/** exprAt(t, j) → the expression written from j: to a top-level , or ; or the end of its line, or the bracket that
 *  closes round it ('' when nothing is written there) */
const exprAt = (t, j) => args(t, j, true)[0] ?? '';
/** closeAt(s, j) → where the bracket closes that opens just before j, or -1 */
function closeAt(s, j) {
  let depth = 0, k = j;
  for (const [tok] of s.slice(j).matchAll(TOK)) {
    if (')]}'.includes(tok)) { if (!depth) return k; depth--; }
    if ('([{'.includes(tok)) depth++;
    k += tok.length;
  }
  return -1;
}
/** splitTop(e, re) → e cut at every match of re that lies outside its strings and brackets */
function splitTop(e, re) {
  const parts = [''];
  let depth = 0;
  for (const [tok] of e.matchAll(TOK)) {
    depth += '([{'.includes(tok) - ')]}'.includes(tok);
    const bits = depth || /^['"]/.test(tok) ? [tok] : tok.split(re);
    parts.push(parts.pop() + bits[0], ...bits.slice(1));
  }
  return parts.map((p) => p.trim());
}
// a keyword argument in any of the three languages: name=…, name: …, :name => …, 'name' => …
const KW = /^:?['"]?\w+['"]?\s*(?:=>|=(?!=)|:(?!:))\s*/;
const kw = (list, names) => { for (const a of list) { const m = KW.exec(a); if (m && names.split(' ').includes(m[0].replace(/[\s:'"=>]/g, ''))) return a.slice(m[0].length); } return undefined; };
const pos = (list, k) => list.filter((a) => !KW.test(a))[k];

// ── what an expression stands for ────────────────────────────────────────────────────────────────────────────────────
// A value vals() works out is a string's text, a number, or, marked with MARK in front, what the file does not set: the
// last part of a name (ALGORITHMS.RS256 → RS256, hashlib.sha512 → sha512) or a call as written.
const MARK = '\u0001';
const STRING = /^([rRbBuUfF]{0,2})(['"])((?:\\.|(?!\2)[^\\\n])*)\2$/;
const NAMEX = /^[$@]{0,2}[A-Za-z_]\w*(?:\s*(?:\.|::|->|\\)\s*\$?[A-Za-z_]\w*)*$/;
// what changes nothing about the name a value gives: .freeze, .to_s, .upper(), an Enum member's .value or .name (PHP's
// ->value), a Ruby .new without arguments (OpenSSL::Digest::SHA256.new names SHA256)
const NOOP = /(?:(?:\.|->)(?:freeze|to_s|to_sym|upcase|downcase|value|name|new)|\.(?:upper|lower|strip)\(\s*\))+$/;
const CALLX = /^([A-Za-z_$@\\][\w$@.:\\>-]*?)\s*\(/;
/** call(x) → [callee, its arguments] when x is one call written whole, else null */
function call(x) {
  const c = CALLX.exec(x);
  return c && closeAt(x, c[0].length) === x.length - 1 ? [c[1], args(x, c[0].length)] : null;
}
const ENTRY = /^(:?)(['"]?)([\w.@+/-]+)\2\s*(=>|:(?!:)|=(?!=))\s*([\s\S]*)$/;
const entry = (p) => { const m = ENTRY.exec(p); return m ? [m[3], m[5]] : [null, p]; };
const INTERP = { py: /\{([^{}]+)\}/g, rb: /#\{([^{}]+)\}/g, php: /\{\$([^{}]+)\}|\$(\w+(?:->\w+)*)/g };
/** fill(t, l, string match) → a string's text with its parts read as constants: a Python f-string's {X} (a format spec
 *  after : or ! dropped), Ruby's #{X} and PHP's {$x} and $x in double quotes; a part the file does not set reads as
 *  its name. read(part) → the text a part stands for (by default its first value) */
function fill(t, l, [, pre, q, s], read = (e) => (vals(t, l, e)[0] ?? '').replace(MARK, '')) {
  const on = l === 'py' ? /f/i.test(pre) : q === '"';
  return on ? s.replace(INTERP[l], (m, a, b) => read(l === 'py' ? a.split(/!|:(?!:)/)[0] : a ?? b)) : s;
}

/** vals(t, l, expr) → what an expression may stand for in this file: a string's text, a number, every value of a list,
 *  tuple, set, dict, hash or array, the entry a key or .get picks, what a name is set to (by assignment, a class
 *  attribute, an Enum member, a default, a keyword or named argument, define(), a dict key, or what the calls of the
 *  helper it is a parameter of pass in), either side of an or, || or ?:, a setting's fallback, the parts of a joined
 *  string; [] for nothing */
function vals(t, l, e) {
  const x = String(e ?? '').trim().replace(NOOP, '');
  return x ? memo(t, 'v ' + l + ' ' + x, () => valsOf(t, l, x)) : [];
}
function valsOf(t, l, x) {
  const alt = splitTop(x, /\s(?:if|else|or)\s|\|\||\?\?|\?:|\s\?\s|\s:\s/);
  if (alt.length > 1) return alt.flatMap((p) => vals(t, l, p));
  const cat = splitTop(x, l === 'php' ? /\./ : /\+/);
  if (cat.length > 1) return cat.some((p) => /^[[({]/.test(p)) ? cat.flatMap((p) => vals(t, l, p)) : [cat.map((p) => (vals(t, l, p)[0] ?? '').replace(MARK, '')).join('')];
  const s = STRING.exec(x);
  if (s) return [fill(t, l, s)];
  if (/^-?\d+$/.test(x)) return [x];
  const sym = /^:(\w+)$/.exec(x);
  if (sym) return [sym[1]];
  if (/^(?:%[wi])?[[({]/.test(x)) return items(t, l, x).flatMap((v) => vals(t, l, v[1]));
  const sub = /\[([^[\]]*)\]$/.exec(x);
  if (sub) return pick(t, l, items(t, l, x.slice(0, sub.index)), sub[1]).flatMap((v) => vals(t, l, v[1]));
  const c = call(x);
  if (c) return callVals(t, l, c, x);
  if (!NAMEX.test(x)) return [];
  const n = /\w+$/.exec(x)[0], set = [...defsOf(t, l, n), ...paramsOf(t, l, n)].flatMap((v) => vals(t, l, v));
  return set.length ? set : [MARK + n];
}
// calls that pass a value through, settings read with a fallback, dataclass and pydantic field defaults, containers
const PASS = /^(?:list|tuple|set|frozenset|sorted|str|String|Array|strval|strtolower|strtoupper)$/;
function callVals(t, l, [callee, a], x) {
  const f = /\w*$/.exec(callee)[0], base = callee.slice(0, callee.length - f.length).replace(/(?:\.|::|->)$/, '');
  if (PASS.test(f)) return vals(t, l, a[0]);
  if (f === 'getattr') { const n = STRING.exec(pos(a, 1) ?? ''); return [...vals(t, l, n ? pos(a, 0) + '.' + n[3] : pos(a, 1)), ...vals(t, l, pos(a, 2))]; }
  if (/^(?:get|fetch|getenv|env|config|setdefault)$/.test(f)) return [...pick(t, l, items(t, l, base), pos(a, 0)).flatMap((v) => vals(t, l, v[1])), ...vals(t, l, kw(a, 'default fallback') ?? pos(a, 1))];
  if (/^(?:field|Field)$/.test(f)) return vals(t, l, kw(a, 'default') ?? pos(a, 0));
  if (/^(?:array|dict|OrderedDict|frozendict|MappingProxyType)$/.test(f)) return items(t, l, x).flatMap((v) => vals(t, l, v[1]));
  return f === 'auto' ? [] : [MARK + x];
}
/** items(t, l, expr) → the [key, value] entries of the list, tuple, set, dict, hash or array an expression stands for
 *  (the key null for a list item): written there, set to the name it is, or picked from another by key */
function items(t, l, e) {
  const x = String(e ?? '').trim().replace(NOOP, '');
  return memo(t, 'i ' + l + ' ' + x, () => {
    const w = /^%[wi][[({]([^\])}]*)/.exec(x);
    if (w) return w[1].trim().split(/\s+/).map((s) => [null, `'${s}'`]);
    if (/^[[({]/.test(x)) return args(x, 1).map(entry);
    const c = call(x), f = c ? /\w*$/.exec(c[0])[0] : '';
    if (f === 'array') return c[1].map(entry);
    if (/^(?:dict|OrderedDict|frozendict|MappingProxyType|list|tuple|set|frozenset)$/.test(f)) return c[1].length === 1 && !KW.test(c[1][0]) ? items(t, l, c[1][0]) : c[1].map(entry);
    const sub = /\[([^[\]]*)\]$/.exec(x);
    if (sub) return pick(t, l, items(t, l, x.slice(0, sub.index)), sub[1]).flatMap((v) => items(t, l, v[1]));
    return NAMEX.test(x) ? defsOf(t, l, /\w+$/.exec(x)[0]).flatMap((v) => items(t, l, v)) : [];
  });
}
/** pick(t, l, entries, key) → the entries a key picks, by its text or what it is set to; a list item by its index;
 *  every entry when the key picks none (a key the file does not set may be any of them) */
function pick(t, l, es, k) {
  const want = [String(k ?? '').trim().replace(/^:|^(['"])(.*)\1$/, '$2'), ...vals(t, l, k)];
  const hit = es.filter((v) => want.includes(v[0]));
  return hit.length ? hit : /^-?\d+$/.test(want[0]) && es.at(Number(want[0])) ? [es.at(Number(want[0]))] : es;
}
/** defsOf(t, l, name) → the expressions a name is set to in this file: an assignment (typed, a class attribute, a
 *  constant, self.x, @x, $x, $this->x, const X, a keyword argument or a default, ||= and ??=), an entry under that key
 *  (a dict's "x":, a Ruby x: or :x =>, a PHP 'x' =>, a named argument), or define('X', …); never one inside a string */
function defsOf(t, l, n) {
  return memo(t, 'd ' + l + ' ' + n, () => {
    const live = liveOf(t, l);
    const re = new RegExp(`(?<![\\w$])\\$?${n}\\s*${l === 'py' ? '(?::[^=\\n]{0,80}?)?' : ''}(?:\\|\\||\\?\\?)?=(?![=>~])\\s*|(?<![\\w$:])(?:(['"])${n}\\1|:${n}|${n}(?=:)${l === 'py' ? '(?!)' : ''})\\s*(?:=>|:(?!:))\\s*|\\bdefine\\(\\s*(['"])${n}\\2\\s*,\\s*`, 'g');
    return [...t.matchAll(re)].filter((m) => live[m.index + m[0].length - 1] !== DEAD).slice(0, 16).map((m) => exprAt(t, m.index + m[0].length));
  });
}
/** paramsOf(t, l, name) → what the calls of a function or method this file defines with a parameter of that name pass
 *  for it, by position or by name (self and cls are not counted in Python) */
function paramsOf(t, l, n) {
  return memo(t, 'p ' + l + ' ' + n, () => {
    const live = liveOf(t, l), out = [];
    for (const [f, ps] of defined(t, l).filter((d) => d[1].includes(n)).slice(0, 8)) {
      for (const c of [...live.matchAll(new RegExp(`(?<![\\w$])${f}\\s*\\(`, 'g'))].slice(0, 32)) {
        if (/(?:def|function)\s+(?:self\.)?$/.test(live.slice(Math.max(0, c.index - 20), c.index))) continue;
        const a = args(t, c.index + c[0].length), v = kw(a, n) ?? pos(a, ps.indexOf(n));
        if (v !== undefined) out.push(v);
      }
    }
    return out.slice(0, 16);
  });
}
/** defined(t, l) → [name, parameter names] for the first 2000 functions and methods the file defines */
const defined = (t, l) => memo(t, 'defs ' + l, () => [...liveOf(t, l).matchAll(/\b(?:def|function)\s+(?:self\.)?(\w+)\s*\(/g)].slice(0, 2000)
  .map((d) => [d[1], args(t, d.index + d[0].length).map((p) => ((l === 'php' ? /\$(\w+)/ : /^[*&]*(\w+)/).exec(p) ?? ['', ''])[1]).filter((p) => !/^(?:self|cls)$/.test(p))]));
/** names(t, l, value) → the names a value gives (what vals finds, a name the file does not set by its last part) */
const names = (t, l, v) => vals(t, l, v).map((s) => s.replace(MARK, ''));
/** resolve(t, l, expr) → the first name a value gives, or '' */
const resolve = (t, l, e) => names(t, l, e)[0] ?? '';
/** literal(t, l, expr) → the first string or number a value is set to in this file, or '' */
const literal = (t, l, e) => vals(t, l, e).find((s) => !s.startsWith(MARK)) ?? '';

// ── hashes ───────────────────────────────────────────────────────────────────────────────────────────────────────────
// hash names as the three languages write them, folded (lower case, no '-', '_', '/' or spaces)
const HASHN = table('md5:md5 md4:unknown md2:unknown sha1:sha1 sha224:sha-256 sha256:sha-256 sha384:sha-384 sha512:sha-512 sha512224:sha-512 sha512256:sha-512 sha2:sha-256 sha3224:sha3 sha3256:sha3 sha3384:sha3 sha3512:sha3 sha3:sha3 shake128:sha3 shake256:sha3 keccak:sha3 keccak256:sha3 blake2:blake2 blake2b:blake2 blake2s:blake2 blake2b512:blake2 blake2s256:blake2 blake3:blake3 ripemd160:unknown whirlpool:unknown sm3:unknown');
const NOT_CRYPTO = /^(?:crc|xxh|fnv|adler|murmur|joaat|siphash)/;
/** hashOf(name) → the hash a name stands for ('unknown' when not recognised), or null for a checksum that is not crypto */
function hashOf(name) {
  const k = String(name).split(/\.|::/).pop().replace(/\(\)$/, '').toLowerCase().replace(/[-_\s/]/g, '');
  if (NOT_CRYPTO.test(k)) return null;
  const m = /sha3\d*|shake\d+|sha\d+|md5|blake[23][bs]?/.exec(k);
  return own(HASHN, k) ?? own(HASHN, m?.[0] ?? '') ?? 'unknown';
}
// what a hash becomes inside an HMAC, PBKDF2 or HKDF
const DERIVE = {
  hmac: table('sha1:hmac-sha1 md5:hmac-md5 sha-256:hmac-sha256 sha-384:hmac-sha384 sha-512:hmac-sha512 sha3:sha3 blake2:blake2 blake3:blake3'),
  pbkdf2: table('sha1:pbkdf2-sha1 md5:md5 sha-256:pbkdf2-sha256 sha-384:pbkdf2-sha256 sha-512:pbkdf2-sha256 sha3:pbkdf2-sha256'),
  hkdf: table('sha1:hmac-sha1 md5:hmac-md5 sha-256:hkdf-sha256 sha-384:hkdf-sha256 sha-512:hkdf-sha256 sha3:hkdf-sha256'),
};
const derive = (kind, h) => own(DERIVE[kind], h) ?? 'unknown';
const WEAK = ['sha1', 'md5'];
const HASHTOK = /(?<![a-z\d])(?:sha3_?\d+|sha\d+(?:_\d+)?|md5|blake2[bs]|blake3)(?![a-z\d])/i;
/** hashesOf(t, l, expr) → the hashes an argument names: a string's (null for a checksum that is not crypto), a hash
 *  written into it (hashlib.sha1, SHA256, OpenSSL::Digest::SHA1.new, OPENSSL_ALGO_SHA1), a Python import it stands
 *  for, or each hash of what it is set to (a constant, a dict entry, a class attribute); [] when it names none */
function hashesOf(t, l, e) {
  const x = String(e ?? '').trim();
  if (STRING.test(x)) return [hashOf(vals(t, l, x)[0])];
  const tok = /\]$|\.(?:get|fetch)\s*\(/.test(x) ? null : HASHTOK.exec(x);
  if (tok) return [hashOf(tok[0])];
  return [...new Set(vals(t, l, x).flatMap((v) => { const k = HASHTOK.exec(v) ?? HASHTOK.exec(l === 'py' ? fq(t, v.replace(MARK, '')) : ''); return k ? [hashOf(k[0])] : v.startsWith(MARK) ? [] : [hashOf(v)]; }))];
}
/** hashArg(t, l, expr) → hashesOf, or ['unknown'] when the argument names none */
const hashArg = (t, l, e) => { const hs = hashesOf(t, l, e); return hs.length ? hs : ['unknown']; };
/** passed(t) → the hashlib constructors a Python file hands on uncalled, as values (from hashlib import sha256 then
 *  Provider(..., sha256); hashlib.sha512 written without a call; a dict of them): an HMAC given its hash through an
 *  attribute, a subscript or a parameter is given one of these */
function passed(t) {
  return memo(t, 'passed', () => {
    const code = liveOf(t, 'py').replace(/^[ \t]*(?:from[ \t]+\S+[ \t]+import[ \t]*\([^)]*\)|(?:from|import)[ \t][^\n]*)/gm, ''), out = [];
    for (const [n, p] of imports(t)) {
      const h = new RegExp(`^hashlib\\.(${HASH_FN})$`).exec(p);
      if (h && new RegExp(`(?<![\\w.])${n}\\b(?!\\s*\\()`).test(code)) out.push(hashOf(h[1]));
      if (p === 'hashlib') for (const v of code.matchAll(new RegExp(`(?<![\\w.])${n}\\.(${HASH_FN})\\b(?!\\s*\\()`, 'g'))) out.push(hashOf(v[1]));
    }
    return [...new Set(out)];
  });
}

// calls(s, i) → [name, where its '(' is] for each call whose parentheses hold position i, the innermost first, through
// any bare parentheses (a tuple, a group) between them (within 300 characters)
function calls(s, i) {
  const from = Math.max(0, i - 300), w = s.slice(from, i), out = [];
  let depth = 0;
  for (let k = w.length; k--;) {
    if (w[k] === ')') depth++;
    if (w[k] === '(') { if (depth) depth--; else { const name = /[\w.:$>-]*$/.exec(w.slice(0, k))[0]; if (name) out.push([name, from + k]); } }
  }
  return out;
}
/** callee(s, i) → the name of the innermost call whose parentheses hold position i ('' when none) */
const callee = (s, i) => calls(s, i)[0]?.[0] ?? '';
// a key size written down: random bytes of 16/24/32, a length in bits, a derived key length (by name, or the length a
// KDF call is given), a length check
const SIZE = /\b(?:urandom|token_bytes|get_random_bytes|random_bytes|randbytes|openssl_random_pseudo_bytes)\(\s*(?:16|24|32)\s*\)|\b(?:bit_length|key_size|keysize|key_bits)\s*=\s*(?:128|192|256)\b|\b(?:dklen|dkLen|key_len|key_length|keylen|length)\s*=\s*(?:16|24|32)\b|\b(?:PBKDF2|scrypt|HKDF|pbkdf2_hmac)\([^()\n]*?,\s*(?:16|24|32)\s*[,)]|\bsetKeyLength\(\s*(?:128|192|256)\s*\)|\blen\(\s*[\w.]+\s*\)\s*[!=]=\s*(?:16|24|32)\b/;
// the same, without random bytes: near a cipher those are an IV's or a salt's as often as a key's
const KEYLEN = /\b(?:bit_length|key_size|keysize|key_bits)\s*=\s*(?:128|192|256)\b|\b(?:dklen|dkLen|key_len|key_length|keylen|length)\s*=\s*(?:16|24|32)\b|\bsetKeyLength\(\s*(?:128|192|256)\s*\)/;
/** bitsIn(s) → '128' | '192' | '256' from the first size written in s (a SHA-256 digest is 32 bytes), or '' */
function bitsIn(s) {
  const m = SIZE.exec(s);
  if (m) { const n = Number(/(\d+)\D*$/.exec(m[0])[1]); return String(n > 32 ? n : n * 8); }
  return /\bsha256\b[^\n]*\.digest\(\)/i.test(s) ? '256' : '';
}
// a key size held in a constant: random bytes of a constant's length (urandom(KEY_BYTES), get_random_bytes(self.KEY_LEN),
// BITS // 8), a length in bits or a derived key's length given by a constant, a length check against one; the bits
// forms marked by the first group
const SIZEN = /\b(?:(?:urandom|token_bytes|get_random_bytes|random_bytes|randbytes)\(|(?:(bit_length|key_size|keysize|key_bits)|dklen|dkLen|key_len|key_length|keylen|length)\s*=|len\(\s*[\w.]+\s*\)\s*[!=]=)\s*([A-Za-z_][\w.]*)(\s*\/\/\s*8)?(?![\w.(])/g;
const KEYLEN_N = /\b(?:(bit_length|key_size|keysize|key_bits)|dklen|dkLen|key_len|key_length|keylen|length)\s*=\s*([A-Za-z_][\w.]*)(\s*\/\/\s*8)?(?![\w.(])/;
/** aesBits(n) → '128' | '192' | '256' when n is an AES key's size in bits, else '' */
const aesBits = (n) => (['128', '192', '256'].includes(String(n)) ? String(n) : '');
/** sizeOf(t, s) → the AES size the first size held in a constant in s gives ('' when none does) */
const sizeOf = (t, s) => [...s.matchAll(SIZEN)].map((m) => aesBits(Number(literal(t, 'py', m[2])) / (m[3] ? 8 : 1) * (m[1] ? 1 : 8))).find(Boolean) ?? '';
/** localSize(t, i, arg) → the size of the key a cipher is given at i, as the code around it shows: written in the
 *  argument itself, on the last line before i that sets the name it ends in, in a length check of that name (each
 *  through a constant too), else the nearest key length within 300 characters */
function localSize(t, i, arg) {
  const a = String(arg ?? ''), w = (/(\w+)\W*$/.exec(a) ?? ['', ''])[1];
  const set = (w ? [...t.slice(0, i).matchAll(new RegExp(`\\b${w}\\s*=(?!=)[^\\n]{0,200}`, 'g'))].pop()?.[0] : '') ?? '';
  const check = (w ? new RegExp(`\\blen\\(\\s*(?:self\\.)?${w}\\s*\\)\\s*[!=]=\\s*[\\w.]+`).exec(t)?.[0] : '') ?? '';
  return bitsIn(a) || bitsIn(set) || bitsIn(check) || sizeOf(t, a + '\n' + set + '\n' + check) || bitsIn(nearest(KEYLEN, t, i)?.[0] ?? '') || sizeOf(t, nearest(KEYLEN_N, t, i)?.[0] ?? '');
}
/** keySize(t, i, arg) → localSize, else the one size the file makes its AES keys at */
const keySize = (t, i, arg) => localSize(t, i, arg) || fileSize(t);
/** made(t, j, siv) → the AES size a generate_key call whose arguments start at j makes: its bit_length, a constant's
 *  value too (an AES-SIV key is two keys, so half), or '' */
const made = (t, j, siv) => { const a = args(t, j); return aesBits(Number(literal(t, 'py', kw(a, 'bit_length') ?? pos(a, 0))) / (siv ? 2 : 1)); };
// the AES keys a Python file makes: an AEAD class's generate_key, and every AES cipher given its key
const AES_MAKE = /\b(?:(AESGCMSIV|AESGCM|AESCCM|AESSIV|AESOCB3)\.generate_key|AESGCMSIV|AESGCM|AESCCM|AESOCB3|algorithms\.AES|AES\.new)\s*\(/g;
const RANDOM = /(?<![\w.])(?:[A-Za-z_]\w*\.)*(?:urandom|token_bytes|get_random_bytes|randbytes)\s*\(/g;
// a name that holds an encryption key, not a signing or API secret, a token, a salt or a nonce
const KEYISH = /^(?!.*(?:secret|api|token|hmac|mac|sign|salt|nonce|session|csrf|pub)).*(?:key|dek|kek)/i;
/** holder(live, k) → the name what is written at k is set to on its line, or the function it is returned from, or '' */
function holder(live, k) {
  const line = /[^\n]*$/.exec(live.slice(Math.max(0, k - 200), k))[0], set = /(\w+)\s*(?::[^=\n]*)?=\s*$/.exec(line);
  return set ? set[1] : /^\s*return\b/.test(line) ? ([...live.slice(Math.max(0, k - 8000), k).matchAll(/\bdef\s+(\w+)/g)].pop()?.[1] ?? '') : '';
}
/** fileSize(t) → the one size a Python file makes its AES keys at ('' for none, or for two): its generate_key calls,
 *  the sizes its AES ciphers' keys show, and random bytes a name or a function that says key holds (the first 32 of
 *  each are read) */
function fileSize(t) {
  return memo(t, 'made', () => {
    const live = liveOf(t, 'py'), sizes = new Set();
    for (const m of [...live.matchAll(AES_MAKE)].slice(0, 32)) {
      const j = m.index + m[0].length, a = args(t, j);
      sizes.add(m[1] ? made(t, j, m[1] === 'AESSIV') : localSize(t, m.index, kw(a, 'key') ?? pos(a, 0)));
    }
    for (const m of [...live.matchAll(RANDOM)].slice(0, 32)) {
      const call = m[0].replace(/\s/g, '') + (args(t, m.index + m[0].length)[0] ?? '') + ')';
      if (KEYISH.test(holder(live, m.index))) sizes.add(bitsIn(call) || sizeOf(t, call));
    }
    sizes.delete('');
    return sizes.size === 1 ? [...sizes][0] : '';
  });
}
const aesNear = (t, i) => aesOf(bitsIn(nearest(SIZE, t, i)?.[0] ?? ''));

// ── public keys, JWT, SSH, passwords ─────────────────────────────────────────────────────────────────────────────────
const CURVE_MORE = table('curve448:x448 nistp-256:p-256 nistp-384:p-384 nistp-521:p-521 p256k1:secp256k1');
/** curveOf(name) → the curve id for a curve's name in any spelling ('NIST P-256', 'prime256v1', 'Ed25519'…), or '' */
const curveOf = (s) => { const k = String(s).toLowerCase().replace(/^nist\s*/, '').replace(/[\s_]+/g, ''); return own(CURVES, k) ?? own(CURVE_MORE, k) ?? ''; };
// the axes a curve is used on, read from the file: key agreement, signing, or both
const ecAxes = (t, l) => { const code = liveOf(t, l), dh = /\bECDH\b|\bexchange\(|dh_compute_key|\bderive\(|openssl_pkey_derive/.test(code); return dh && !/\bECDSA\b|\bsign\(|dsa_sign_asn1|openssl_sign/.test(code) ? [C] : dh ? [C, ID] : [ID]; };
const curveHits = (t, l, name, via) => { const c = curveOf(name); return ecAxes(t, l).map((a) => [c || (a === C ? 'ecdh' : 'ecdsa'), a, via + ' ' + clean(name)]); };
/** jwtOf(alg) → the JWT primitive an algorithm name stands for, or null ('none' and anything else) */
const jwtOf = (a) => { const m = /^(RS|ES|PS|HS)(?:256|384|512)K?$/.exec(a); return m ? JWT[m[1].toLowerCase()] : /^(?:EdDSA|Ed25519|Ed448)$/i.test(a) ? 'jwt-eddsa' : null; };
const jwtHits = (algs) => algs.map((a) => [jwtOf(a), ID, 'JWT ' + clean(a)]).filter((h) => h[0]);
// where a setting's JWT algorithm is one in use: a file that binds a JWT library or framework, a setting whose own key
// names a token (JWT_ALGORITHM, TOKEN_ALGORITHMS), or a settings file that speaks of tokens (config/jwt.php)
const JWT_LIB = /^[ \t]*(?:from[ \t]+|import[ \t]+(?:[\w.]+(?:[ \t]+as[ \t]+\w+)?[ \t]*,[ \t]*)*)(?:jwt|jose|jwcrypto|authlib|flask_jwt_extended|rest_framework_simplejwt|jwskate|python_jwt)\b|\bJWT(?:::|\.)\w|\\JWT\\|\bJose\\|\bSIMPLE_JWT\b|\bJWTManager\b/m;
const TOKENS = /jwt|jws|jwk|jose|token/i;
// a Ruby require names its gem in a string, so it is read with the strings in
const required = (t) => memo(t, 'require jwt', () => /^[ \t]*require[ \t(]+['"](?:jwt|json\/jwt|jose)['"]/m.test(t));
const jwtCtx = (t, l, path, key) => has(t, l, JWT_LIB) || required(t) || TOKENS.test(key) || (/settings|config|conf/i.test(path) && (TOKENS.test(path) || has(t, l, TOKENS)));
// SSH algorithm names, by prefix: key and host-key types, key exchange, ciphers, MACs
const SSH = table('ssh-rsa:ssh-rsa:identity rsa-sha2-:ssh-rsa:identity ssh-ed25519:ssh-ed25519:identity sk-ssh-ed25519:ssh-ed25519:identity ecdsa-sha2-nistp:ssh-ecdsa:identity sk-ecdsa-sha2-nistp:ssh-ecdsa:identity ssh-dss:dsa:identity diffie-hellman-:dh:confidentiality ecdh-sha2-nistp256:p-256:confidentiality ecdh-sha2-nistp384:p-384:confidentiality ecdh-sha2-nistp521:p-521:confidentiality curve25519-:x25519:confidentiality curve448-:x448:confidentiality aes128-:aes-128:confidentiality aes192-:aes-192:confidentiality aes256-:aes-256:confidentiality chacha20-poly1305:chacha20-poly1305:confidentiality 3des-:3des:confidentiality arcfour:rc4:confidentiality hmac-sha1:hmac-sha1:integrity hmac-md5:hmac-md5:integrity hmac-sha2-256:hmac-sha256:integrity hmac-sha2-512:hmac-sha512:integrity');
// a key-exchange list that offers an ML-KEM hybrid is one post-quantum hybrid, its classic fallbacks included
const HYBRID = /mlkem|kyber/i;
const sshHits = (list) => (list.some((n) => HYBRID.test(n)) ? [['tls-pq-hybrid', C, 'SSH key exchange ' + clean(list.find((n) => HYBRID.test(n)))]] : list.flatMap((n) => { const k = Object.keys(SSH).find((p) => n.startsWith(p)); return k ? [[SSH[k][0], SSH[k][1], 'SSH algorithm ' + clean(n)]] : []; }));
const SSHKEY = table('rsa:ssh-rsa ed25519:ssh-ed25519 ecdsa:ssh-ecdsa dsa:dsa');
const SSH_CTX = /paramiko|asyncssh|fabric|netmiko|Net::SSH|ssh2_|SSH2|SSHClient|ssh_options|SSHKit/;
// crypt() salts: '$1$' MD5, '$5$' SHA-256, '$6$' SHA-512, '$2y$' bcrypt, '$7$' scrypt, '$argon2id$', two characters: DES
const SALT = table('1:md5 5:sha-256 6:sha-512 2:bcrypt 2a:bcrypt 2b:bcrypt 2x:bcrypt 2y:bcrypt 7:scrypt argon2i:argon2 argon2d:argon2 argon2id:argon2');
const saltOf = (s) => { const m = /^\$(\w+)\$/.exec(s); return m ? own(SALT, m[1]) ?? 'unknown' : /^[./\w]{2}/.test(s) ? 'des' : 'unknown'; };
const words = (list) => list.flatMap((s) => s.split(/[:,\s]+/)).filter(Boolean);
// tlsGroups(list, via) → a TLS group list: one post-quantum hybrid when it offers ML-KEM (its classic fallbacks are not
// counted apart), else classic, with the curves it names
const tlsGroups = (list, via) => (list.some((g) => HYBRID.test(g)) ? [['tls-pq-hybrid', C, via]] : list.length ? [['tls-classic', C, via], ...list.map(curveOf).filter(Boolean).map((c) => [c, C, via + ' ' + c])] : []);
// a file a call reads by name: an SSH key, a private key kept in the repository, a certificate. A path that starts at
// the root, a home, a drive or a variable lies outside the repository, unless it is joined onto one (__DIR__ . '/k.pem')
const SYSTEM = /^(?:~|\$|%|\/|[A-Za-z]:[\\/])/;
const KEYNAME = /key|cert|crt|pem|ssl|tls|pfx|p12|identity/i;
// words a name carries when it holds text for people (a label, help, a placeholder), not a file the code reads
const WORDY = /help|label|placeholder|example|hint|title|desc|msg|message|text|doc|prompt|caption|name|url/i;
const QUIET = /(?:^|[.:>])(?:print|printf|sprintf|puts|echo|format|log|debug|info|warn|warning|error|critical|exception|fatal|_|gettext|translate|trans)$|(?:Error|Exception|Warning)$/;
// ── a path as the code builds it ──
// the operators a path is joined with: pathlib's and Pathname's '/', and string joins (+, PHP's .)
const JOINS = { py: [[/\//, '/'], [/\+/, '']], rb: [[/\//, '/'], [/\+/, '']], php: [[/\./, '']] };
// calls that join a path from parts: os.path.join, Path(), joinpath, File.join, Rails.root.join, Pathname.new
const JOIN_FN = /(?:^|[.:>])(?:join|joinpath|(?:Pure|PurePosix|Posix|Windows)?Path)$|(?:^|[.:])Pathname\.new$/;
// what such a call is made on when it is only a module, not a path
const PATH_MOD = /^(?:os\.path|posixpath|ntpath|path|pathlib|File|Pathname|)$/;
// the file's own folder (the repository): __file__, __DIR__, __dir__, __FILE__, Rails.root
const ANCHOR = /\b(?:__file__|__FILE__|__DIR__|__dir__|RAILS_ROOT)\b|\bRails\.root\b/;
// a folder outside the repository: one read from the environment, a home, a temporary folder
const OUTSIDE = /\b(?:environ|getenv|ENV|_ENV|_SERVER|env|home|expanduser|gettempdir|mkdtemp|TemporaryDirectory|tmp_path|tmpdir|mktmpdir|sys_get_temp_dir)\b/;
const SEPARATOR = /^(?:os\.(?:path\.)?sep|DIRECTORY_SEPARATOR|File::SEPARATOR)$/;
/** ends(x) → [what the call x ends in is made on, the call's name, its arguments] when x ends in a call, else null */
function ends(x) {
  const b = x.replace(/'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"/g, blank), [name, k] = /\)$/.test(b) ? calls(b, b.length - 1)[0] ?? [] : [];
  return name ? [x.slice(0, k).replace(/(?:\.|::|->)?\w*\s*$/, '').trim(), name, args(x, k + 1)] : null;
}
/** pathOf(t, l, expr) → the path an expression builds, as text: its joined parts, each read through the file's own
 *  assignments; the file's own folder reads as '.', one outside the repository as '$', a separator as '/', a name the
 *  file does not set as its name */
function pathOf(t, l, e) {
  const x = String(e ?? '').trim();
  return String(memo(t, 'path ' + l + ' ' + x, () => {
    for (const [re, sep] of JOINS[l]) { const p = splitTop(x, re); if (p.length > 1) return p.map((q) => pathOf(t, l, q)).join(sep); }
    const s = STRING.exec(x), c = ends(x);
    if (s) return fill(t, l, s, (v) => pathOf(t, l, v));
    if (c && JOIN_FN.test(c[1])) return [...(PATH_MOD.test(c[0]) ? [] : [c[0]]), ...c[2]].map((q) => pathOf(t, l, q)).join('/');
    if (OUTSIDE.test(x)) return '$';
    if (ANCHOR.test(x)) return '.';
    if (SEPARATOR.test(x)) return '/';
    const d = NAMEX.test(x) ? defsOf(t, l, /\w+$/.exec(x)[0]) : [];
    // what the file does not set is the name it is (a PHP $this->dir as this->dir): unknown, but not a variable outside
    return d.length ? pathOf(t, l, d[0]) : (vals(t, l, x)[0] ?? x.replace(/^[$@]+/, '')).replace(MARK, '');
  }));
}
// an operand of a path written in code (a name, a call, a subscript, a string, read in the text with strings blanked),
// and a chain of them joined by the language's path operators, up to where the string starts
const OPERAND = '(?:[\\w$@\\u0000]|::|->|\\.|\\((?:[^()\\n]|\\([^()\\n]*\\))*\\)|\\[[^\\]\\n]*\\])+';
const CHAIN = { py: new RegExp(`(?:${OPERAND}\\s*[/+]\\s*)+$`), rb: new RegExp(`(?:${OPERAND}\\s*[/+]\\s*)+$`), php: new RegExp(`(?:${OPERAND}\\s*\\.\\s*)+$`) };
/** back(live, j, re) → where the text that re finds ending at j starts (j when it finds none) */
const back = (live, j, re) => j - (re.exec(live.slice(Math.max(0, j - 200), j))?.[0].length ?? 0);
/** pathAt(t, l, live, i, n) → the path the string written at i (n characters) names, as text: joined onto the operands
 *  before it, inside the join call it is an argument of; the string's own text when what holds it does not end in it */
function pathAt(t, l, live, i, n) {
  const own = pathOf(t, l, t.slice(i, i + n)), [name, k] = calls(live, i)[0] ?? [''], join = JOIN_FN.test(name);
  const from = back(live, join ? back(live, k, new RegExp(OPERAND + '$')) : i, CHAIN[l]), full = pathOf(t, l, t.slice(from, join ? closeAt(live, k + 1) + 1 : i + n));
  return full.endsWith(own) ? full : own;
}
// calls that load a private key from what they are given (cryptography's and pyOpenSSL's loaders, paramiko's
// from_private_key_file, PHP's openssl_pkey_get_private, phpseclib's loadPrivateKey), and load_cert_chain, whose
// arguments after the first are its key file and password
const PRIV_LOAD = /(?:^|[.:>])(?:load_(?:pem|der|ssh)_private_key|load_privatekey|use_privatekey_file|from_private_key_file|from_private_key|openssl_pkey_get_private|openssl_get_privatekey|loadPrivateKey)$/;
const privAt = (live, i) => calls(live, i).some(([n, k]) => PRIV_LOAD.test(n) || (/load_cert_chain$/.test(n) && splitTop(live.slice(k + 1, i), /,/).length > 1));
// a call that reads a secret from a secret manager or a key service, not a file
const SECRET_CALL = /get_secret|access_secret|read_secret|secretsmanager|secret_?client|vault|hvac|kms|ssm|get_parameter/i;
// a path read as soon as it is built: (KEYS / "x.pem").read_bytes()
const READ = /^\s*\)\s*\.(?:read_bytes|read_text|read|binread|open)\b/;
// a name that says it holds a private key's file (keyfile, ssl_keyfile, KEY_PATH, sslkey, SERVER_KEY), not a public
// key's; a bare key (an object store's Key=, a dict's key) says nothing
const KEYHOLD = /^(?!.*pub).*(?:key_?(?:file|path)|(?:ssl|tls|priv|private|server|client|signing|ca|host)_?key)$/i;
/** keyFile(path, held) → what a file named in code is: an SSH key by its id_ name; a private key kept in the
 *  repository (a .key, .p8, .p12 or .pfx, a .pem or .der named for a key, kept under keys/, private/ or secrets/, or
 *  held by a name that says it is private, signing, secret or a key file), never a public one; a certificate. held
 *  → the names that hold it, a space between them */
function keyFile(p, held) {
  const s = p.replace(/^file:\/\//, ''), b = s.split(/[\\/]/).pop(), ssh = /^id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$/.exec(b), out = [];
  const cert = /\.(?:crt|cer|p12|pfx)$|(?:cert|chain|bundle|(?:^|[^a-z])ca)[^\\/]*\.pem$/i.test(b);
  const pem = !cert && /\.(?:pem|der)$/i.test(b) && (/priv|secret|signing|(?:^|[\s\\/])(?:keys?|private|secrets?)[\\/]/i.test(held + ' ' + s) || held.split(' ').some((h) => KEYHOLD.test(h)));
  if (ssh) out.push([own(SSHKEY, ssh[1]), ID, 'SSH key id_' + ssh[1]]);
  if (!SYSTEM.test(s) && !/pub/i.test(b) && (ssh || pem || /^(?!\.).*(?:\.(?:key|p8|p12|pfx)|(?:priv|key)[^\\/]*\.(?:pem|der))$/i.test(b))) out.push(['private-key-file', C, 'private key file in the repository']);
  if (cert) out.push(['x509-classic', ID, 'certificate file']);
  return out;
}
// cloud key services (AWS KMS key specs and algorithms, Google Cloud KMS algorithms), by the shape of the name
const KMS = [[/^RSA_\d+$|^RSA_(?:SIGN|DECRYPT)_RAW/, 'rsa', ID], [/RSAES_OAEP|RSA_DECRYPT_OAEP/, 'rsa-oaep', C], [/RSASSA_PSS|RSA_SIGN_PSS/, 'rsa-pss', ID], [/RSASSA_PKCS1|RSA_SIGN_PKCS1/, 'rsa-pkcs1', ID], [/NIST_P256|EC_SIGN_P256/, 'p-256', ID], [/NIST_P384|EC_SIGN_P384/, 'p-384', ID], [/NIST_P521/, 'p-521', ID], [/P256K1|SECP256K1/, 'secp256k1', ID], [/ED25519|EDWARDS25519/, 'ed25519', ID], [/^ECDSA_/, 'ecdsa', ID], [/ML_DSA/, 'ml-dsa', ID], [/SLH_DSA/, 'slh-dsa', ID], [/^SYMMETRIC_DEFAULT$|^GOOGLE_SYMMETRIC/, 'aes-256', C], [/^HMAC_(?:SHA_?)?(?:224|256)$/, 'hmac-sha256', I], [/^HMAC_(?:SHA_?)?384$/, 'hmac-sha384', I], [/^HMAC_(?:SHA_?)?512$/, 'hmac-sha512', I]];
const VAULT = table('aes128-gcm96:aes-128:confidentiality aes256-gcm96:aes-256:confidentiality chacha20-poly1305:chacha20-poly1305:confidentiality ed25519:ed25519:identity ecdsa-p256:p-256:identity ecdsa-p384:p-384:identity ecdsa-p521:p-521:identity rsa-2048:rsa:identity rsa-3072:rsa:identity rsa-4096:rsa:identity hmac:hmac-sha256:integrity');
/** named(table, name, via) → the hit for a name by the first [shape, primitive, axis] it fits, or none */
const named = (list, n, via) => { const k = list.find(([re]) => re.test(n)); return k ? [[k[1], k[2], via + ' ' + clean(n)]] : []; };
const kmsHits = (list) => list.flatMap((n) => named(KMS, n, 'cloud KMS'));
// Google Tink key templates and Azure Key Vault algorithm and curve names
const TINK = [[/X25519/, 'x25519', C], [/^ECIES_P256/, 'p-256', C], [/^JWT_ES/, 'jwt-es', ID], [/^JWT_RS/, 'jwt-rs', ID], [/^JWT_PS/, 'jwt-ps', ID], [/^JWT_HS/, 'jwt-hs', ID], [/^AES128/, 'aes-128', C], [/^AES256/, 'aes-256', C], [/CHACHA20/, 'chacha20-poly1305', C], [/^HMAC_SHA256/, 'hmac-sha256', I], [/^HMAC_SHA512/, 'hmac-sha512', I], [/^ECDSA_P256/, 'p-256', ID], [/^ECDSA_P384/, 'p-384', ID], [/^ECDSA_P521/, 'p-521', ID], [/^ED25519/, 'ed25519', ID], [/^RSA_SSA_PKCS1/, 'rsa-pkcs1', ID], [/^RSA_SSA_PSS/, 'rsa-pss', ID]];
const AZURE = [[/^rs\d/, 'rsa-pkcs1', ID], [/^ps\d/, 'rsa-pss', ID], [/^(?:es256_?k|p_256_k)$/, 'secp256k1', ID], [/^(?:es256|p_256)$/, 'p-256', ID], [/^(?:es384|p_384)$/, 'p-384', ID], [/^(?:es512|p_521)$/, 'p-521', ID], [/^rsa_oaep/, 'rsa-oaep', C], [/^rsa1_5$/, 'rsa-pkcs1', C], [/^a128/, 'aes-128', C], [/^a192/, 'aes-192', C], [/^a256/, 'aes-256', C]];

// ── Python ───────────────────────────────────────────────────────────────────────────────────────────────────────────
const P = (names, tail = '\\s*\\(') => new RegExp(`(?<![\\w.])((?:[A-Za-z_]\\w*\\.)*)(${names})${tail}`, 'g');
const pyIs = (t, m, re) => re.test(fq(t, m[1] + m[2]));
const CRYPTOGRAPHY = /^cryptography\./;
// modules whose only purpose is one primitive, by their longest listed prefix (the bcrypt and argon2 libraries on the
// axis the first rules give them, so one import is one hit)
const PYMOD = table('bcrypt:bcrypt:identity flask_bcrypt:bcrypt:identity argon2:argon2:identity scrypt:scrypt:confidentiality pyAesCrypt:aes-256:confidentiality ed25519:ed25519:identity pure25519:ed25519:identity solders.keypair:ed25519:identity solana.keypair:ed25519:identity pyblake2:blake2:integrity blake3:blake3:integrity coincurve:secp256k1:identity secp256k1:secp256k1:identity eth_keys:secp256k1:identity eth_account:secp256k1:identity rsa:rsa:identity ecdsa:ecdsa:identity gnupg:pgp:identity pgpy:pgp:identity nacl.public:nacl-box:confidentiality nacl.signing:nacl-sign:identity nacl.secret:xsalsa20-poly1305:confidentiality nacl.secret.Aead:chacha20-poly1305:confidentiality nacl.pwhash:argon2:confidentiality nacl.pwhash.scrypt:scrypt:confidentiality nacl.hash:blake2:integrity nacl.hash.sha256:sha-256:integrity nacl.hash.sha512:sha-512:integrity nacl.hashlib:blake2:integrity');
/** pqOf(name) → the post-quantum primitive an algorithm name stands for, or 'unknown' */
const pqOf = (n) => (/ml[-_]?kem|kyber/i.test(n) ? 'ml-kem' : /ml[-_]?dsa|dilithium/i.test(n) ? 'ml-dsa' : /slh[-_]?dsa|sphincs/i.test(n) ? 'slh-dsa' : 'unknown');
/** modOf(path) → [primitive, axis] for a module whose only purpose is one primitive (pqcrypto's by its scheme), or null */
function modOf(path) {
  const pq = /^pqcrypto\.(kem|sign)\.(\w+)/.exec(path);
  if (pq) return [pqOf(pq[2]), pq[1] === 'kem' ? C : ID];
  for (let p = path; p; p = p.slice(0, Math.max(0, p.lastIndexOf('.')))) { const v = own(PYMOD, p); if (v) return v; }
  // any other module or name that is itself a post-quantum scheme (quantcrypt's MLKEM_768, a wrapper's ml_dsa), but not
  // the text of a label or help module that only names one
  const q = pqOf(path);
  return q === 'unknown' || WORDY.test(path) ? null : [q, q === 'ml-kem' ? C : ID];
}
// password-hash scheme names: passlib handlers, Django algorithm names and Django hasher classes
const PWD = table('bcrypt:bcrypt bcrypt_sha256:bcrypt argon2:argon2 scrypt:scrypt pbkdf2_sha1:pbkdf2-sha1 pbkdf2_sha256:pbkdf2-sha256 pbkdf2_sha512:pbkdf2-sha256 md5_crypt:md5 apr_md5_crypt:md5 sun_md5_crypt:md5 sha1_crypt:sha1 sha256_crypt:sha-256 sha512_crypt:sha-512 des_crypt:des bsdi_crypt:des bigcrypt:des crypt16:des ldap_md5:md5 ldap_salted_md5:md5 ldap_sha1:sha1 ldap_salted_sha1:sha1 hex_md5:md5 hex_sha1:sha1 hex_sha256:sha-256 hex_sha512:sha-512 mysql41:sha1 postgres_md5:md5 phpass:md5 django_pbkdf2_sha256:pbkdf2-sha256 django_pbkdf2_sha1:pbkdf2-sha1 django_bcrypt:bcrypt django_bcrypt_sha256:bcrypt django_argon2:argon2 django_salted_sha1:sha1 django_salted_md5:md5 django_des_crypt:des grub_pbkdf2_sha512:pbkdf2-sha256 ldap_pbkdf2_sha1:pbkdf2-sha1 ldap_pbkdf2_sha256:pbkdf2-sha256 ldap_pbkdf2_sha512:pbkdf2-sha256 atlassian_pbkdf2_sha1:pbkdf2-sha1 md5:md5 sha1:sha1 unsalted_md5:md5 unsalted_sha1:sha1 crypt:des PBKDF2PasswordHasher:pbkdf2-sha256 PBKDF2SHA1PasswordHasher:pbkdf2-sha1 Argon2PasswordHasher:argon2 BCryptSHA256PasswordHasher:bcrypt BCryptPasswordHasher:bcrypt ScryptPasswordHasher:scrypt SHA1PasswordHasher:sha1 MD5PasswordHasher:md5 UnsaltedSHA1PasswordHasher:sha1 UnsaltedMD5PasswordHasher:md5 CryptPasswordHasher:des');
const pwdHits = (list, via) => list.map((n) => [own(PWD, n.split('.').pop()), C, via + ' ' + clean(n.split('.').pop())]).filter((h) => h[0]);
// pycryptodome modules, folded with '-' for '_': ciphers, signature schemes
const PYC = table('AES:aes DES:des DES3:3des ARC4:rc4 ARC2:unknown Blowfish:unknown CAST:unknown ChaCha20:chacha20-poly1305 ChaCha20-Poly1305:chacha20-poly1305 Salsa20:unknown PKCS1-OAEP:rsa-oaep PKCS1-v1-5:rsa-pkcs1');
const PYS = table('pss:rsa-pss pkcs1-15:rsa-pkcs1 PKCS1-v1-5:rsa-pkcs1 PKCS1-PSS:rsa-pss DSS:dss eddsa:eddsa');
const ALG = table('AES:aes AES128:aes-128 AES256:aes-256 TripleDES:3des ARC4:rc4 ChaCha20:chacha20-poly1305 Blowfish:unknown CAST5:unknown IDEA:unknown SEED:unknown SM4:unknown Camellia:unknown');
const PYKEY = table('Ed25519:ed25519:identity Ed448:ed448:identity X25519:x25519:confidentiality X448:x448:confidentiality DH:dh:confidentiality DSA:dsa:identity RSA:rsa:identity EllipticCurve:ecdsa:identity');
const ECDSA_CURVE = table('NIST192p:ecdsa NIST224p:ecdsa NIST256p:p-256 NIST384p:p-384 NIST521p:p-521 SECP256k1:secp256k1 Ed25519:ed25519 Ed448:ed448');
const PARAMIKO = table('RSAKey:ssh-rsa Ed25519Key:ssh-ed25519 ECDSAKey:ssh-ecdsa DSSKey:dsa');
const CRYPT_METHOD = table('METHOD_SHA512:sha-512 METHOD_SHA256:sha-256 METHOD_MD5:md5 METHOD_BLOWFISH:bcrypt METHOD_CRYPT:des');
const KDF_CALL = 'PBKDF2HMAC|HKDF|HKDFExpand|ConcatKDFHash|ConcatKDFHMAC|X963KDF|KBKDFHMAC|HMAC|Hash';
const KDF_END = new RegExp(`(?:^|\\.)(?:${KDF_CALL})$`);
const HASH_FN = 'md5|sha1|sha224|sha256|sha384|sha512|sha512_224|sha512_256|sha3_224|sha3_256|sha3_384|sha3_512|shake_128|shake_256|blake2b|blake2s';

const PY = [
  // hashlib through an alias or a from-import, hashlib.new and file_digest with the name in a constant, pbkdf2_hmac; PyNaCl hash
  R('py', P(HASH_FN + '|new|file_digest|pbkdf2_hmac'), (m, t, i, l) => {
    const f = fq(t, m[1] + m[2]), a = args(t, i + m[0].length);
    if (/^nacl\.hash(?:lib)?\.\w+$/.test(f)) return [[hashOf(m[2]), I, 'PyNaCl hash ' + m[2]]];
    if (f !== 'hashlib.' + m[2]) return [];
    if (m[2] === 'pbkdf2_hmac') return hashArg(t, l, kw(a, 'hash_name') ?? pos(a, 0)).map((h) => [derive('pbkdf2', h), C, 'hashlib pbkdf2_hmac']);
    const hs = m[2] === 'new' ? hashArg(t, l, kw(a, 'name') ?? pos(a, 0)) : m[2] === 'file_digest' ? hashArg(t, l, kw(a, 'digest') ?? pos(a, 1)) : [hashOf(m[2])];
    return hs.map((h) => [h, I, 'hashlib ' + m[2]]);
  }),
  // a hashlib constructor imported under another name, and called by it
  R('py', /^[ \t]*from[ \t]+hashlib[ \t]+import[ \t]+(\([^)]*\)|[^\n]*)/gm, (m, t, i, l) => m[1].replace(/[()\\]/g, ' ').split(',').map((p) => p.trim().split(/\s+as\s+/))
    .filter(([n, as]) => new RegExp(`^(?:${HASH_FN})$`).test(n) && /^\w+$/.test(as ?? '') && new RegExp(`(?<![\\w.])${as}\\s*\\(`).test(liveOf(t, l)))
    .map(([n]) => [hashOf(n), I, 'hashlib ' + n + ' under another name'])),
  R('py', /\bgetattr\(\s*([A-Za-z_][\w.]*)\s*,\s*/g, (m, t, i, l) => (fq(t, m[1]) === 'hashlib' ? hashArg(t, l, exprAt(t, i + m[0].length)).map((h) => [h, I, 'hashlib by name']) : [])),
  // hmac (any alias): digestmod as a string, a hashlib attribute, an import, a constant, a dict entry or a class
  // attribute; given through a value the file does not set (an attribute, a parameter), each hashlib constructor the
  // file hands on uncalled; pycryptodome HMAC (MD5 by default)
  R('py', P('new|HMAC|digest'), (m, t, i, l) => {
    const f = fq(t, m[1] + m[2]), std = /^hmac\.(?:new|HMAC|digest)$/.test(f);
    if (!std && f !== 'Crypto.Hash.HMAC.new') return [];
    const a = args(t, i + m[0].length), d = kw(a, 'digestmod digest') ?? pos(a, 2), via = std ? 'hmac ' + m[2] : 'pycryptodome HMAC';
    if (d === undefined) return [[a.some((x) => x.startsWith('*')) ? 'unknown' : 'hmac-md5', I, via + ' default MD5']];
    const hs = hashesOf(t, l, d), got = hs.length ? hs : passed(t);
    return (got.length ? got : ['unknown']).map((h) => [derive('hmac', h), I, via]);
  }),
  // cryptography: Hash, HMAC and the KDFs read their algorithm (a hash object, or the constant that holds one)
  R('py', P(KDF_CALL), (m, t, i, l) => {
    if (!pyIs(t, m, CRYPTOGRAPHY)) return [];
    const a = args(t, i + m[0].length), hs = hashArg(t, l, kw(a, 'algorithm') ?? pos(a, m[2] === 'HMAC' ? 1 : 0)), via = 'cryptography ' + m[2];
    if (m[2] === 'Hash') return hs.map((h) => [h, I, via]);
    return hs.map((h) => (m[2] === 'HMAC' ? [derive('hmac', h), I, via] : [derive(m[2] === 'PBKDF2HMAC' ? 'pbkdf2' : 'hkdf', h), C, via]));
  }),
  // a weak hash object anywhere else (a signature, OAEP, a constant): the use rests on it
  R('py', P('SHA1|MD5', '\\(\\s*\\)'), (m, t, i, l) => (pyIs(t, m, /(?:^|\.)hashes\.\w+$/) && !KDF_END.test(callee(liveOf(t, l), i)) ? [[hashOf(m[2]), I, 'cryptography ' + m[2]]] : [])),
  R('py', P('Scrypt|Argon2id|Argon2i|Argon2d'), (m, t) => (pyIs(t, m, CRYPTOGRAPHY) ? [[m[2] === 'Scrypt' ? 'scrypt' : 'argon2', C, 'cryptography ' + m[2]]] : [])),
  R('py', P('MultiFernet|Fernet', '(?:\\.generate_key)?\\s*\\('), (m, t) => (pyIs(t, m, /^cryptography\.fernet\./) ? [['aes-128', C, 'Fernet AES-128-CBC'], ['hmac-sha256', I, 'Fernet HMAC-SHA256']] : [])),
  R('py', P('AESGCMSIV|AESGCM|AESCCM|AESSIV|AESOCB3|ChaCha20Poly1305', '(\\.generate_key)?\\s*\\('), (m, t, i) => {
    const f = fq(t, m[1] + m[2]);
    if (f.includes('.') && !CRYPTOGRAPHY.test(f)) return [];
    if (m[2] === 'ChaCha20Poly1305') return [['chacha20-poly1305', C, 'ChaCha20Poly1305']];
    // the size a generate_key call makes; an AES-SIV key (two keys in one) only by what the file makes
    const j = i + m[0].length, siv = m[2] === 'AESSIV', bits = m[3] ? made(t, j, siv) : siv ? fileSize(t) : keySize(t, i, args(t, j)[0]);
    return [[aesOf(bits), C, m[2] + ' ' + bits]];
  }),
  R('py', P('AES128|AES256|AES|TripleDES|ARC4|ChaCha20|Blowfish|CAST5|IDEA|SEED|SM4|Camellia'), (m, t, i) => {
    if (!pyIs(t, m, /(?:^|\.)algorithms\.\w+$/)) return [];
    const p = own(ALG, m[2]);
    return [[p === 'aes' ? aesOf(keySize(t, i, args(t, i + m[0].length)[0])) : p, C, 'cryptography ' + m[2]]];
  }),
  // cryptography asymmetric: curves (axis from ECDH or ECDSA use), padding, generated keys and parameters, key classes
  R('py', P('SECP192R1|SECP224R1|SECP256R1|SECP384R1|SECP521R1|SECP256K1|BrainpoolP256R1|BrainpoolP384R1|BrainpoolP512R1|SECT\\d+[KR]1', '\\(\\s*\\)'), (m, t, i, l) => (pyIs(t, m, /(?:^|\.)ec\.\w+$/) ? curveHits(t, l, m[2], 'cryptography curve') : [])),
  R('py', P('ECDH|ECDSA'), (m, t) => (pyIs(t, m, /(?:^|\.)ec\.\w+$/) ? [m[2] === 'ECDH' ? ['ecdh', C, 'cryptography ECDH'] : ['ecdsa', ID, 'cryptography ECDSA']] : [])),
  R('py', P('OAEP|PSS|PKCS1v15'), (m, t, i, l) => {
    if (!pyIs(t, m, /(?:^|\.)padding\.\w+$/)) return [];
    if (m[2] === 'OAEP') return [['rsa-oaep', C, 'RSA OAEP']];
    if (m[2] === 'PSS') return [['rsa-pss', ID, 'RSA PSS']];
    return [['rsa-pkcs1', /(?:en|de)crypt$/.test(callee(liveOf(t, l), i)) ? C : ID, 'RSA PKCS1v15']];
  }),
  R('py', P('generate_private_key|generate_parameters'), (m, t) => {
    const k = /(?:^|\.)(dsa|dh|rsa)\.\w+$/.exec(fq(t, m[1] + m[2]));
    return k ? [[k[1], k[1] === 'dh' ? C : ID, 'cryptography ' + k[1] + ' ' + m[2]]] : [];
  }),
  R('py', P('(Ed25519|Ed448|X25519|X448|DH|DSA|RSA|EllipticCurve)(?:Private|Public|Parameter)(?:Key|Numbers)', '\\b'), (m, t) => {
    const v = own(PYKEY, m[3]);
    return CRYPTOGRAPHY.test(fq(t, m[1] + m[2])) || !imports(t).has((m[1] + m[2]).split('.')[0]) ? [[v[0], v[1], 'cryptography ' + m[2]]] : [];
  }),
  R('py', P('load_(?:pem|der|ssh)_(?:private|public)_key|load_ssh_public_identity'), () => [['unknown', ID, 'key loaded, type not shown']]),
  R('py', P('CertificateBuilder|CertificateSigningRequestBuilder|load_(?:pem|der)_x509_(?:certificates?|csr)|load_key_and_certificates|load_pkcs12|load_cert_chain|load_verify_locations|ssl_channel_credentials|ssl_server_credentials'), () => [['x509-classic', ID, 'certificate']]),
  R('py', P('X509Req|X509|load_certificate|TYPE_RSA|TYPE_DSA', '(?:\\s*\\(|\\b)'), (m, t) => {
    if (!pyIs(t, m, /^(?:OpenSSL\.)?crypto\./)) return [];
    return [m[2].startsWith('TYPE') ? [m[2] === 'TYPE_RSA' ? 'rsa' : 'dsa', ID, 'pyOpenSSL ' + m[2]] : ['x509-classic', ID, 'pyOpenSSL ' + m[2]]];
  }),
  // pycryptodome: Hash, Cipher and Signature modules (aliases included) by their .new; PublicKey; Protocol.KDF
  R('py', /(?<![\w.])([A-Za-z_][\w.]*)\.new\s*\(/g, (m, t, i, l) => {
    const [, pkg, name] = /^Crypto\.(Hash|Cipher|Signature)\.(\w+)$/.exec(fq(t, m[1])) ?? [];
    const key = String(name).replace(/_/g, '-'), via = 'pycryptodome ' + name;
    if (pkg === 'Hash') return name === 'HMAC' ? [] : [[hashOf(name), I, via]];
    if (pkg === 'Cipher') { const c = own(PYC, key), a = args(t, i + m[0].length); return c ? [[c === 'aes' ? aesOf(keySize(t, i, kw(a, 'key') ?? pos(a, 0))) : c, C, via]] : []; }
    const s = own(PYS, key), code = liveOf(t, l);
    if (s === 'dss') return [[/\bECC\./.test(code) ? 'ecdsa' : /\bDSA\./.test(code) ? 'dsa' : 'unknown', ID, via]];
    if (s === 'eddsa') return [[/ed448/i.test(t) ? 'ed448' : 'ed25519', ID, via]];
    return s ? [[s, ID, via]] : [];
  }),
  R('py', /(?<![\w.])([A-Za-z_][\w.]*)\.(generate|import_key|importKey|construct)\s*\(/g, (m, t, i, l) => {
    const k = /^Crypto\.PublicKey\.(RSA|ECC|DSA|ElGamal)$/.exec(fq(t, m[1]));
    if (!k) return [];
    if (k[1] !== 'ECC') return [[own(table('RSA:rsa DSA:dsa ElGamal:dh'), k[1]), k[1] === 'ElGamal' ? C : ID, 'pycryptodome ' + k[1]]];
    const c = resolve(t, l, kw(args(t, i + m[0].length), 'curve'));
    return c ? curveHits(t, l, c, 'pycryptodome ECC') : [['ecdsa', ID, 'pycryptodome ECC']];
  }),
  R('py', P('PBKDF2|HKDF|bcrypt_check|bcrypt|scrypt'), (m, t, i, l) => {
    if (!pyIs(t, m, /^(?:Crypto\.Protocol\.KDF|pbkdf2)\.\w+$/)) return [];
    const a = args(t, i + m[0].length);
    if (m[2] === 'PBKDF2') { const h = kw(a, 'hmac_hash_module digestmodule prf'); return h === undefined ? [['pbkdf2-sha1', C, 'PBKDF2 default HMAC-SHA1']] : hashArg(t, l, h).map((x) => [derive('pbkdf2', x), C, 'PBKDF2']); }
    if (m[2] === 'HKDF') return hashArg(t, l, kw(a, 'hashmod') ?? pos(a, 3)).map((h) => [derive('hkdf', h), C, 'pycryptodome HKDF']);
    return [[m[2].startsWith('bcrypt') ? 'bcrypt' : 'scrypt', C, 'pycryptodome ' + m[2]]];
  }),
  // single-purpose modules, by import: bcrypt, argon2, PyNaCl's modules, python-rsa, python-ecdsa, secp256k1 wallets, PQ
  R('py', /^[ \t]*(?:from[ \t]+([\w.]+)[ \t]+import[ \t]+(\([^)]*\)|[^\n]*)|import[ \t]+([\w. \t,]+))/gm, (m) => {
    const each = (s) => s.split(',').map((x) => x.trim().split(/\s+/)[0]);
    const paths = m[3] ? each(m[3]) : [m[1], ...each(m[2].replace(/[()\\]/g, ' ')).map((x) => m[1] + '.' + x)];
    return paths.map((p) => [modOf(p), p]).filter((x) => x[0]).map(([[p, a], path]) => [p, a, 'import ' + clean(path)]);
  }),
  R('py', P('scrypt|argon2id|argon2i', '\\.(?:str|kdf|verify)\\s*\\('), (m, t) => (pyIs(t, m, /^nacl\.pwhash\./) ? [[m[2] === 'scrypt' ? 'scrypt' : 'argon2', C, 'PyNaCl pwhash ' + m[2]]] : [])),
  // python-rsa and python-ecdsa (bound by import, not cryptography's modules of the same name)
  R('py', /(?<![\w.])([A-Za-z_]\w*)\.(newkeys|encrypt|decrypt|sign_hash|sign|verify|PrivateKey|PublicKey)\b(\s*\()?/g, (m, t, i, l) => {
    if (imports(t).get(m[1]) !== 'rsa') return [];
    if (/crypt/.test(m[2])) return [['rsa-pkcs1', C, 'python-rsa ' + m[2]]];
    if (!/sign|verify/.test(m[2])) return [['rsa', ID, 'python-rsa ' + m[2]]];
    const hs = m[3] ? hashesOf(t, l, pos(args(t, i + m[0].length), 2)) : [];
    return [['rsa-pkcs1', ID, 'python-rsa ' + m[2]], ...hs.filter((h) => WEAK.includes(h)).map((h) => [h, I, 'python-rsa ' + h])];
  }),
  R('py', P('SigningKey|VerifyingKey|VerifyKey', '\\.(?:generate|from_string|from_pem|from_der|from_secret_exponent|from_public_point)\\s*\\('), (m, t, i) => {
    const f = fq(t, m[1] + m[2]);
    if (f.startsWith('nacl.signing.')) return [['nacl-sign', ID, 'PyNaCl ' + m[2]]];
    if (!f.startsWith('ecdsa.')) return [];
    const c = String(kw(args(t, i + m[0].length), 'curve') ?? '').split('.').pop();
    return [[own(ECDSA_CURVE, c) ?? 'ecdsa', ID, 'python-ecdsa ' + clean(c)]];
  }),
  R('py', P('ECDH'), (m, t) => (pyIs(t, m, /^ecdsa\./) ? [['ecdh', C, 'python-ecdsa ECDH']] : [])),
  // JWT: PyJWT and python-jose sign HS256 when no algorithm is given, and verify the algorithms they are given (by
  // name or by position); authlib, jwcrypto keys, flask-jwt-extended
  R('py', P('encode|sign|decode|verify'), (m, t, i, l) => {
    if (!pyIs(t, m, /^(?:jwt|jose\.jwt|jose\.jws|jws)\.\w+$/)) return [];
    const a = args(t, i + m[0].length), signs = /^(?:encode|sign)$/.test(m[2]), alg = kw(a, signs ? 'algorithm' : 'algorithms') ?? pos(a, 2);
    return alg === undefined ? (signs ? [['jwt-hs', ID, 'JWT default HS256']] : []) : jwtHits(names(t, l, alg));
  }),
  R('py', P('JsonWebToken'), (m, t, i, l) => (pyIs(t, m, /^authlib\./) ? jwtHits(names(t, l, pos(args(t, i + m[0].length), 0))) : [])),
  R('py', P('JWTManager'), (m, t) => (pyIs(t, m, /^flask_jwt_extended\./) && !/JWT_ALGORITHM/.test(t) ? [['jwt-hs', ID, 'flask-jwt-extended default HS256']] : [])),
  R('py', P('JWK|JsonWebKey|RSAKey|ECKey|OKPKey', '\\.(?:generate|generate_key)\\s*\\('), (m, t, i, l) => {
    if (!pyIs(t, m, /^(?:authlib|jwcrypto)\./)) return [];
    const a = args(t, i + m[0].length), lead = /^(?:JWK|JsonWebKey)$/.test(m[2]);
    const kty = lead ? resolve(t, l, kw(a, 'kty') ?? pos(a, 0)) : m[2].replace(/Key$/, ''), crv = resolve(t, l, kw(a, 'crv') ?? pos(a, lead ? 1 : 0));
    if (kty === 'RSA') return [['rsa', ID, 'JWK RSA']];
    return /^(?:EC|OKP)$/.test(kty) ? curveHits(t, l, crv, 'JWK ' + kty) : [];
  }),
  // passwords: passlib handlers and CryptContext schemes, Django hashers and helpers, werkzeug, crypt
  R('py', /(?<![\w.])((?:[A-Za-z_]\w*\.)*\w+)\.(?:hash|verify|using|encrypt|genhash|identify|needs_update|genconfig)\s*\(/g, (m, t) => {
    const f = fq(t, m[1]);
    return f.startsWith('passlib.') ? pwdHits([f], 'passlib') : [];
  }),
  R('py', P('CryptContext'), (m, t, i, l) => pwdHits(names(t, l, kw(args(t, i + m[0].length), 'schemes')), 'passlib CryptContext')),
  R('py', /\bPASSWORD_HASHERS\s*=\s*/g, (m, t, i, l) => pwdHits(names(t, l, exprAt(t, i + m[0].length)), 'Django PASSWORD_HASHERS')),
  R('py', P('make_password|get_hasher'), (m, t, i, l) => {
    if (!pyIs(t, m, /^django\./)) return [];
    const a = args(t, i + m[0].length), h = m[2] === 'get_hasher' ? pos(a, 0) : kw(a, 'hasher') ?? pos(a, 2);
    return h === undefined ? [['pbkdf2-sha256', C, 'Django ' + m[2] + ' default PBKDF2-SHA256']] : pwdHits(names(t, l, h), 'Django ' + m[2]);
  }),
  R('py', P('salted_hmac|pbkdf2'), (m, t, i, l) => {
    if (!pyIs(t, m, /^django\.utils\.crypto\./)) return [];
    const a = args(t, i + m[0].length);
    if (m[2] === 'pbkdf2') { const d = kw(a, 'digest') ?? pos(a, 4); return d === undefined ? [['pbkdf2-sha256', C, 'Django pbkdf2']] : hashArg(t, l, d).map((h) => [derive('pbkdf2', h), C, 'Django pbkdf2']); }
    const al = kw(a, 'algorithm');
    return al === undefined ? [['hmac-sha1', I, 'Django salted_hmac default SHA-1']] : hashArg(t, l, al).map((h) => [derive('hmac', h), I, 'Django salted_hmac']);
  }),
  R('py', P('generate_password_hash'), (m, t, i, l) => {
    if (!pyIs(t, m, /^werkzeug\./)) return [];
    const a = args(t, i + m[0].length), meth = kw(a, 'method') ?? pos(a, 1);
    if (meth === undefined) return [['scrypt', C, 'werkzeug default scrypt'], ['pbkdf2-sha256', C, 'werkzeug default before 2.3, pbkdf2:sha256']];
    const s = resolve(t, l, meth), [kind, h] = s.split(':');
    return [[kind === 'scrypt' ? 'scrypt' : kind === 'pbkdf2' ? derive('pbkdf2', hashOf(h ?? 'sha256')) : hashOf(kind), C, 'werkzeug ' + clean(s)]];
  }),
  R('py', P('METHOD_SHA512|METHOD_SHA256|METHOD_MD5|METHOD_BLOWFISH|METHOD_CRYPT', '\\b'), (m, t) => (pyIs(t, m, /^crypt\./) ? [[own(CRYPT_METHOD, m[2]), C, 'crypt ' + m[2]]] : [])),
  R('py', P('crypt'), (m, t, i, l) => {
    if (fq(t, m[1] + m[2]) !== 'crypt.crypt') return [];
    const s = pos(args(t, i + m[0].length), 1);
    if (s === undefined) return [['sha-512', C, 'crypt default SHA-512']];
    return /METHOD_/.test(s) ? [] : [[saltOf(literal(t, l, s)), C, 'crypt']];
  }),
  // signing with a shared key: itsdangerous (HMAC-SHA1 unless digest_method says), Django signing and signed cookies
  // (SHA-256), pyotp
  R('py', P('Signer|TimestampSigner|Serializer|URLSafeSerializer|TimedSerializer|URLSafeTimedSerializer|JSONWebSignatureSerializer|TimedJSONWebSignatureSerializer|dumps|HMACAlgorithm'), (m, t, i, l) => {
    const f = fq(t, m[1] + m[2]), a = args(t, i + m[0].length);
    if (f.startsWith('django.core.signing.')) { const alg = kw(a, 'algorithm'); return alg === undefined ? [['hmac-sha256', I, 'Django signing ' + m[2]]] : hashArg(t, l, alg).map((h) => [derive('hmac', h), I, 'Django signing ' + m[2]]); }
    if (!f.startsWith('itsdangerous.')) return [];
    if (/JSONWebSignature/.test(m[2])) { const n = kw(a, 'algorithm_name'); return n === undefined ? [['jwt-hs', ID, 'itsdangerous JWS default HS512']] : jwtHits(names(t, l, n)); }
    if (m[2] === 'HMACAlgorithm') return hashArg(t, l, kw(a, 'digest_method') ?? pos(a, 0)).map((h) => [derive('hmac', h), I, 'itsdangerous HMACAlgorithm']);
    const d = /digest_method['"]?\s*[:=]\s*([\w.[\]'"]+)/.exec(a.join(','));
    return d ? hashArg(t, l, d[1]).map((h) => [derive('hmac', h), I, 'itsdangerous ' + m[2]]) : /algorithm\s*=/.test(a.join(',')) ? [] : [['hmac-sha1', I, 'itsdangerous ' + m[2] + ' default SHA-1']];
  }),
  R('py', /\.(?:set_signed_cookie|get_signed_cookie)\s*\(|\bSESSION_ENGINE\s*=\s*/g, (m, t, i, l) => ((m[0].startsWith('.') ? has(t, l, /\bdjango\b/) : /signed_cookies$/.test(resolve(t, l, exprAt(t, i + m[0].length)))) ? [['hmac-sha256', I, 'Django signed cookies']] : [])),
  R('py', P('TOTP|HOTP'), (m, t, i, l) => {
    if (!pyIs(t, m, /^pyotp\./)) return [];
    const d = kw(args(t, i + m[0].length), 'digest');
    return d === undefined ? [['hmac-sha1', ID, 'pyotp ' + m[2]]] : hashArg(t, l, d).map((h) => [derive('hmac', h), ID, 'pyotp ' + m[2]]);
  }),
  R('py', P('KeyEncapsulation|Signature'), (m, t, i, l) => {
    if (!pyIs(t, m, /^oqs\./)) return [];
    const n = String(names(t, l, pos(args(t, i + m[0].length), 0))[0]);
    return [[pqOf(n), m[2] === 'Signature' ? ID : C, 'liboqs ' + clean(n)]];
  }),
  R('py', P('RSAKey|Ed25519Key|ECDSAKey|DSSKey', '\\b'), (m, t) => (pyIs(t, m, /^paramiko\./) ? [[own(PARAMIKO, m[2]), ID, 'paramiko ' + m[2]]] : [])),
  // TLS settings: protocol constants, cipher strings, curve and group lists
  R('py', P('PROTOCOL_\\w+|OP_NO_\\w+|TLSVersion\\.\\w+|TLSv1_\\d_METHOD|TLSv1_METHOD|SSLv23_METHOD|SSLv3_METHOD|TLS_METHOD|TLS_CLIENT_METHOD|TLS_SERVER_METHOD', '\\b'), (m, t) => (pyIs(t, m, /^(?:ssl|OpenSSL\.SSL)\./) ? [['tls-classic', C, 'TLS pinned ' + m[2]]] : [])),
  R('py', /\.(set_ciphers|set_cipher_list|set_ecdh_curve|set_groups|set_tmp_ecdh|set_min_proto_version|set_max_proto_version)\s*\(/g, (m, t, i, l) => (/ecdh|groups/.test(m[1]) ? tlsGroups(words(names(t, l, pos(args(t, i + m[0].length), 0))), 'TLS ' + m[1]) : [['tls-classic', C, 'TLS ' + m[1]]])),
  R('py', /\bcreate_urllib3_context\s*\(/g, (m, t, i) => (/\b(?:ciphers|ssl_minimum_version|ssl_maximum_version)\s*=/.test(args(t, i + m[0].length).join(',')) ? [['tls-classic', C, 'urllib3 TLS context pinned']] : [])),
  R('py', /\bCryptoKeyVersionAlgorithm\.(\w+)/g, (m) => kmsHits([m[1]])),
  // SimpleJWT signs HS256 when its settings name no algorithm
  R('py', /\bSIMPLE_JWT\s*=\s*(?=\{)/g, (m, t, i) => (/(['"])ALGORITHM\1/.test(exprAt(t, i + m[0].length)) ? [] : [['jwt-hs', ID, 'SimpleJWT default HS256']])),
  // Google Tink key templates and Azure Key Vault algorithms, by their names
  R('py', /\b(?:aead|daead|mac|signature|hybrid|streaming_aead|jwt)_key_templates\.(\w+)/g, (m) => named(TINK, m[1], 'Tink')),
  R('py', /\b(?:SignatureAlgorithm|EncryptionAlgorithm|KeyWrapAlgorithm|KeyCurveName)\.(\w+)|\.(create_rsa_key|create_ec_key)\s*\(/g, (m, t, i, l) => (!has(t, l, /azure\.keyvault/) ? [] : m[2] ? [[m[2] === 'create_rsa_key' ? 'rsa' : 'ecdsa', ID, 'Azure Key Vault ' + m[2]]] : named(AZURE, m[1].toLowerCase(), 'Azure Key Vault'))),
  // a server's TLS settings beside its certificate (gunicorn and uvicorn configuration): ciphers or a version pinned
  R('py', /^(?:ssl_version|ciphers)[ \t]*=[ \t]*|\bssl_(?:ciphers|version)[ \t]*=[ \t]*/gm, (m, t, i, l) => (has(t, l, /\b(?:ssl_)?(?:certfile|keyfile)\s*=/) ? [['tls-classic', C, 'server TLS ' + m[0].replace(/[\s=]/g, '')]] : [])),
];

// ── Ruby ─────────────────────────────────────────────────────────────────────────────────────────────────────────────
// a digest inside an HMAC, a KDF or a signature call is read by that call's rule; only a weak one is kept here
const inner = (t, i, l, hs, via) => { const outer = /HMAC|PKCS5|KDF|sign|verify|Verifier|KeyGenerator/i.test(callee(liveOf(t, l), i)); return hs.filter((h) => !outer || WEAK.includes(h)).map((h) => [h, I, via]); };
const NACL_RB = [[/^(?:SigningKey|VerifyKey|Signatures)/, 'nacl-sign', ID], [/^(?:SimpleBox\.from_keypair|Box|PrivateKey|PublicKey|Boxes)/, 'nacl-box', C], [/^(?:SecretBox|SimpleBox)/, 'xsalsa20-poly1305', C], [/^Hash\W+sha256/, 'sha-256', I], [/^Hash\W+sha512/, 'sha-512', I], [/^Hash\W+blake2b/i, 'blake2', I], [/^PasswordHash\W+scrypt/, 'scrypt', C], [/^PasswordHash\W+argon2/, 'argon2', C], [/^HMAC::SHA256/, 'hmac-sha256', I], [/^HMAC::SHA512/, 'hmac-sha512', I], [/^AEAD::/, 'chacha20-poly1305', C], [/^GroupElement/, 'x25519', C]];
const RB_CIPHER = table('DES:des RC4:rc4 BF:unknown CAST5:unknown RC2:unknown Camellia:unknown IDEA:unknown');
const KEYGEN_RB = table('rsa:rsa:identity rsa-pss:rsa-pss:identity dsa:dsa:identity ed25519:ed25519:identity ed448:ed448:identity x25519:x25519:confidentiality x448:x448:confidentiality dh:dh:confidentiality');
const RB = [
  R('rb', /\b(SHA3::)?(?:OpenSSL::)?Digest::(MD5|SHA1|SHA256|SHA384|SHA512|SHA224|SHA2|RMD160)\b(?:\.new\s*\(?\s*(256|384|512))?/g, (m, t, i, l) => {
    const h = m[1] ? 'sha3' : hashOf(m[2] === 'SHA2' ? 'sha' + (m[3] ?? '256') : m[2]);
    return inner(t, i, l, [h], 'Ruby Digest ' + m[2]);
  }),
  R('rb', /\bOpenSSL::Digest(?:\.(?:new|digest|hexdigest|base64digest))?\s*\(\s*/g, (m, t, i, l) => inner(t, i, l, hashArg(t, l, pos(args(t, i + m[0].length), 0)), 'OpenSSL::Digest')),
  R('rb', /\bOpenSSL::HMAC\.(hexdigest|digest|base64digest|new)\b\s*(\()?/g, (m, t, i, l) => {
    const a = args(t, i + m[0].length, !m[2]);
    return hashArg(t, l, pos(a, m[1] === 'new' ? 1 : 0)).map((h) => [derive('hmac', h), I, 'OpenSSL::HMAC ' + m[1]]);
  }),
  R('rb', /\bActiveSupport::(MessageVerifier|MessageEncryptor|KeyGenerator)\.new\b\s*(\()?/g, (m, t, i, l) => {
    const a = args(t, i + m[0].length, !m[2]), via = 'ActiveSupport ' + m[1];
    if (m[1] === 'MessageEncryptor') { const c = kw(a, 'cipher'); return [[c === undefined ? 'aes-256' : cipherOf(resolve(t, l, c)), C, via + (c === undefined ? ' default aes-256-gcm' : '')]]; }
    if (m[1] === 'KeyGenerator') { const d = kw(a, 'hash_digest_class'); return (d === undefined ? ['sha1'] : hashArg(t, l, d)).map((h) => [derive('pbkdf2', h), C, via]); }
    const d = kw(a, 'digest');
    return (d === undefined ? ['sha1'] : hashArg(t, l, d)).map((h) => [derive('hmac', h), I, via]);
  }),
  R('rb', /\bOpenSSL::Cipher\.new\b\s*(\()?/g, (m, t, i, l) => [[cipherOf(resolve(t, l, pos(args(t, i + m[0].length, !m[1]), 0))), C, 'OpenSSL::Cipher']]),
  R('rb', /\bOpenSSL::Cipher::(AES(?:128|192|256)?|DES|RC4|BF|CAST5|RC2|Camellia|IDEA)\b(?:\.new\s*\(?\s*(:?\w+))?/g, (m) => {
    if (m[1].startsWith('AES')) return [[aesOf(m[1].slice(3) || m[2]), C, 'OpenSSL::Cipher::' + m[1]]];
    return [[m[1] === 'DES' && /EDE3/i.test(String(m[2])) ? '3des' : own(RB_CIPHER, m[1]), C, 'OpenSSL::Cipher::' + m[1]]];
  }),
  R('rb', /\bOpenSSL::PKey::(RSA|DSA|DH|EC)\.(?:new|generate)\b\s*(\()?/g, (m, t, i, l) => {
    if (m[1] !== 'EC') return [[m[1].toLowerCase(), m[1] === 'DH' ? C : ID, 'OpenSSL::PKey::' + m[1]]];
    return curveHits(t, l, literal(t, l, pos(args(t, i + m[0].length, !m[2]), 0)), 'OpenSSL::PKey::EC');
  }),
  R('rb', /\bOpenSSL::PKey\.generate_(?:key|parameters)\s*\(?\s*(['"])([\w-]+)\1/g, (m, t, i, l) => {
    const k = m[2].toLowerCase(), g = own(KEYGEN_RB, k);
    if (k === 'ec') return curveHits(t, l, resolve(t, l, kw(args(t, i + m[0].length), 'ec_paramgen_curve')), 'OpenSSL::PKey EC');
    return [[g?.[0] ?? 'unknown', g?.[1] ?? ID, 'OpenSSL::PKey ' + m[2]]];
  }),
  R('rb', /\bOpenSSL::PKey\.read\b/g, () => [['unknown', ID, 'key loaded, type not shown']]),
  R('rb', /\.(public_encrypt|private_decrypt|public_decrypt|private_encrypt|sign_pss|verify_pss|dsa_sign_asn1|dsa_verify_asn1|dh_compute_key)\b\s*(\()?/g, (m, t, i, l) => {
    if (/pss/.test(m[1])) return [['rsa-pss', ID, 'Ruby RSA ' + m[1]]];
    if (/dsa/.test(m[1])) return [['ecdsa', ID, 'Ruby EC ' + m[1]]];
    if (m[1] === 'dh_compute_key') return [[/PKey::EC\b/.test(liveOf(t, l)) ? 'ecdh' : 'dh', C, 'Ruby ' + m[1]]];
    return [[/OAEP/.test(args(t, i + m[0].length, !m[2]).join(',')) ? 'rsa-oaep' : 'rsa-pkcs1', C, 'Ruby RSA ' + m[1]]];
  }),
  R('rb', /\bOpenSSL::(?:X509::(?:Certificate|Request)|PKCS12)\.new\b/g, () => [['x509-classic', ID, 'OpenSSL certificate']]),
  R('rb', /\bOpenSSL::(PKCS5|KDF)\.(pbkdf2_hmac_sha1|pbkdf2_hmac|scrypt|hkdf)\b\s*(\()?/g, (m, t, i, l) => {
    const a = args(t, i + m[0].length, !m[3]), via = 'OpenSSL::' + m[1] + ' ' + m[2];
    if (m[2] === 'scrypt') return [['scrypt', C, via]];
    if (m[2] === 'pbkdf2_hmac_sha1') return [['pbkdf2-sha1', C, via]];
    return hashArg(t, l, m[1] === 'PKCS5' ? pos(a, 4) : kw(a, 'hash')).map((h) => [derive(m[2] === 'hkdf' ? 'hkdf' : 'pbkdf2', h), C, via]);
  }),
  R('rb', /\.(ssl_version|min_version|max_version|ciphers|ecdh_curves|groups)\s*=(?!=)\s*/g, (m, t, i, l) => {
    if (!has(t, l, /OpenSSL::SSL|Net::HTTP|\buse_ssl\b/)) return [];
    return /curves|groups/.test(m[1]) ? tlsGroups(words(names(t, l, exprAt(t, i + m[0].length))), 'Ruby TLS ' + m[1]) : [['tls-classic', C, 'Ruby TLS ' + m[1]]];
  }),
  R('rb', /\bOpenSSL::SSL::(?:TLS1(?:_\d)?_VERSION|SSL3_VERSION|OP_NO_\w+)/g, () => [['tls-classic', C, 'Ruby TLS version pinned']]),
  // Rails encrypted attributes (ActiveRecord encryption, Lockbox, attr_encrypted): AES-256-GCM unless an algorithm is given
  R('rb', /^[ \t]*(?:encrypts|has_encrypted|attr_encrypted)\b[ \t(]*:\w+/gm, (m, t, i, l) => { const a = kw(args(t, i + m[0].length, true), 'algorithm'); return [[a === undefined ? 'aes-256' : cipherOf(resolve(t, l, a)), C, 'Rails encrypted attribute']]; }),
  R('rb', /\bBCrypt::(?:Password|Engine)\b|\bhas_secure_password\b|\bdevise\b[^\n]{0,200}:database_authenticatable\b/g, () => [['bcrypt', C, 'bcrypt-ruby']]),
  R('rb', /\b(Argon2|SCrypt)::(?:Password|Engine)\b/g, (m) => [[m[1].toLowerCase(), C, m[1] + ' gem']]),
  R('rb', /\bRbNaCl::((?:\w+(?:::|\.))*\w+)/g, (m) => { const n = NACL_RB.find(([re]) => re.test(m[1])); return n ? [[n[1], n[2], 'RbNaCl ' + clean(m[1])]] : []; }),
  R('rb', /\b(Ed25519|X25519)::(?:SigningKey|VerifyKey|Scalar|MontgomeryU)\b/g, (m) => [[m[1].toLowerCase(), m[1] === 'X25519' ? C : ID, 'Ruby ' + m[1] + ' gem']]),
  R('rb', /\bGPGME::(?:Crypto|Key|Ctx)\b/g, () => [['pgp', ID, 'GPGME']]),
  R('rb', /\.crypt\s*(\()?\s*/g, (m, t, i, l) => { const s = literal(t, l, pos(args(t, i + m[0].length, !m[1]), 0)); return s ? [[saltOf(s), C, 'String crypt']] : []; }),
];

// ── PHP ──────────────────────────────────────────────────────────────────────────────────────────────────────────────
// a built-in function called by name (not a method, a static call or a declaration of the same name)
const fnPHP = (names) => new RegExp(`(?<![\\w$>:\\\\])(?<!function\\s{1,9})\\\\?(${names})\\s*\\(`, 'g');
const PHP_KEY = table('RSA:rsa:identity DSA:dsa:identity DH:dh:confidentiality X25519:x25519:confidentiality ED25519:ed25519:identity X448:x448:confidentiality ED448:ed448:identity');
const MCRYPT = table('RIJNDAEL_128:aes-unknown DES:des 3DES:3des TRIPLEDES:3des ARCFOUR:rc4 RC4:rc4 BLOWFISH:unknown RC2:unknown CAST_128:unknown CAST_256:unknown TWOFISH:unknown SERPENT:unknown RIJNDAEL_192:unknown RIJNDAEL_256:unknown XTEA:unknown GOST:unknown SAFERPLUS:unknown LOKI97:unknown');
const SECLIB = table('AES:aes Rijndael:aes TripleDES:3des DES:des RC4:rc4 RC2:unknown Blowfish:unknown Twofish:unknown ChaCha20:chacha20-poly1305 Salsa20:unknown');
const LCOBUCCI = table('Rsa:jwt-rs Ecdsa:jwt-es Hmac:jwt-hs Eddsa:jwt-eddsa Blake2b:blake2');
const SYMFONY = table('SodiumPasswordHasher:argon2 NativePasswordHasher:bcrypt');
const curveIn = (t) => (/curve_name['"]?\s*(?:=>|:)\s*['"]([\w-]+)['"]/.exec(t) ?? ['', ''])[1];
const PHP = [
  R('php', fnPHP('md5|sha1|md5_file|sha1_file'), (m) => [[m[1].startsWith('md5') ? 'md5' : 'sha1', I, 'PHP ' + m[1]]]),
  R('php', fnPHP('hash|hash_file|hash_init|hash_hmac|hash_hmac_file|hash_pbkdf2|hash_hkdf|openssl_digest'), (m, t, i, l) => {
    const a = args(t, i + m[0].length), via = 'PHP ' + m[1];
    const kind = /hmac/.test(m[1]) || /HASH_HMAC/.test(a.join(',')) ? 'hmac' : m[1] === 'hash_pbkdf2' ? 'pbkdf2' : m[1] === 'hash_hkdf' ? 'hkdf' : '';
    return hashArg(t, l, pos(a, m[1] === 'openssl_digest' ? 1 : 0)).filter((h) => h !== null).map((h) => (kind ? [derive(kind, h), kind === 'hmac' ? I : C, via] : [h, I, via]));
  }),
  R('php', fnPHP('openssl_encrypt|openssl_decrypt'), (m, t, i, l) => [[cipherOf(resolve(t, l, pos(args(t, i + m[0].length), 1))), C, 'PHP ' + m[1]]]),
  R('php', fnPHP('openssl_sign|openssl_verify'), (m, t, i, l) => {
    const algo = pos(args(t, i + m[0].length), 3), hs = algo === undefined ? ['sha1'] : hashArg(t, l, algo), code = liveOf(t, l);
    const sig = /OPENSSL_KEYTYPE_EC\b/.test(code) && !/OPENSSL_KEYTYPE_RSA\b/.test(code) ? 'ecdsa' : /OPENSSL_KEYTYPE_DSA\b/.test(code) ? 'dsa' : 'rsa-pkcs1';
    return [[sig, ID, 'PHP ' + m[1]], ...hs.filter((h) => WEAK.includes(h)).map((h) => [h, I, 'PHP ' + m[1] + ' ' + h])];
  }),
  R('php', fnPHP('openssl_pkey_new'), (m, t) => (/private_key_type/.test(t) ? [] : [['rsa', ID, 'openssl_pkey_new default RSA']])),
  R('php', /\bOPENSSL_KEYTYPE_(RSA|DSA|DH|EC|X25519|ED25519|X448|ED448)\b/g, (m, t, i, l) => {
    if (m[1] === 'EC') return curveHits(t, l, curveIn(t), 'OpenSSL EC key');
    const k = own(PHP_KEY, m[1]);
    return [[k[0], k[1], 'OpenSSL key type ' + m[1]]];
  }),
  R('php', fnPHP('openssl_public_encrypt|openssl_private_decrypt|openssl_private_encrypt|openssl_public_decrypt'), (m, t, i) => [[/OAEP/.test(args(t, i + m[0].length).join(',')) ? 'rsa-oaep' : 'rsa-pkcs1', C, 'PHP ' + m[1]]]),
  R('php', fnPHP('openssl_pkey_derive'), (m, t, i, l) => { const code = liveOf(t, l); return [[/OPENSSL_KEYTYPE_EC\b/.test(code) ? 'ecdh' : /OPENSSL_KEYTYPE_DH\b/.test(code) ? 'dh' : 'unknown', C, 'openssl_pkey_derive']]; }),
  R('php', fnPHP('openssl_pkey_get_private|openssl_get_privatekey|openssl_pkey_get_public|openssl_get_publickey'), (m) => [['unknown', ID, 'PHP ' + m[1] + ', type not shown']]),
  R('php', fnPHP('openssl_csr_new|openssl_csr_sign|openssl_x509_read|openssl_x509_parse|openssl_x509_verify|openssl_x509_checkpurpose|openssl_x509_export|openssl_x509_export_to_file|openssl_pkcs12_read|openssl_pkcs12_export'), (m) => [['x509-classic', ID, 'PHP ' + m[1]]]),
  R('php', fnPHP('openssl_pbkdf2'), (m, t, i, l) => { const h = pos(args(t, i + m[0].length), 4); return h === undefined ? [['pbkdf2-sha1', C, 'openssl_pbkdf2 default SHA-1']] : hashArg(t, l, h).map((x) => [derive('pbkdf2', x), C, 'openssl_pbkdf2']); }),
  // WordPress wp_hash: an HMAC with the site's salt, MD5 unless an algorithm is given
  R('php', fnPHP('wp_hash'), (m, t, i, l) => { const a = pos(args(t, i + m[0].length), 2); return (a === undefined ? ['md5'] : hashArg(t, l, a)).map((h) => [derive('hmac', h), I, 'WordPress wp_hash']); }),
  R('php', fnPHP('openssl_seal|openssl_open'), (m, t, i, l) => { const c = pos(args(t, i + m[0].length), 4); return [[c === undefined ? 'rc4' : cipherOf(resolve(t, l, c)), C, 'PHP ' + m[1]], ['rsa-pkcs1', C, 'PHP ' + m[1] + ' envelope']]; }),
  R('php', /\bPASSWORD_(BCRYPT|DEFAULT|ARGON2ID|ARGON2I)\b/g, (m) => [[m[1].startsWith('ARGON') ? 'argon2' : 'bcrypt', C, 'PHP PASSWORD_' + m[1]]]),
  R('php', fnPHP('password_hash|password_verify'), (m, t, i, l) => {
    if (m[1] === 'password_verify') return /PASSWORD_|password_hash/.test(liveOf(t, l)) ? [] : [['bcrypt', C, 'password_verify, bcrypt by default']];
    const s = literal(t, l, pos(args(t, i + m[0].length), 1));
    return s ? [[/argon/i.test(s) ? 'argon2' : 'bcrypt', C, 'password_hash ' + clean(s)]] : [];
  }),
  R('php', fnPHP('crypt'), (m, t, i, l) => { const s = literal(t, l, pos(args(t, i + m[0].length), 1)); return [[s ? saltOf(s) : 'unknown', C, 'PHP crypt']]; }),
  R('php', /\bJWT::decode\s*\(/g, (m, t, i, l) => jwtHits(names(t, l, pos(args(t, i + m[0].length), 2)))),
  R('php', /\bnew\s+\\?(?:[\w\\]+\\)?Key\s*\(/g, (m, t, i, l) => (/Firebase\\JWT/.test(t) ? jwtHits(names(t, l, pos(args(t, i + m[0].length), 1))) : [])),
  R('php', /\bSigner\\(Rsa|Ecdsa|Hmac|Eddsa|Blake2b)\b/g, (m) => [[own(LCOBUCCI, m[1]), ID, 'lcobucci/jwt ' + m[1]]]),
  R('php', /\b(RSA|EC|DSA|DH)::(createKey|loadPrivateKey|loadPublicKey|loadFormat|load|loadParameters|createParameters)\s*\(/g, (m, t, i, l) => {
    if (!/phpseclib/.test(t)) return [];
    if (m[1] === 'EC') return curveHits(t, l, literal(t, l, pos(args(t, i + m[0].length), 0)), 'phpseclib EC');
    return [[m[1].toLowerCase(), m[1] === 'DH' ? C : ID, 'phpseclib ' + m[1]]];
  }),
  R('php', /\b(?:RSA::|CRYPT_RSA_)(ENCRYPTION_OAEP|SIGNATURE_PSS|ENCRYPTION_PKCS1|SIGNATURE_PKCS1)\b/g, (m) => [[m[1].endsWith('OAEP') ? 'rsa-oaep' : m[1].endsWith('PSS') ? 'rsa-pss' : 'rsa-pkcs1', m[1].startsWith('ENC') ? C : ID, 'phpseclib RSA ' + m[1]]]),
  R('php', /\bnew\s+\\?(?:[\w\\]*\\)?(?:Crypt_)?(AES|Rijndael|TripleDES|DES|RC4|RC2|Blowfish|Twofish|ChaCha20|Salsa20|RSA|Hash)\s*\(/g, (m, t, i, l) => {
    if (!/phpseclib|Crypt_/.test(t)) return [];
    if (m[1] === 'RSA') return [['rsa', ID, 'phpseclib RSA']];
    if (m[1] === 'Hash') return hashArg(t, l, pos(args(t, i + m[0].length), 0) ?? 'sha256').map((h) => [h, I, 'phpseclib Hash']);
    const c = own(SECLIB, m[1]);
    return [[c === 'aes' ? aesNear(t, i) : c, C, 'phpseclib ' + m[1]]];
  }),
  R('php', /\bPublicKeyLoader::load(?:Private|Public)?(?:Key)?\s*\(/g, () => [['unknown', ID, 'key loaded, type not shown']]),
  R('php', /\bMCRYPT_(RIJNDAEL_128|RIJNDAEL_192|RIJNDAEL_256|DES|3DES|TRIPLEDES|ARCFOUR|RC4|BLOWFISH|RC2|CAST_128|CAST_256|TWOFISH|SERPENT|XTEA|GOST|SAFERPLUS|LOKI97)\b/g, (m) => [[own(MCRYPT, m[1]), C, 'mcrypt ' + m[1]]]),
  R('php', /\bHash::(?:make|check|driver)\s*\(|(?<![\w$>:\\])bcrypt\s*\(/g, (m, t, i, l) => [[/^Hash::driver/.test(m[0]) && /argon/i.test(literal(t, l, args(t, i + m[0].length)[0])) ? 'argon2' : 'bcrypt', C, 'Laravel Hash']]),
  R('php', /[[(,]\s*(['"])driver\1\s*=>\s*(?:env\([^,\n]*,\s*)?(['"])(bcrypt|argon|argon2id|argon2i)\2/g, (m) => [[m[3] === 'bcrypt' ? 'bcrypt' : 'argon2', C, 'Laravel hashing driver ' + m[3]]]),
  R('php', /\bCrypt::(?:encrypt|decrypt|encryptString|decryptString)\s*\(/g, () => [['aes-unknown', C, 'Laravel Crypt, size set in config']]),
  R('php', /\bCrypto::(?:encrypt|decrypt|encryptWithPassword|decryptWithPassword)\s*\(|\bKey::createNewRandomKey\s*\(/g, (m, t) => (/Defuse\\Crypto/.test(t) ? [['aes-256', C, 'defuse AES-256-CTR'], ['hmac-sha256', I, 'defuse HMAC-SHA256']] : [])),
  R('php', /[[(,]\s*(['"])cipher\1\s*=>\s*(['"])([\w-]+)\2/g, (m) => [[cipherOf(m[3]), C, 'cipher ' + clean(m[3])]]),
  R('php', /\bnew\s+\\?(?:[\w\\]*\\)?(MessageDigestPasswordHasher|Pbkdf2PasswordHasher|SodiumPasswordHasher|NativePasswordHasher)\s*\(/g, (m, t, i, l) => {
    const sym = own(SYMFONY, m[1]);
    if (sym) return [[sym, C, 'Symfony ' + m[1]]];
    return hashArg(t, l, pos(args(t, i + m[0].length), 0) ?? 'sha512').map((h) => [m[1].startsWith('Pbkdf2') ? derive('pbkdf2', h) : h, C, 'Symfony ' + m[1]]);
  }),
  R('php', /\b(?:STREAM_CRYPTO_METHOD_TLS\w*|CURL_SSLVERSION_(?:TLS|SSL|MAX_TLS)\w*|CURLOPT_SSL_CIPHER_LIST|CURLOPT_SSLVERSION)\b|[[(,]\s*(['"])(ciphers|crypto_method|ecdh_curve)\1\s*=>\s*/g, (m, t, i, l) => (m[2] === 'ecdh_curve' ? tlsGroups(words(names(t, l, exprAt(t, i + m[0].length))), 'PHP TLS ecdh_curve') : [['tls-classic', C, 'PHP TLS pinned']])),
  R('php', /\bCURLOPT_SSLCERT\b|[[(,]\s*(['"])local_cert\1\s*=>/g, () => [['x509-classic', ID, 'client certificate']]),
];

// ── every language ───────────────────────────────────────────────────────────────────────────────────────────────────
// JWT algorithm names in an algorithm-taking position (every one in a list), in a file that handles tokens; a list
// of names a file bans or refuses is not one it uses
const ALG_KEY = '(?:[A-Za-z]\\w*?)?(?:alg[os]?|algorithms?|ALG[OS]?|ALGORITHMS?|Algs?|Algorithms?)';
const REFUSED = /ban|forbid|block|den(?:y|ied)|disallow|insecure|weak|unsupported|reject|black|exclude|invalid/i;
/** after(t, l, m, i) → the value written after the key a match ends at; a Python name followed by ':' is an annotation,
 *  whose value is what follows its '=' on that line ('' when it has none) */
function after(t, l, m, i) {
  const j = i + m[0].length, ann = l === 'py' && /^[^'"]*:\s*$/.test(m[0]) ? /^[^=\n]{0,80}?=(?![=>])\s*/.exec(t.slice(j, j + 100)) : [''];
  return ann ? exprAt(t, j + ann[0].length) : '';
}
const algHits = (m, t, i, l, path) => (jwtCtx(t, l, path, m[0]) && !REFUSED.test(m[0]) ? jwtHits(names(t, l, after(t, l, m, i))) : []);
const SODIUM = [[/^box/, 'nacl-box', C], [/^secretbox/, 'xsalsa20-poly1305', C], [/^sign/, 'nacl-sign', ID], [/^aead_aes256gcm/, 'aes-256', C], [/^(?:aead_x?chacha|secretstream|stream_xchacha)/, 'chacha20-poly1305', C], [/^pwhash_scrypt/, 'scrypt', C], [/^pwhash/, 'argon2', C], [/^(?:generichash|kdf)/, 'blake2', I], [/^(?:kx|scalarmult)/, 'x25519', C], [/^auth/, 'hmac-sha512', I]];
const KMS_KEY = 'KeySpec|CustomerMasterKeySpec|KeyPairSpec|SigningAlgorithm|EncryptionAlgorithm|MacAlgorithm|key_spec|customer_master_key_spec|key_pair_spec|signing_algorithm|encryption_algorithm|mac_algorithm';
const ANY = [
  R('py rb php', new RegExp(`(?<![\\w$'"])\\$?${ALG_KEY}\\s*(?:=>|=(?!=)|:(?!:))\\s*`, 'g'), algHits),
  R('py rb php', new RegExp(`(?:[[{(,]\\s*(['"])${ALG_KEY}\\1\\s*(?:=>|:)|\\[\\s*(['"])${ALG_KEY}\\2\\s*\\]\\s*=(?!=))\\s*`, 'g'), algHits),
  R('rb php', /\bJWT(?:\.|::)encode\b\s*(\()?/g, (m, t, i, l) => {
    const a = args(t, i + m[0].length, !m[1]), alg = pos(a, 2) ?? kw(a, 'algorithm alg');
    return alg === undefined ? [['jwt-hs', ID, 'JWT default HS256']] : jwtHits(names(t, l, alg));
  }),
  R('py rb php', /(?<![\w])(?:sodium_|ParagonIE_Sodium_Compat::|(?:[A-Za-z_]\w*\.)+)?crypto_(box|secretbox|sign|aead_aes256gcm|aead_x?chacha20poly1305\w*|secretstream_xchacha20poly1305|stream_xchacha20|pwhash_scryptsalsa208sha256|pwhash|generichash|kdf|kx|scalarmult|auth)(?![a-z\d])/g, (m) => {
    const s = SODIUM.find(([re]) => re.test(m[1]));
    return [[s[1], s[2], 'libsodium ' + m[1].slice(0, 40)]];
  }),
  // SSH: algorithm lists (paramiko security options, asyncssh, Net::SSH, phpseclib, ssh2_connect methods) and key files
  R('py rb php', /(?<![\w$'"])\$?(?:kex|ciphers|digests|key_types|_preferred_kex|_preferred_ciphers|_preferred_macs|_preferred_keys|kex_algs|encryption_algs|mac_algs|server_host_key_algs|signature_algs|encryption|hmac|host_key)\s*(?:=>|=(?!=)|:(?!:))\s*|[[{(,]\s*(['"])(?:kex|hostkey|crypt|mac|kex_algs|encryption_algs|mac_algs|server_host_key_algs)\1\s*(?:=>|:)\s*|\bgenerate_private_key\s*\(\s*/g, (m, t, i, l) => (has(t, l, SSH_CTX) ? sshHits(words(names(t, l, after(t, l, m, i)))) : [])),
  R('py rb php', /(?<![\w$'"])\$?(?:key_filename|key_file|keyfile|private_key_file|identity_file|client_keys|keys|ssh_key|key_path)\s*(?:=>|=(?!=)|:(?!:))\s*|[[{(,]\s*(['"])(?:key_filename|key_file|keys|identity_file|private_key_file)\1\s*(?:=>|:)\s*/g, (m, t, i, l) => {
    const v = after(t, l, m, i), files = vals(t, l, v).filter((s) => !s.startsWith(MARK));
    if (!has(t, l, SSH_CTX) || !v) return [];
    const k = /(?<![a-z\d])(?:id_)?(rsa|ed25519|ecdsa|dsa)(?![a-z\d])/.exec(files.join(' ')), mine = files.filter((f) => !SYSTEM.test(f) && !/pub/i.test(f));
    return [...(k ? [[own(SSHKEY, k[1]), ID, 'SSH key ' + k[1]]] : /file|path/.test(m[0]) ? [['unknown', ID, 'SSH key, type not shown']] : []), ...mine.map(() => ['private-key-file', C, 'SSH key file in the repository'])];
  }),
  // a key or certificate file read by a call, named in a string: an SSH key, a private key in the repository, a certificate
  // a file named by a setting or a constant whose name says it holds a key or a certificate is read too
  // (KEY_PATH = "keys/dev.key", "sslcert": "certs/client.crt", certfile = BASE_DIR / "certs/server.crt")
  // The path is read whole: joined onto a constant or the file's own folder (KEYS / "x.pem", os.path.join(BASE_DIR,
  // "keys", "x.pem"), __DIR__ . '/keys/x.pem'), and a .pem loaded by a private key loader is a private key
  RS(/(?<!\w)[rRbBuUfF]{0,2}(['"])([^'"\n]{0,200}?\.(?:pem|key|der|p8|p12|pfx|crt|cer)|[^'"\n]{0,200}?\bid_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?)\1/g, (m, live, i, l, t) => {
    const cs = calls(live, i), c = cs[0]?.[0] ?? '', user = cs.find(([n]) => !JOIN_FN.test(n))?.[0] ?? '', before = t.slice(Math.max(0, i - 160), i);
    const set = /(\w+)['"]?\s*(?::|=>|=)\s*(?:[^\n=;:]*[/+.]\s*)?$/.exec(before), held = (/(\w+)\s*=[^\n=;]*$/.exec(before) ?? ['', ''])[1];
    const ok = c || READ.test(t.slice(i + m[0].length, i + m[0].length + 40)) ? !QUIET.test(user) && !cs.some(([n]) => SECRET_CALL.test(n)) : KEYNAME.test(set?.[1] ?? '') && !WORDY.test(set[1] + ' ' + held);
    return ok ? keyFile(pathAt(t, l, live, i, m[0].length), [held, set?.[1] ?? '', privAt(live, i) ? 'private' : ''].join(' ')) : [];
  }),
  // HashiCorp Vault transit keys (hvac), by their type
  R('py rb php', /(?<![\w$'"])\$?key_type\s*(?:=>|=(?!=)|:(?!:))\s*|[[{(,]\s*(['"])key_type\1\s*(?:=>|:)\s*/g, (m, t, i, l) => (has(t, l, /transit|hvac/i) ? names(t, l, after(t, l, m, i)).filter((n) => own(VAULT, n)).map((n) => [...own(VAULT, n), 'Vault transit ' + clean(n)]) : [])),
  // cloud key services: AWS KMS key specs and algorithms, by setting
  R('py rb php', new RegExp(`(?<![\\w$'"])(?:${KMS_KEY})\\s*(?:=>|=(?!=)|:(?!:))\\s*|[[{(,]\\s*(['"])(?:${KMS_KEY})\\1\\s*(?:=>|:)\\s*`, 'g'), (m, t, i, l) => kmsHits(names(t, l, after(t, l, m, i)))),
];

export const RULES = [...PY, ...RB, ...PHP, ...ANY];

export default Object.freeze({ NAME, applies, RULES });
