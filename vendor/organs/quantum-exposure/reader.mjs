// reader.mjs — how a file is read, and the engine that runs rule modules over it.
//
//   readAs(path)               → the path a file is read as (a template as the file it makes, a notebook as Python)
//   kindOf(path)               → 'js' | 'hash' | 'dash' | 'pct' | 'hcl' | 'html' | 'xml' | 'json' | 'key' | 'skip'   how
//                                the file is read
//   codeOf(text)               → a notebook's code cells, each on the line its JSON holds it, every other line blank
//   strip(text, kind)          → the text with comments blanked out, every newline kept, so line numbers stay true
//   scanWith(modules, path, text) → [{ path, line, primitive, axis, via }]   one hit per (line, primitive, axis)
//
// A rule module is { NAME, applies(kind, path) → boolean, RULES: [[regex (global), fn(match, text, index, path) →
// [[primitive, axis, via], ...]], ...] }. The engine strips comments once, runs every rule of every module that applies,
// and settles what a file shows; each module is given the path the file is read as. Files named .env, prose (.md,
// .txt) and images are never read; a settings template (.env.example) holds no secrets and is read. Pure and total.

export const MAX = 2 * 1024 * 1024;
const isText = (x) => typeof x === 'string';
const ext = (p) => { const m = /\.([a-z0-9]+)$/i.exec(p); return m ? m[1].toLowerCase() : ''; };
const words = (s) => s.split(' ');
const KEY_NAMES = words('authorized_keys authorized_keys2 known_hosts id_rsa id_ed25519 id_ecdsa id_dsa id_ed25519_sk id_ecdsa_sk');
const KEY_EXT = words('pem crt cer key pub asc gpg csr p8');
const C_LIKE = words('js mjs cjs ts tsx jsx mts cts go rs java kt kts swift c cc cpp cxx h hpp cs php vue svelte dart scala sbt groovy gradle m mm zig sol');
const HASH_LIKE = words('py pyi sh bash zsh ksh fish yml yaml toml rb conf cfg ini ps1 psm1 psd1 r pl pm t nginx service socket timer cnf properties ovpn ex exs mk bzl star nix cmake htaccess secrets sha1 sha256 sha384 sha512 md5');
const HASH_NAMES = words('dockerfile containerfile makefile gnumakefile caddyfile sshd_config ssh_config gemfile pipfile vagrantfile procfile brewfile podfile fastfile rakefile berksfile justfile cpanfile gemfile.lock cargo.lock poetry.lock yarn.lock uv.lock mix.lock pubspec.lock podfile.lock gopkg.lock go.sum build workspace sha1sums sha256sums sha384sums sha512sums md5sums b2sums checksums pkgbuild apkbuild');
const DASH = words('sql psql pgsql plsql lua rockspec hs lhs elm cabal');
const ML = words('ml mli mll mly');
const PCT = words('erl hrl escript');
const PCT_NAMES = words('rebar.config sys.config relx.config elvis.config');
const JSON_NAMES = words('composer.lock pipfile.lock flake.lock deno.lock');
// a template or example is read as the file it makes; a page template with no inner kind is an HTML page
const MADE = /\.(?:j2|jinja2?|tpl|tmpl|template|example|sample|dist|defaults?|local|in|orig)$/i;
const PAGES = words('hbs handlebars mustache njk twig liquid ejs cshtml razor jsp aspx vm ftl gohtml');
const HCL = words('tf tfvars hcl nomad');
const XML = words('xml csproj fsproj vbproj props targets config plist');

/** readAs(path) → the path a file is read as: a template or example as the file it makes (nginx.conf.j2 → nginx.conf,
 *  index.html.erb → index.html, named.conf.local → named.conf, Makefile.in → Makefile), a page template as an HTML page
 *  (page.hbs → page.html), a settings template (.env.example, .env.sample, .env.template, .env.dist) as settings
 *  (env-example.ini), and a Jupyter notebook as the Python its code cells hold (x.ipynb → x.ipynb.py) */
export function readAs(path) {
  if (!isText(path)) return '';
  const p = path.replace(/\\/g, '/'), cut = p.lastIndexOf('/') + 1, dir = p.slice(0, cut), b = p.slice(cut);
  if (/^\.env\.(?:example|sample|template|dist)$/i.test(b)) return dir + 'env-example.ini';
  if (/\.ipynb$/i.test(b)) return p + '.py';
  // an ERB view keeps its name, so the Ruby inside its tags is read; an ERB template of another file is that file
  if (/\.erb$/i.test(b)) { const made = b.slice(0, -4); return /.\.[a-z0-9]+$/i.test(made) && !/\.html?$/i.test(made) ? dir + made : p; }
  const inner = b.replace(MADE, '');
  if (inner !== b && (/.\.[a-z0-9]+$/i.test(inner) || kindIn((dir + inner).toLowerCase()) !== 'skip')) return dir + inner;
  // a configuration include named after its configuration (named.conf.keys, named.conf.options) is that configuration
  const inc = /^(.+\.(?:conf|cfg|cnf|ini))\.[\w-]+$/i.exec(b);
  if (inc && kindIn(p.toLowerCase()) === 'skip') return dir + inc[1];
  if (PAGES.includes(ext(inner)) || (inner !== b && /^(?:tpl|tmpl)$/i.test(ext(b)))) return dir + inner.replace(/\.[a-z0-9]+$/i, '') + '.html';
  return p;
}

/** kindOf(path) → how the file is read, by the path it is read as. A .env file is never read: it may hold secrets, and
 *  it is not code. */
export function kindOf(path) {
  if (!isText(path) || path.length === 0) return 'skip';
  return kindIn(readAs(path).toLowerCase());
}
/** kindIn(p) → how a file is read, from the lower-case path it is read as */
function kindIn(p) {
  const b = p.split('/').pop(), e = ext(b);
  if (b.startsWith('.env')) return 'skip';
  if (DASH.includes(e)) return 'dash';
  if (ML.includes(e)) return 'ml';
  if (PCT.includes(e) || PCT_NAMES.includes(b) || b.endsWith('.app.src')) return 'pct';
  if (KEY_NAMES.includes(b) || KEY_EXT.includes(e) || /^ssh_host_\w+_key$/.test(b)) return 'key';
  if (C_LIKE.includes(e) || b === 'go.mod' || b === 'jenkinsfile') return 'js';
  if (HASH_LIKE.includes(e) || HASH_NAMES.includes(b) || /^(?:requirements|constraints)[\w.-]*\.txt$/.test(b) || /^(?:(?:sha\d+|md5|b2)?sums?|checksums?)\.txt$/.test(b) || /(?:^|\.)dockerfile(?:\.|$)/.test(b) || /(?:^|\/)\.ssh\/config$/.test(p)) return 'hash';
  if (HCL.includes(e)) return 'hcl';
  if (e === 'html' || e === 'htm' || e === 'erb') return 'html';
  if (XML.includes(e)) return 'xml';
  if (e === 'json' || JSON_NAMES.includes(b)) return 'json';
  return 'skip';
}

const blank = (s) => s.replace(/[^\n]/g, ' ');
// blank comments in C-like code: // and /* */ outside strings ('…', "…", `…`)
function stripC(t) {
  let out = '', i = 0, q = null;
  while (i < t.length) {
    const c = t[i], d = t[i + 1];
    if (q) { out += c; if (c === '\\' && i + 1 < t.length) { out += t[i + 1]; i += 2; continue; } if (c === q || (c === '\n' && q !== '`')) q = null; i++; continue; }
    if (c === '"' || c === "'" || c === '`') { q = c; out += c; i++; continue; }
    if (c === '/' && d === '/') { const j = t.indexOf('\n', i); const k = j === -1 ? t.length : j; out += blank(t.slice(i, k)); i = k; continue; }
    if (c === '/' && d === '*') { const j = t.indexOf('*/', i + 2); const k = j === -1 ? t.length : j + 2; out += blank(t.slice(i, k)); i = k; continue; }
    out += c; i++;
  }
  return out;
}
// blank # comments outside quotes, line by line: a quoted string is kept whole (an unclosed quote runs to the end of
// the line), and a # at the start of a line or after a space starts a comment. A line that starts with ; is a comment
// too (php.ini, my.cnf, OpenVPN, Samba): no language read this way starts a line of code with one.
const HASHLINE = /"(?:\\.|[^"\\])*(?:"|$)|'(?:\\.|[^'\\])*(?:'|$)|(?<![^\s])#.*$/g;
function stripHash(t) {
  return t.split('\n').map((line) => (/^\s*;/.test(line) ? blank(line) : line.replace(HASHLINE, (m) => (m[0] === '#' ? blank(m) : m)))).join('\n');
}
// HTML and XML: blank <!-- --> everywhere, and C-like comments inside <script> blocks only
function stripHtml(t) {
  const noHtml = t.replace(/<!--[\s\S]*?-->/g, blank);
  return noHtml.replace(/(<script\b[^>]*>)([\s\S]*?)(<\/script>)/gi, (m, a, body, z) => a + stripC(body) + z);
}

// -- comments (SQL, Lua, Haskell, Elm): -- to the end of the line outside quotes, /* */ blocks (SQL), Lua --[[ ]] and
// --[==[ ]==] blocks, Haskell {- -} blocks. LONG is sticky: it reads a Lua long comment's opening at one place only.
const LONG = /--\[(=*)\[/y;
function stripDash(t) {
  let out = '', i = 0, q = null;
  while (i < t.length) {
    const c = t[i], d = t[i + 1];
    if (q) { out += c; if (c === '\\' && q === '"' && i + 1 < t.length) { out += t[i + 1]; i += 2; continue; } if (c === q || c === '\n') q = null; i++; continue; }
    if (c === "'" || c === '"') { q = c; out += c; i++; continue; }
    LONG.lastIndex = i;
    const long = LONG.exec(t);
    if (long) { const j = t.indexOf(']' + long[1] + ']', i); const k = j === -1 ? t.length : j + long[1].length + 2; out += blank(t.slice(i, k)); i = k; continue; }
    if (c === '-' && d === '-') { const j = t.indexOf('\n', i); const k = j === -1 ? t.length : j; out += blank(t.slice(i, k)); i = k; continue; }
    if ((c === '/' && d === '*') || (c === '{' && d === '-')) { const j = t.indexOf(c === '/' ? '*/' : '-}', i + 2); const k = j === -1 ? t.length : j + 2; out += blank(t.slice(i, k)); i = k; continue; }
    out += c; i++;
  }
  return out;
}
// % comments (Erlang): % to the end of the line, outside "…" strings
const PCTLINE = /"(?:\\.|[^"\\])*(?:"|$)|%.*$/g;
const stripPct = (t) => t.split('\n').map((line) => line.replace(PCTLINE, (m) => (m[0] === '%' ? blank(m) : m))).join('\n');
// (* *) comments (OCaml), which nest, outside "…" strings
function stripMl(t) {
  let out = '', i = 0, depth = 0, q = false;
  while (i < t.length) {
    const c = t[i], d = t[i + 1];
    if (depth === 0 && q) { out += c; if (c === '\\' && i + 1 < t.length) { out += d; i += 2; continue; } if (c === '"') q = false; i++; continue; }
    if (depth === 0 && c === '"') { q = true; out += c; i++; continue; }
    if (c === '(' && d === '*') { depth++; out += '  '; i += 2; continue; }
    if (depth > 0 && c === '*' && d === ')') { depth--; out += '  '; i += 2; continue; }
    out += depth > 0 && c !== '\n' ? ' ' : c; i++;
  }
  return out;
}

/** codeOf(text) → a notebook's code cells, each source line on the line of the file that holds it, every other line
 *  (markdown cells, outputs, metadata) blank: line numbers stay those of the notebook file */
export function codeOf(text) {
  if (!isText(text)) return '';
  let type = '', src = false;
  return text.split('\n').map((l) => {
    const c = /^\s*"cell_type"\s*:\s*"(\w+)"/.exec(l);
    if (c) { type = c[1]; return ''; }
    if (/^\s*"source"\s*:\s*\[\s*$/.test(l)) { src = type === 'code'; return ''; }
    if (!src) return '';
    if (/^\s*\]/.test(l)) { src = false; return ''; }
    const s = /^\s*("(?:[^"\\]|\\.)*")\s*,?\s*$/.exec(l);
    if (!s) return '';
    try { return JSON.parse(s[1]).replace(/\r?\n$/, '').replace(/[\r\n]/g, ' '); } catch { return ''; }
  }).join('\n');
}

/** strip(text, kind) → comments blanked, newlines kept. */
export function strip(text, kind) {
  if (!isText(text)) return '';
  try {
    if (kind === 'js') return stripC(text);
    if (kind === 'hash') return stripHash(text);
    if (kind === 'dash') return stripDash(text);
    if (kind === 'pct') return stripPct(text);
    if (kind === 'ml') return stripMl(text);
    if (kind === 'hcl') return stripHash(stripC(text));
    if (kind === 'html' || kind === 'xml') return stripHtml(text);
    return text;
  } catch { return ''; }
}

const lineAt = (t, i) => t.slice(0, i).split('\n').length;
const CURVE = ['p-256', 'p-384', 'p-521', 'secp256k1', 'x25519', 'x448'];
// the hash inside each derived use
const DERIVED = Object.freeze({ 'hmac-sha1': 'sha1', 'hmac-md5': 'md5', 'hmac-sha256': 'sha-256', 'hmac-sha384': 'sha-384', 'hmac-sha512': 'sha-512', 'pbkdf2-sha1': 'sha1', 'pbkdf2-sha256': 'sha-256', 'hkdf-sha256': 'sha-256' });
// a line that only imports: import / use / from … import / require, or a quoted path alone (a Go import block)
const IMPORTLINE = /^\s*(?:import\b|use\s|from\s+\S+\s+import\b|(?:const|let|var)\s+[\w{}\s,]+=\s*require\(|["`][\w./-]+["`]\s*$)/;

/** scanWith(modules, path, text) → every crypto use the file shows, one hit per (line, primitive, axis). */
export function scanWith(modules, path, text) {
  try {
    const kind = kindOf(path), as = readAs(path);
    if (kind === 'skip') return [];
    if (text.length > MAX) return [];   // text that is not a string strips to nothing below, so it shows nothing
    const t = strip(/\.ipynb\.py$/i.test(as) ? codeOf(text) : text, kind), out = [], seen = new Set();
    for (const mod of modules) {
      if (!mod.applies(kind, as)) continue;
      for (const [re, fn] of mod.RULES) {
        re.lastIndex = 0;
        let m, guard = 0;
        while ((m = re.exec(t)) !== null && guard++ < 5000) {
          if (m[0].length === 0) { re.lastIndex++; continue; }
          let found = [];
          try { found = fn(m, t, m.index, as) || []; } catch { found = []; }
          const line = lineAt(t, m.index);
          for (const [primitive, axis, via] of found) {
            if (!primitive) continue;
            const k = line + '|' + primitive + '|' + axis;
            if (seen.has(k)) continue;
            seen.add(k); out.push({ path, line, primitive, axis, via: String(via).slice(0, 80) });
          }
        }
      }
    }
    // AES used without its size where the key is made in the same file at one size only (WebCrypto encrypt/decrypt
    // calls name the mode, not the length): the use takes the size its key was made at. Two sizes in one file: unknown.
    const sizes = new Set(out.filter((h) => /^aes-(128|192|256)$/.test(h.primitive)).map((h) => h.primitive));
    if (sizes.size === 1) {
      const [size] = sizes;
      for (const h of out) if (h.primitive === 'aes-unknown' && /^WebCrypto AES-/.test(h.via)) { h.primitive = size; h.via = (h.via + ' (key made at ' + size.slice(4) + ' in this file)').slice(0, 80); }
    }
    // one key is one trust-point: ECDSA or ECDH named on a line that also names its curve is counted once, as the curve;
    // a use the file names on the same line and axis says more than an 'unknown' there, which is dropped; and an AES
    // whose size is stated on the same line and axis says more than an AES of unknown size there, which is dropped too
    const curved = new Set(out.filter((h) => CURVE.includes(h.primitive)).map((h) => h.line + '|' + h.axis));
    const named = new Set(out.filter((h) => h.primitive !== 'unknown').map((h) => h.line + '|' + h.axis));
    const sized = new Set(out.filter((h) => /^aes-(128|192|256)$/.test(h.primitive)).map((h) => h.line + '|' + h.axis));
    // a hash whose only evidence is an import line, in a file that uses that hash inside an HMAC, PBKDF2 or HKDF, is that
    // derived use, not a second, bare one (Go "crypto/sha1" for pbkdf2.Key(..., sha1.New), Rust use sha1::Sha1 for
    // Hmac<Sha1>); a hash the file also calls on its own keeps that call's own hit
    const lines = t.split('\n'), within = new Set(out.filter((h) => DERIVED[h.primitive]).map((h) => DERIVED[h.primitive]));
    const once = new Map();
    for (const h of out) {
      if ((h.primitive === 'ecdsa' || h.primitive === 'ecdh') && curved.has(h.line + '|' + h.axis)) continue;
      if (h.primitive === 'unknown' && named.has(h.line + '|' + h.axis)) continue;
      if (h.primitive === 'aes-unknown' && sized.has(h.line + '|' + h.axis)) continue;
      if (within.has(h.primitive) && IMPORTLINE.test(lines[h.line - 1])) continue;
      const k = h.line + '|' + h.primitive + '|' + h.axis;
      if (!once.has(k)) once.set(k, h);
    }
    // sorted by one text key in code-unit order: the line (padded), then the primitive, then the axis
    return [...once.values()].map((h) => [String(h.line).padStart(9, '0') + '\u0000' + h.primitive + '\u0000' + h.axis, h]).sort().map((p) => p[1]);
  } catch { return []; }
}

export default Object.freeze({ MAX, readAs, kindOf, codeOf, strip, scanWith });
