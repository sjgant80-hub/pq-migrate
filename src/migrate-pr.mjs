// migrate-pr.mjs ⚑ — for each finding that has a recipe, write the migration to a hybrid post-quantum key agreement
// through the agility layer, run the repository's OWN tests, and open a pull request only if they pass. A migration
// that breaks the tests is held back: the branch is dropped, the working tree is put back, and nothing is opened.
//
//   RECIPES                    what can be rewritten, each with the line it must change and the line it must leave alone
//   plan(files, groups)        → { edits, manual, findings }   what would change, and what only a person can do
//   migrate(repo, hands, opts) → { status, reason, edits, manual, tests, pr }   never throws, never merges
//   describe(result)           → the pull request's title and body
//
// status: 'opened' | 'held' (tests or the swap failed: nothing opened) | 'refused' (its tests fail BEFORE the change) |
//         'nothing' (no recipe applies). A human merges; this module has no way to.
// Everything outside the repository goes through `hands`, so the rule above is tested without a network:
//   files(repo) → { path: text }            layer() → { files: { path: text }, groups: 'X25519MLKEM768:X25519' }
//   test(repo) → { ok, output }              begin(repo, branch)   write(repo, path, text)   abandon(repo, branch)
//   commit(repo, branch, message) → { head } push(repo, branch) → { ok }   openPr({ title, body, head, base }) → { url }
import { scanFiles } from './cert-scan.mjs';

export const LAYER_DIR = 'pq-agility';
export const BRANCH = 'pq-migrate/hybrid-key-agreement';
const HYBRID = /X25519MLKEM768|SecP384r1MLKEM1024|MLKEM/i;
// the classical groups and curves a recipe may replace; anything else on the line is left as it is
const CLASSICAL = /^(?:prime256v1|secp256r1|P-?256|secp384r1|prime384v1|P-?384|secp521r1|P-?521|auto|X25519|X448|ffdhe\d+)$/i;
export const classical = (value, sep) => {
  const parts = String(value).split(sep).map((p) => p.trim()).filter((p) => p.length > 0);
  return parts.length > 0 && !HYBRID.test(value) && parts.every((p) => CLASSICAL.test(p));
};
const dirOf = (p) => (p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '');
// the import path from a file to the layer: './pq-agility/index.mjs', '../pq-agility/index.mjs', ...
export const relTo = (path) => {
  const depth = dirOf(path) === '' ? 0 : dirOf(path).split('/').length;
  return (depth === 0 ? './' : '../'.repeat(depth)) + LAYER_DIR + '/index.mjs';
};
const isModule = (path, text) => /\.(?:mjs|mts)$/.test(path) || (/\.(?:js|ts)$/.test(path) && /^\s*import\s/m.test(text));

// a line that ends an import statement: 'import a from "x";', '} from "x";' (a multi-line import) or 'import "x";'
const ENDS_IMPORT = /^(?:import\s.*\sfrom\s+|\}\s*from\s+|import\s+)['"][^'"]+['"]\s*;?\s*$/;
// the import line goes after the last import statement at the top of the file, or first when there is none
export function withImport(text, line) {
  if (text.includes(line)) return text;
  const lines = text.split('\n');
  let at = lines[0].startsWith('#!') ? 0 : -1;
  lines.forEach((l, i) => { if (ENDS_IMPORT.test(l)) at = i; });
  lines.splice(at + 1, 0, line);
  return lines.join('\n');
}

const R = (id, what, file, applies, find, put, needsLayer, eg, no) => Object.freeze({ id, what, file, applies, find, put, needsLayer, eg, no });
const NODE_TLS = /ecdhCurve(\s*:\s*)(['"`])([^'"`\n]*)\2/g;
const NGINX = /^(\s*ssl_ecdh_curve\s+)([^;\n]+);/gm;
const HAPROXY = /^(\s*ssl-default-(?:bind|server)-curves\s+)(\S+)/gm;
const APACHE = /^(\s*SSLOpenSSLConfCmd\s+Curves\s+)(\S+)/gim;
export const RECIPES = Object.freeze([
  R('node-tls-ecdhCurve', 'Node tls/https option ecdhCurve → the layer\'s hybrid groups', 'a/server.mjs', (p, t) => isModule(p, t), NODE_TLS,
    (m, sep, _q, value, ctx) => (classical(value, ':') ? 'ecdhCurve' + sep + 'pq.tlsGroups()' : m), true,
    ["tls.createServer({ ecdhCurve: 'prime256v1' })", 'https.createServer({ ecdhCurve: "P-256:P-384" })'], ["tls.createServer({ ecdhCurve: 'X25519MLKEM768:X25519' })", "tls.connect({ ecdhCurve: 'someGroup' })"]),
  R('nginx-ssl_ecdh_curve', 'nginx ssl_ecdh_curve → the suite\'s hybrid groups', 'nginx.conf', (p) => /(?:\.conf|nginx[^/]*)$/i.test(p), NGINX,
    (m, head, value, ctx) => (classical(value, ':') ? head + ctx.groups + ';' : m), false, ['  ssl_ecdh_curve prime256v1;', 'ssl_ecdh_curve secp384r1:X25519;'], ['ssl_ecdh_curve X25519MLKEM768:X25519;']),
  R('haproxy-curves', 'HAProxy ssl-default-bind-curves → the suite\'s hybrid groups', 'haproxy.cfg', (p) => /(?:\.cfg|haproxy[^/]*)$/i.test(p), HAPROXY,
    (m, head, value, ctx) => (classical(value, /[:,]/) ? head + ctx.groups : m), false, ['  ssl-default-bind-curves P-256:P-384', 'ssl-default-server-curves prime256v1'], ['ssl-default-bind-curves X25519MLKEM768:X25519']),
  R('apache-curves', 'Apache SSLOpenSSLConfCmd Curves → the suite\'s hybrid groups', 'httpd-ssl.conf', (p) => /(?:\.conf|httpd[^/]*|apache[^/]*)$/i.test(p), APACHE,
    (m, head, value, ctx) => (classical(value, ':') ? head + ctx.groups : m), false, ['SSLOpenSSLConfCmd Curves prime256v1', 'sslopensslconfcmd curves P-256:P-384'], ['SSLOpenSSLConfCmd Curves X25519MLKEM768:X25519']),
]);

// rewrite(recipe, path, text, ctx) → { text, count }; count = how many settings changed
export function rewrite(r, path, text, ctx) {
  let count = 0;
  const out = text.replace(r.find, (...a) => {
    const groups = a.slice(1, a.findIndex((x) => typeof x === 'number'));
    const got = r.put(a[0], ...groups, ctx);
    if (got !== a[0]) count++;
    return got;
  });
  if (count === 0) return { text, count: 0 };
  return { text: r.needsLayer ? withImport(out, `import * as pq from '${ctx.rel}';`) : out, count };
}
// how many classical settings the recipe would still change in this text (zero after a good migration)
export const remaining = (r, path, text, ctx) => (r.applies(path, text) ? rewrite(r, path, text, ctx).count : 0);

const MANUAL = Object.freeze({
  'p256-ca-cert': 'a certificate authority in this chain holds a P-256 key. Only the CA can fix that: ask the CA or the hosting provider for a certificate from a chain with no P-256 CA key before 15 March 2027 (Chrome). No code change can do it, so none was made.',
  'p256-leaf-cert': 'a site certificate with a P-256 key. Chrome\'s 2027 rule does not touch it; replace it at its next renewal. Left alone.',
});
const MANUAL_OTHER = 'no automatic migration for this shape yet: listed for a person to do.';

/** plan(files, groups) → what would change: edits [{ path, recipe, text, count }], and manual [{ path, line, family, why }] */
export function plan(files, groups) {
  const edits = [];
  const src = files !== null && typeof files === 'object' ? files : {};
  for (const path of Object.keys(src).sort()) {
    if (path.startsWith(LAYER_DIR + '/') || typeof src[path] !== 'string') continue;
    let text = src[path], total = 0;
    const used = [];
    for (const r of RECIPES) {
      if (!r.applies(path, text)) continue;
      const got = rewrite(r, path, text, { groups, rel: relTo(path) });
      if (got.count > 0) { text = got.text; total += got.count; used.push(r); }
    }
    if (total > 0) edits.push({ path, recipes: used.map((r) => r.id), needsLayer: used.some((r) => r.needsLayer), text, count: total });
  }
  const own = (files) => Object.fromEntries(Object.entries(files).filter(([p, t]) => !p.startsWith(LAYER_DIR + '/') && typeof t === 'string'));
  const after = { ...src };
  for (const e of edits) after[e.path] = e.text;
  // what is left AFTER the edits is what only a person can do
  const manual = scanFiles(own(after)).map((f) => ({ path: f.path, line: f.line, family: f.family, why: MANUAL[f.family] || MANUAL_OTHER }));
  return { edits, manual, findings: scanFiles(own(src)) };
}

const tail = (s) => String(s || '').trim().split('\n').slice(-12).join('\n').slice(0, 1500);
/** describe(result) → { title, body } of the pull request */
export function describe(result) {
  const r = result || {};
  const edits = Array.isArray(r.edits) ? r.edits : [], manual = Array.isArray(r.manual) ? r.manual : [];
  const body = [
    'This pull request moves key agreement to a hybrid post-quantum group (X25519 with ML-KEM-768) through a small agility layer, so the next change is an edit to one file.',
    '',
    '**What changed**',
    ...edits.map((e) => `- \`${e.path}\`: ${e.count} setting${e.count === 1 ? '' : 's'} (${e.recipes.join(', ')})`),
    `- \`${LAYER_DIR}/suite.json\`${edits.some((e) => e.needsLayer) ? ` and \`${LAYER_DIR}/index.mjs\`` : ''}: the layer; edit \`suite.json\` to change the groups later`,
    '',
    '**Checked before this was opened**',
    `- the repository's own tests passed before the change (${r.tests && r.tests.before ? 'yes' : 'not recorded'}) and after it (${r.tests && r.tests.after ? 'yes' : 'not recorded'})`,
    '- the old setting is gone from every file changed',
    '',
    '**Read this before merging**',
    '- A client that speaks only the old P-256 group will no longer connect: that is the point, and it is also a risk. Check your oldest clients.',
    '- A human merges this. Nothing here merges it, and nothing was changed outside the files above.',
    ...(manual.length > 0 ? ['', '**Left for a person (not changed by this pull request)**', ...manual.slice(0, 20).map((m) => `- \`${m.path}\` line ${m.line} (${m.family}): ${m.why}`)] : []),
  ].join('\n');
  return { title: 'Move key agreement to hybrid post-quantum (X25519 + ML-KEM-768) via an agility layer', body };
}

const result = (status, reason, extra) => ({ status, reason, edits: [], manual: [], tests: { before: null, after: null }, pr: null, ...extra });

/** migrate(repo, hands, opts) → the outcome; opts.base is the branch the pull request is for (default 'main') */
export async function migrate(repo, hands, opts) {
  const base = opts && typeof opts.base === 'string' ? opts.base : 'main';
  let began = false;
  try {
    const files = await hands.files(repo);
    const layer = await hands.layer();
    const p = plan(files, layer.groups);
    const brief = { edits: p.edits.map((e) => ({ path: e.path, recipes: e.recipes, count: e.count, needsLayer: e.needsLayer })), manual: p.manual };
    if (p.edits.length === 0) return result('nothing', 'no recipe applies to this repository', brief);
    const before = await hands.test(repo);
    if (before.ok !== true) return result('refused', 'the repository\'s own tests fail before the change, so a failure after it could not be told from this one', { ...brief, tests: { before: false, after: null }, output: tail(before.output) });
    await hands.begin(repo, BRANCH);
    began = true;
    for (const e of p.edits) await hands.write(repo, e.path, e.text);
    const layerPaths = Object.keys(layer.files).filter((f) => f.endsWith('suite.json') || p.edits.some((e) => e.needsLayer));
    for (const f of layerPaths) await hands.write(repo, f, layer.files[f]);
    const after = await hands.test(repo);
    if (after.ok !== true) { await hands.abandon(repo, BRANCH); return result('held', 'the repository\'s own tests fail after the change: nothing was opened', { ...brief, tests: { before: true, after: false }, output: tail(after.output) }); }
    const now = await hands.files(repo);
    const left = p.edits.reduce((n, e) => n + RECIPES.reduce((m, r) => m + remaining(r, e.path, now[e.path] || '', { groups: layer.groups, rel: relTo(e.path) }), 0), 0);
    if (left > 0) { await hands.abandon(repo, BRANCH); return result('held', `the old setting is still there in ${left} place${left === 1 ? '' : 's'}: nothing was opened`, { ...brief, tests: { before: true, after: true } }); }
    const doc = describe({ ...brief, tests: { before: true, after: true } });
    const head = await hands.commit(repo, BRANCH, doc.title);
    const pushed = await hands.push(repo, BRANCH);
    if (!pushed || pushed.ok !== true) { await hands.abandon(repo, BRANCH); return result('held', 'the branch could not be pushed: nothing was opened', { ...brief, tests: { before: true, after: true } }); }
    const pr = await hands.openPr({ title: doc.title, body: doc.body, head: BRANCH, base });
    return result('opened', 'tests passed before and after, and the old setting is gone', { ...brief, tests: { before: true, after: true }, pr: { url: pr.url, head: BRANCH, base, commit: head.head, title: doc.title, body: doc.body, merged: false } });
  } catch (e) {
    if (began) { try { await hands.abandon(repo, BRANCH); } catch { /* the original error is the one to report */ } }
    return result('held', 'stopped by an error, nothing was opened: ' + String(e && e.message ? e.message : e).slice(0, 200));
  }
}

export default Object.freeze({ LAYER_DIR, BRANCH, RECIPES, plan, describe, migrate });
