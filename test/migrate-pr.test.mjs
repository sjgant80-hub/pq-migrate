import { test } from 'node:test';
import assert from 'node:assert/strict';
import M, { LAYER_DIR, BRANCH, RECIPES, classical, relTo, withImport, rewrite, remaining, plan, describe, migrate } from '../src/migrate-pr.mjs';

const GROUPS = 'X25519MLKEM768:X25519';
const CTX = { groups: GROUPS, rel: './pq-agility/index.mjs' };
const SERVER = "import tls from 'node:tls';\nconst s = tls.createServer({ ecdhCurve: 'prime256v1' });\n";
const NGINX = 'server {\n  ssl_ecdh_curve prime256v1;\n}\n';
const LAYER = { files: { 'pq-agility/index.mjs': 'INDEX', 'pq-agility/suite.json': '{}' }, groups: GROUPS };
const ptn = (b) => b.toString();

test('the module says where its layer goes, which branch it uses, and what it can rewrite', () => {
  assert.equal(LAYER_DIR, 'pq-agility');
  assert.equal(BRANCH, 'pq-migrate/hybrid-key-agreement');
  assert.deepEqual(RECIPES.map((r) => r.id), ['node-tls-ecdhCurve', 'nginx-ssl_ecdh_curve', 'haproxy-curves', 'apache-curves']);
  assert.equal(M.migrate, migrate);
  assert.ok(Object.isFrozen(RECIPES));
  assert.deepEqual(RECIPES.map((r) => r.needsLayer), [true, false, false, false]);
  assert.ok(RECIPES.every((r) => r.what.length > 10 && r.file.length > 3));
});

test('every recipe rewrites the line it must and leaves the line it must not', () => {
  for (const r of RECIPES) {
    assert.ok(r.eg.length >= 2 && r.no.length >= 1, r.id);
    for (const line of r.eg) {
      const text = 'import x from "y";\n' + line + '\n';
      const got = rewrite(r, r.file, text, CTX);
      assert.ok(got.count >= 1, `${r.id} should change: ${line}`);
      assert.ok(!got.text.includes(line.trim()), `${r.id} should remove: ${line}`);
      assert.equal(remaining(r, r.file, got.text, CTX), 0, `${r.id}: nothing left after it`);
    }
    for (const line of r.no) {
      const got = rewrite(r, r.file, 'import x from "y";\n' + line + '\n', CTX);
      assert.equal(got.count, 0, `${r.id} should leave alone: ${line}`);
    }
  }
});

test('what each recipe writes', () => {
  const [node, nginx, haproxy, apache] = RECIPES;
  const n = rewrite(node, 'server.mjs', SERVER, CTX);
  assert.equal(n.text, "import tls from 'node:tls';\nimport * as pq from './pq-agility/index.mjs';\nconst s = tls.createServer({ ecdhCurve: pq.tlsGroups() });\n");
  assert.equal(n.count, 1);
  assert.equal(rewrite(node, 'lib/https.mjs', "import https from 'https';\nhttps.createServer({ ecdhCurve: \"P-256\" });\n", { groups: GROUPS, rel: '../pq-agility/index.mjs' }).text, "import https from 'https';\nimport * as pq from '../pq-agility/index.mjs';\nhttps.createServer({ ecdhCurve: pq.tlsGroups() });\n");
  assert.equal(rewrite(nginx, 'nginx.conf', NGINX, CTX).text, 'server {\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n}\n');
  assert.equal(rewrite(haproxy, 'haproxy.cfg', 'global\n  ssl-default-bind-curves P-256:P-384\n  ssl-default-server-curves secp256r1\n', CTX).text, 'global\n  ssl-default-bind-curves X25519MLKEM768:X25519\n  ssl-default-server-curves X25519MLKEM768:X25519\n');
  assert.equal(rewrite(apache, 'httpd-ssl.conf', 'SSLOpenSSLConfCmd Curves prime256v1\n', CTX).text, 'SSLOpenSSLConfCmd Curves X25519MLKEM768:X25519\n');
  assert.equal(rewrite(node, 'a.mjs', 'x({ ecdhCurve: "P-256" }); y({ ecdhCurve: \'secp384r1\' })', CTX).count, 2);
  assert.equal(rewrite(node, 'a.mjs', "x({ ecdhCurve:'auto' })", CTX).text.includes("ecdhCurve:pq.tlsGroups()"), true);
});

test('classical: only the old groups and curves, never a hybrid, never an unknown name', () => {
  for (const v of ['prime256v1', 'P-256', 'P256', 'secp256r1', 'secp384r1', 'P-384', 'prime384v1', 'secp521r1', 'P-521', 'auto', 'X25519', 'X448', 'ffdhe2048', 'P-256:P-384', ' P-256 : X25519 ', 'prime256v1:auto']) assert.equal(classical(v, ':'), true, v);
  for (const v of ['', ' ', 'X25519MLKEM768', 'X25519MLKEM768:X25519', 'P-256:X25519MLKEM768', 'SecP384r1MLKEM1024', 'someGroup', 'P-256:someGroup', 'P-256x']) assert.equal(classical(v, ':'), false, v);
  assert.equal(classical('P-256,P-384', /[:,]/), true);
  assert.equal(classical('P-256:', ':'), true, 'a trailing colon is not a group');
  assert.equal(classical(':P-256: :P-384', ':'), true);
  assert.equal(classical(':', ':'), false, 'no group at all');
  assert.equal(classical('P-256,P-384', ':'), false);
  assert.equal(classical(undefined, ':'), false);
});

test('relTo gives the import path from a file to the layer, at any depth', () => {
  assert.equal(relTo('server.mjs'), './pq-agility/index.mjs');
  assert.equal(relTo('lib/https.mjs'), '../pq-agility/index.mjs');
  assert.equal(relTo('a/b/c.mjs'), '../../pq-agility/index.mjs');
  assert.equal(relTo('a/b/c/d.mjs'), '../../../pq-agility/index.mjs');
});

test('withImport puts the import after the last import, even a multi-line one, and after a hashbang', () => {
  const L = "import * as pq from './pq-agility/index.mjs';";
  assert.equal(withImport("import a from 'a';\nimport b from 'b';\ncode();\n", L), `import a from 'a';\nimport b from 'b';\n${L}\ncode();\n`);
  assert.equal(withImport("import {\n  a,\n  b,\n} from 'x';\ncode();\n", L), `import {\n  a,\n  b,\n} from 'x';\n${L}\ncode();\n`);
  assert.equal(withImport("import 'side';\ncode();\n", L), `import 'side';\n${L}\ncode();\n`);
  assert.equal(withImport('code();\n', L), `${L}\ncode();\n`);
  assert.equal(withImport('#!/usr/bin/env node\ncode();\n', L), `#!/usr/bin/env node\n${L}\ncode();\n`);
  assert.equal(withImport("#!/usr/bin/env node\nimport a from 'a';\ncode();\n", L), `#!/usr/bin/env node\nimport a from 'a';\n${L}\ncode();\n`);
  assert.equal(withImport(`${L}\ncode();\n`, L), `${L}\ncode();\n`);
  assert.equal(withImport('', L), `${L}\n`);
  assert.equal(withImport("const importantThing = 'x';\n", L), `${L}\nconst importantThing = 'x';\n`);
});

test('plan: what would change, in path order, and what only a person can do', () => {
  const files = { 'b/server.mjs': SERVER, 'nginx.conf': NGINX, 'README.md': 'nothing\n', 'pq-agility/index.mjs': "tls({ ecdhCurve: 'prime256v1' })", 'data.bin': 5, 'ca.pem': '-----BEGIN RSA PRIVATE KEY-----\nQUJD\n-----END RSA PRIVATE KEY-----\n' };
  const p = plan(files, GROUPS);
  assert.deepEqual(p.edits.map((e) => [e.path, e.count, e.needsLayer, e.recipes]), [['b/server.mjs', 1, true, ['node-tls-ecdhCurve']], ['nginx.conf', 1, false, ['nginx-ssl_ecdh_curve']]]);
  assert.ok(p.edits[0].text.includes("import * as pq from '../pq-agility/index.mjs';"));
  assert.ok(p.edits[1].text.includes('X25519MLKEM768:X25519'));
  assert.ok(p.findings.some((f) => f.path === 'b/server.mjs' && f.family === 'p256'), 'the finding before the edit');
  assert.ok(p.manual.every((m) => m.path !== 'b/server.mjs' && m.path !== 'nginx.conf'), 'what the edit fixed is not left for a person');
  assert.deepEqual(p.manual.map((m) => [m.path, m.family]), [['ca.pem', 'rsa']]);
  assert.match(p.manual[0].why, /no automatic migration/);
  assert.deepEqual(plan(null, GROUPS).edits, []);
  assert.deepEqual(plan({}, GROUPS).manual, []);
  assert.deepEqual(plan({ 'a.mjs': 'x' }, GROUPS).edits, []);
});

test('plan: a P-256 certificate authority is for a person, with the reason', () => {
  const ca = '-----BEGIN CERTIFICATE-----\n' + 'MIIB'.repeat(10) + '\n-----END CERTIFICATE-----\n';
  const p = plan({ 'server.mjs': SERVER, 'chain.pem': ca }, GROUPS);
  assert.deepEqual(p.edits.map((e) => e.path), ['server.mjs']);
  // a settings line left over in an edited file stays on the manual list
  const left = plan({ 'server.mjs': SERVER + "const k = crypto.createECDH('prime256v1');\n" }, GROUPS);
  assert.equal(left.edits.length, 1);
  assert.equal(left.manual.length, 1);
  assert.equal(left.manual[0].family, 'p256');
  assert.equal(left.manual[0].line, 4);
});

test('describe: the title and body of the pull request, including what was left for a person', () => {
  const d = describe({ edits: [{ path: 'server.mjs', count: 1, recipes: ['node-tls-ecdhCurve'], needsLayer: true }, { path: 'nginx.conf', count: 2, recipes: ['nginx-ssl_ecdh_curve'], needsLayer: false }], manual: [{ path: 'chain.pem', line: 12, family: 'p256-ca-cert', why: 'ask the CA' }], tests: { before: true, after: true } });
  assert.match(d.title, /hybrid post-quantum/);
  assert.match(d.body, /`server.mjs`: 1 setting \(node-tls-ecdhCurve\)/);
  assert.match(d.body, /`nginx.conf`: 2 settings \(nginx-ssl_ecdh_curve\)/);
  assert.match(d.body, /`pq-agility\/suite.json` and `pq-agility\/index.mjs`/);
  assert.match(d.body, /passed before the change \(yes\) and after it \(yes\)/);
  assert.match(d.body, /A human merges this/);
  assert.match(d.body, /older P-256 group will no longer connect|only the old P-256 group/);
  assert.match(d.body, /`chain.pem` line 12 \(p256-ca-cert\): ask the CA/);
  const cfg = describe({ edits: [{ path: 'nginx.conf', count: 1, recipes: ['x'], needsLayer: false }], manual: [], tests: { before: true, after: false } });
  assert.ok(cfg.body.includes('`pq-agility/suite.json`: the layer'));
  assert.ok(!cfg.body.includes('index.mjs'));
  assert.ok(!cfg.body.includes('Left for a person'));
  assert.match(cfg.body, /\(yes\) and after it \(not recorded\)/);
  const many = describe({ edits: [], manual: new Array(25).fill({ path: 'p', line: 1, family: 'rsa', why: 'w' }) });
  assert.equal(many.body.split('\n').filter((l) => l.startsWith('- `p` line')).length, 20);
  assert.match(describe(null).body, /not recorded/);
  assert.match(describe({ edits: 5, manual: 'x' }).title, /hybrid/);
});

// a fake of everything outside the repository, recording what it was asked
function fake(files, o = {}) {
  const calls = [];
  const state = { files: { ...files } };
  let tests = 0, snapshot = null;
  const log = (name, ...a) => { calls.push([name, ...a]); };
  const hands = {
    files: async () => { log('files'); if (o.filesThrows) throw new Error('disk'); return { ...state.files }; },
    layer: async () => { log('layer'); return LAYER; },
    test: async () => { tests++; log('test'); return (o.tests || [{ ok: true }, { ok: true }])[tests - 1] || { ok: true, output: '' }; },
    begin: async (r, b) => { log('begin', b); snapshot = { ...state.files }; },
    write: async (r, p, t) => { log('write', p); if (o.writeThrows) throw new Error('cannot write'); if (!o.ignoreWrites) state.files[p] = t; },
    abandon: async (r, b) => { log('abandon', b); state.files = snapshot ? { ...snapshot } : state.files; if (o.abandonThrows) throw new Error('abandon failed'); },
    commit: async (r, b, m) => { log('commit', b, m); return { head: 'abc123' }; },
    push: async (r, b) => { log('push', b); return o.push === undefined ? { ok: true } : o.push; },
    openPr: async (pr) => { log('openPr', pr.head, pr.base); return { url: 'local://pr/1' }; },
  };
  return { hands, calls, state, names: () => calls.map((c) => c[0]) };
}

test('migrate opens a pull request only after the tests pass before and after, and says so', async () => {
  const f = fake({ 'server.mjs': SERVER, 'nginx.conf': NGINX });
  const r = await migrate('repo', f.hands, {});
  assert.equal(r.status, 'opened');
  assert.deepEqual(f.names(), ['files', 'layer', 'test', 'begin', 'write', 'write', 'write', 'write', 'test', 'files', 'commit', 'push', 'openPr']);
  assert.deepEqual(r.tests, { before: true, after: true });
  assert.equal(r.pr.url, 'local://pr/1');
  assert.equal(r.pr.head, BRANCH);
  assert.equal(r.pr.base, 'main');
  assert.equal(r.pr.commit, 'abc123');
  assert.equal(r.pr.merged, false);
  assert.match(r.pr.title, /hybrid/);
  assert.match(r.pr.body, /A human merges this/);
  assert.deepEqual(r.edits.map((e) => e.path), ['nginx.conf', 'server.mjs']);
  assert.ok(f.state.files['server.mjs'].includes('pq.tlsGroups()'));
  assert.equal(f.state.files['pq-agility/index.mjs'], 'INDEX');
  assert.deepEqual(f.calls.find((c) => c[0] === 'openPr'), ['openPr', BRANCH, 'main']);
  assert.deepEqual(f.calls.find((c) => c[0] === 'begin'), ['begin', BRANCH]);
  assert.equal(Object.keys(f.hands).some((k) => /merge/i.test(k)), false, 'there is no way to merge');
  assert.equal(r.reason, 'tests passed before and after, and the old setting is gone');
});

test('migrate: the base branch is the caller\'s, main when nothing sensible is given', async () => {
  const a = await migrate('r', fake({ 'nginx.conf': NGINX }).hands, { base: 'trunk' });
  assert.equal(a.pr.base, 'trunk');
  for (const opts of [undefined, null, {}, { base: 5 }, 'x']) assert.equal((await migrate('r', fake({ 'nginx.conf': NGINX }).hands, opts)).pr.base, 'main');
});

test('migrate writes only the suite for a config-only change, and the whole layer when code uses it', async () => {
  const cfg = fake({ 'nginx.conf': NGINX });
  await migrate('r', cfg.hands, {});
  assert.deepEqual(cfg.calls.filter((c) => c[0] === 'write').map((c) => c[1]), ['nginx.conf', 'pq-agility/suite.json']);
  const code = fake({ 'server.mjs': SERVER });
  await migrate('r', code.hands, {});
  assert.deepEqual(code.calls.filter((c) => c[0] === 'write').map((c) => c[1]), ['server.mjs', 'pq-agility/index.mjs', 'pq-agility/suite.json']);
});

test('migrate holds a change back when the tests fail after it: nothing committed, pushed or opened', async () => {
  const f = fake({ 'server.mjs': SERVER }, { tests: [{ ok: true }, { ok: false, output: 'line1\nline2\nFAILED the handshake' }] });
  const r = await migrate('repo', f.hands, {});
  assert.equal(r.status, 'held');
  assert.match(r.reason, /fail after the change: nothing was opened/);
  assert.deepEqual(r.tests, { before: true, after: false });
  assert.match(r.output, /FAILED the handshake/);
  assert.equal(r.pr, null);
  for (const never of ['commit', 'push', 'openPr']) assert.ok(!f.names().includes(never), never + ' must not happen');
  assert.ok(f.names().includes('abandon'));
  assert.deepEqual(f.state.files, { 'server.mjs': SERVER }, 'the repository is put back exactly');
});

test('migrate refuses a repository whose tests already fail: nothing is begun', async () => {
  const f = fake({ 'server.mjs': SERVER }, { tests: [{ ok: false, output: 'already red' }] });
  const r = await migrate('repo', f.hands, {});
  assert.equal(r.status, 'refused');
  assert.match(r.reason, /fail before the change/);
  assert.deepEqual(r.tests, { before: false, after: null });
  assert.match(r.output, /already red/);
  for (const never of ['begin', 'write', 'commit', 'push', 'openPr', 'abandon']) assert.ok(!f.names().includes(never), never);
  assert.equal(r.edits.length, 1, 'what would have changed is still said');
});

test('migrate does nothing when no recipe applies, and does not even run the tests', async () => {
  const f = fake({ 'a.txt': 'hello' });
  const r = await migrate('repo', f.hands, {});
  assert.equal(r.status, 'nothing');
  assert.deepEqual(f.names(), ['files', 'layer']);
  assert.deepEqual(r.edits, []);
  assert.deepEqual(r.tests, { before: null, after: null });
  assert.equal(r.pr, null);
});

test('migrate holds a change back when the old setting is still there after it', async () => {
  const f = fake({ 'server.mjs': SERVER }, { ignoreWrites: true });
  const r = await migrate('repo', f.hands, {});
  assert.equal(r.status, 'held');
  assert.match(r.reason, /still there in 1 place: nothing was opened/);
  for (const never of ['commit', 'push', 'openPr']) assert.ok(!f.names().includes(never), never);
  assert.ok(f.names().includes('abandon'));
  const two = fake({ 'server.mjs': SERVER + SERVER.split('\n')[1] + '\n' }, { ignoreWrites: true });
  assert.match((await migrate('r', two.hands, {})).reason, /still there in 2 places/);
});

test('migrate holds a change back when the branch cannot be pushed', async () => {
  for (const push of [{ ok: false }, undefined === 1 ? null : null, { ok: 'yes' }, {}]) {
    const f = fake({ 'nginx.conf': NGINX }, { push });
    const r = await migrate('repo', f.hands, {});
    assert.equal(r.status, 'held');
    assert.match(r.reason, /could not be pushed/);
    assert.ok(!f.names().includes('openPr'));
    assert.ok(f.names().includes('abandon'));
  }
});

test('migrate never throws: an error is a held change, and the branch is dropped only if one was begun', async () => {
  const a = fake({ 'server.mjs': SERVER }, { writeThrows: true });
  const ra = await migrate('r', a.hands, {});
  assert.equal(ra.status, 'held');
  assert.match(ra.reason, /stopped by an error, nothing was opened: cannot write/);
  assert.ok(a.names().includes('abandon'));
  const b = fake({ 'server.mjs': SERVER }, { filesThrows: true });
  const rb = await migrate('r', b.hands, {});
  assert.equal(rb.status, 'held');
  assert.match(rb.reason, /disk/);
  assert.ok(!b.names().includes('abandon'), 'nothing was begun, so nothing to drop');
  const c = fake({ 'server.mjs': SERVER }, { writeThrows: true, abandonThrows: true });
  const rc = await migrate('r', c.hands, {});
  assert.match(rc.reason, /cannot write/, 'the first error is the one reported');
  assert.equal(rc.pr, null);
  const d = await migrate('r', { files: async () => { throw 'plain text'; } }, {});
  assert.match(d.reason, /plain text/);
});

test('migrate says what was left for a person, even when it opens the pull request', async () => {
  const f = fake({ 'server.mjs': SERVER, 'k.pem': '-----BEGIN RSA PRIVATE KEY-----\nQUJD\n-----END RSA PRIVATE KEY-----\n' });
  const r = await migrate('r', f.hands, {});
  assert.equal(r.status, 'opened');
  assert.deepEqual(r.manual.map((m) => m.path), ['k.pem']);
  assert.match(r.pr.body, /Left for a person/);
  assert.match(r.pr.body, /`k.pem` line 1 \(rsa\)/);
});

test('only a module is rewritten: a CommonJS file, or a text file that happens to say import, is left for a person', () => {
  const cjs = { 'a.js': "const tls = require('tls');\ntls.createServer({ ecdhCurve: 'prime256v1' });\n" };
  assert.deepEqual(plan(cjs, GROUPS).edits, []);
  assert.equal(plan(cjs, GROUPS).manual.length, 1);
  assert.equal(plan({ 'a.js': "import tls from 'tls';\ntls.createServer({ ecdhCurve: 'P-256' });\n" }, GROUPS).edits.length, 1);
  assert.equal(plan({ 'a.ts': "import tls from 'tls';\ntls.createServer({ ecdhCurve: 'P-256' });\n" }, GROUPS).edits.length, 1);
  assert.equal(plan({ 'a.mjs': "tls.createServer({ ecdhCurve: 'P-256' });\n" }, GROUPS).edits.length, 1);
  assert.equal(plan({ 'a.mts': "tls.createServer({ ecdhCurve: 'P-256' });\n" }, GROUPS).edits.length, 1);
  assert.equal(plan({ 'notes.txt': "import tls from 'tls';\n{ ecdhCurve: 'P-256' }\n" }, GROUPS).edits.length, 0);
  assert.equal(plan({ 'a.py': "import ssl\nx = { ecdhCurve: 'P-256' }\n" }, GROUPS).edits.length, 0);
  assert.equal(plan({ 'a.js': "  import tls from 'tls';\nx({ ecdhCurve: 'P-256' })\n" }, GROUPS).edits.length, 1, 'an indented import line still counts');
});
