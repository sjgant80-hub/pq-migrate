// The engine end to end on made-up repositories in a temp folder: real files, real git, real test runs, real handshakes.
// Nothing leaves the machine: the "remote" is a bare repository beside the repository, the "pull request" is a JSON file.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { fixtures, verifySet } from '../src/synth.mjs';
import { migrate } from '../src/migrate-pr.mjs';
import { verify } from '../src/migrate-verify.mjs';
import { rehearsalHands, verifyHands, makeRepo, tree, listFiles, tempParent, cleanup, git } from '../src/hands.mjs';

const LAYER = { 'pq-agility/index.mjs': readFileSync(new URL('../layer/index.mjs', import.meta.url), 'utf8'), 'pq-agility/suite.json': readFileSync(new URL('../layer/suite.json', import.meta.url), 'utf8') };

test('M1 on the made-up repositories: each opens, is held, is refused or does nothing, as its reason says', { timeout: 240000 }, async () => {
  const parent = tempParent();
  try {
    const hands = rehearsalHands({ parent });
    for (const f of fixtures()) {
      const { dir, remote } = makeRepo(parent, f.id, f.files);
      const before = tree(dir);
      const out = await migrate(dir, hands, {});
      assert.equal(out.status, f.expect, `${f.id}: ${out.reason}`);
      if (f.expect === 'opened') {
        assert.equal(out.tests.before, true);
        assert.equal(out.tests.after, true);
        assert.equal(out.pr.merged, false);
        assert.ok(existsSync(out.pr.url.replace('local://', '')), 'the pull request is a file in the temp folder');
        assert.equal(git(dir, 'rev-parse', '--abbrev-ref', 'HEAD').out, out.pr.head, 'the branch is checked out');
        assert.ok(git(remote, 'branch').out.includes(out.pr.head), 'the branch reached the bare remote');
        assert.equal(git(dir, 'rev-parse', 'main').out, git(dir, 'merge-base', 'main', out.pr.head).out, 'main is untouched');
        const after = listFiles(dir);
        assert.ok(after['pq-agility/suite.json']);
        assert.ok(!/prime256v1|P-256/.test(Object.entries(after).filter(([p]) => out.edits.some((e) => e.path === p)).map(([, t]) => t).join('\n')), 'the old setting is gone from every file changed');
      } else {
        assert.equal(out.pr, null, f.id);
        assert.equal(tree(dir), before, `${f.id}: the working tree is exactly as it was`);
        assert.equal(git(dir, 'rev-parse', '--abbrev-ref', 'HEAD').out, 'main');
        assert.equal(git(remote, 'branch').out, '', 'nothing was pushed');
      }
    }
  } finally { cleanup(parent); }
});

test('V1 on the repositories migrated rightly and wrongly: the right ones verify, each wrong one is caught by the check named', { timeout: 240000 }, async () => {
  const parent = tempParent();
  try {
    const set = verifySet(LAYER), hands = verifyHands();
    for (const x of set.correct) {
      const { dir } = makeRepo(parent, x.id, x.files);
      const v = await verify(dir, hands);
      assert.deepEqual(v.failed, [], x.id);
      assert.equal(v.verified, true, x.id);
      for (const need of x.needs) assert.ok(v.covered.includes(need), `${x.id} measured ${need}`);
    }
    for (const x of set.wrong) {
      const { dir } = makeRepo(parent, x.id, x.files);
      const v = await verify(dir, hands);
      assert.equal(v.verified, false, x.id);
      assert.ok(v.failed.includes(x.catches), `${x.id} should fail ${x.catches}, failed ${v.failed.join(',')}`);
    }
    for (const x of set.original) {
      const { dir } = makeRepo(parent, x.id, x.files);
      const v = await verify(dir, hands);
      assert.equal(v.verified, false, x.id);
      assert.ok(v.failed.length >= 2);
    }
  } finally { cleanup(parent); }
});

test('the hidden-name wrong migration is caught by the handshake and NOT by the text search', async () => {
  const parent = tempParent();
  try {
    const x = verifySet(LAYER).wrong.find((w) => w.id === 'groups-keep-p256-hidden');
    const { dir } = makeRepo(parent, x.id, x.files);
    const v = await verify(dir, verifyHands());
    assert.deepEqual(v.failed, ['tls-no-fallback']);
    assert.equal(v.checks.find((c) => c.id === 'no-old-primitive').ok, true);
  } finally { cleanup(parent); }
});
