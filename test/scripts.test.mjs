import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync, unlinkSync } from 'node:fs';

const run = (...a) => spawnSync(process.execPath, a, { encoding: 'utf8' });

test('M1 will not run without Simon\'s grant, and says so', () => {
  assert.equal(existsSync('data/m1-grant.json'), false, 'no grant is committed: the real run waits for Simon');
  const r = run('scripts/run.mjs', 'm1');
  assert.equal(r.status, 1);
  assert.match(r.stderr, /not run: (?:M1 waits for Simon's seal|there is no seal yet)/);
});

test('the grant script refuses an empty grant and a missing repository', () => {
  assert.equal(run('scripts/grant-m1.mjs').status, 1);
  assert.equal(run('scripts/grant-m1.mjs', '').status, 1);
  assert.equal(run('scripts/grant-m1.mjs', 'my words').status, 1);
  assert.equal(run('scripts/grant-m1.mjs', 'my words', 'not-a-repo-name').status, 1);
  assert.equal(existsSync('data/m1-grant.json'), false);
});

test('a grant written for another seal is refused', () => {
  if (!existsSync('SEAL.json')) return;
  writeFileSync('data/m1-grant.json', JSON.stringify({ words: 'x', seal: 'not this seal', repos: [{ repo: 'a/b', dir: '.', control: false }] }));
  try {
    const r = run('scripts/run.mjs', 'm1');
    assert.equal(r.status, 1);
    assert.match(r.stderr, /M1 waits for Simon's seal/);
  } finally { unlinkSync('data/m1-grant.json'); }
});

test('the run script knows its parts and refuses anything else', () => {
  const r = run('scripts/run.mjs', 'e1');
  assert.equal(r.status, 1);
  assert.match(r.stderr, /usage: node scripts\/run.mjs p1\|v1\|m1\|m1-rehearsal/);
});

test('the seal check passes on a clean tree or says there is no seal yet', () => {
  const r = run('scripts/seal.mjs', '--check');
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /no seal yet|every sealed file has the bytes it froze/);
});
