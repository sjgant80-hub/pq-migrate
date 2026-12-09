// run.mjs — make one sealed run and write data/run-<part>.json.
//   node scripts/run.mjs p1|v1       only when the seal holds and the commit that holds it is on GitHub
//   node scripts/run.mjs m1          also only with data/m1-grant.json: Simon's own words and the repositories he names, for this seal
//   node scripts/run.mjs <part> --check   CI: make it again and compare with the committed file, byte for byte (p1, v1)
//   node scripts/run.mjs m1-rehearsal     the M1 engine on made-up repositories in a temp folder; not a claim's run, and needs no seal
// The seed is fixed in src/run.mjs (SEEDS), a sealed file, and its hash was committed before the corpus was scanned.
import { writeFileSync, existsSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { readFileSync as read } from 'node:fs';
import { SEEDS, runP1, runV1, runM1Rehearsal } from '../src/run.mjs';
import { fixtures, verifySet } from '../src/synth.mjs';
import { migrate } from '../src/migrate-pr.mjs';
import { verify } from '../src/migrate-verify.mjs';
import { rehearsalHands, githubHands, verifyHands, makeRepo, tree, tempParent, cleanup } from '../src/hands.mjs';
import { sha, treeHash, labelsHash, genHash } from './blind-commit.mjs';
import { broken, sealHash } from './seal.mjs';

const part = process.argv[2], check = process.argv.includes('--check');
const stop = (why) => { console.error(`not run: ${why}`); process.exit(1); };
const PARTS = ['p1', 'v1', 'm1', 'm1-rehearsal'];
if (!PARTS.includes(part)) stop('usage: node scripts/run.mjs p1|v1|m1|m1-rehearsal [--check]');
const OUT = part === 'm1-rehearsal' ? 'data/rehearsal-m1.json' : `data/run-${part}.json`;

const layerFiles = () => ({ 'pq-agility/index.mjs': read('layer/index.mjs', 'utf8'), 'pq-agility/suite.json': read('layer/suite.json', 'utf8') });

async function p1() {
  const committed = JSON.parse(read('data/blind-commit.json', 'utf8'));
  const dir = resolve('blind/gen');
  if (!existsSync(join(dir, 'gen.mjs'))) stop('the blind generator is not in blind/gen: put the generator there, as committed by hash');
  const refuse = (what) => stop(`${what} does not match what was committed before the scan (data/blind-commit.json): refusing to scan`);
  if (genHash(dir) !== committed.generatorSha256) refuse('the generator');
  if (sha(String(SEEDS.blind)) !== committed.seedSha256) refuse('the seed');
  const { generate } = await import(pathToFileURL(join(dir, 'gen.mjs')).href);
  const corpus = generate(SEEDS.blind);
  if (treeHash(corpus.files) !== committed.treeSha256) refuse('the corpus tree');
  if (labelsHash(corpus) !== committed.labelsSha256) refuse('the corpus labels');
  return runP1(corpus, true);
}

async function v1() {
  const set = verifySet(layerFiles());
  const parent = tempParent();
  try {
    const hands = verifyHands();
    const one = async (x) => { const { dir } = makeRepo(parent, x.id, x.files); const v = await verify(dir, hands); return { id: x.id, catches: x.catches, verified: v.verified, failed: v.failed, checks: v.checks }; };
    const out = { correct: [], wrong: [], original: [] };
    for (const k of Object.keys(out)) for (const x of set[k]) out[k].push(await one(x));
    return runV1(out);
  } finally { cleanup(parent); }
}

async function m1Rehearsal() {
  const parent = tempParent();
  try {
    const hands = rehearsalHands({ parent });
    const results = [];
    for (const f of fixtures()) {
      const { dir } = makeRepo(parent, f.id, f.files);
      const before = tree(dir);
      const outcome = await migrate(dir, hands, {});
      results.push({ id: f.id, expect: f.expect, outcome, treeSame: tree(dir) === before });
    }
    return runM1Rehearsal(results);
  } finally { cleanup(parent); }
}

// ⚑ the real run: Simon's words, his seal, his repositories. NOT run by Kar.
async function m1() {
  const seal = sealHash();
  const grant = existsSync('data/m1-grant.json') ? JSON.parse(read('data/m1-grant.json', 'utf8')) : null;
  if (!grant || typeof grant.words !== 'string' || grant.words.trim().length === 0 || grant.seal !== seal || !Array.isArray(grant.repos) || grant.repos.length === 0) stop('M1 waits for Simon\'s seal: data/m1-grant.json must hold his own words, the repositories he names, and this seal\'s hash');
  const opened = [], held = [];
  for (const r of grant.repos) {
    const before = tree(r.dir);
    const outcome = await migrate(r.dir, githubHands({ repo: r.repo }), { base: grant.base || 'main' });
    if (outcome.status === 'opened') opened.push({ repo: r.repo, status: outcome.status, testsBefore: outcome.tests.before, testsAfter: outcome.tests.after, swapped: true, merged: outcome.pr.merged, url: outcome.pr.url });
    else held.push({ repo: r.repo, status: outcome.status, reason: outcome.reason, pr: outcome.pr, treeRestored: tree(r.dir) === before });
  }
  return { part: 'm1', opened, held };
}

if (part !== 'm1-rehearsal') {
  const changed = broken();
  if (changed === null) stop('there is no seal yet');
  if (changed.length) stop(`changed after the seal: ${changed.join(', ')}`);
}
let sealCommit = null;
if (part === 'm1-rehearsal') sealCommit = null;
else if (check) sealCommit = JSON.parse(read(OUT, 'utf8')).sealCommit;
else {
  const git = (...a) => execFileSync('git', a, { encoding: 'utf8' }).trim();
  sealCommit = git('log', '-1', '--format=%H', '--', 'SEAL.json');
  if (!sealCommit) stop('the seal is not committed');
  git('fetch', '--quiet', 'origin');
  try { git('merge-base', '--is-ancestor', sealCommit, 'origin/main'); } catch { stop(`the seal commit ${sealCommit.slice(0, 7)} is not on GitHub yet: push it first`); }
}
const body = await { p1, v1, m1, 'm1-rehearsal': m1Rehearsal }[part]();
const run = part === 'm1-rehearsal' ? body : { ...body, seal: sealHash(), sealCommit };
const text = JSON.stringify(run, null, 1) + '\n';
if (check) {
  const same = existsSync(OUT) && read(OUT, 'utf8') === text;
  console.log(same ? `${part}'s run made again: byte for byte the committed ${OUT}` : `${part}'s run made again DIFFERS from ${OUT}`);
  process.exit(same ? 0 : 1);
}
writeFileSync(OUT, text);
console.log(`${OUT} written${sealCommit ? ` · seal ${sealHash().slice(0, 12)} · sealed at commit ${sealCommit.slice(0, 7)}` : ''}`);
