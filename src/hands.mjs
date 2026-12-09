// hands.mjs — the only place that touches the disk, git, the test runner and a child process. The kernels
// (migrate-pr, migrate-verify) decide; these do. Two sets:
//   rehearsalHands({ parent })   M1 on made-up repositories in a temp folder: the "remote" is a bare repository on the same
//                                disk and the "pull request" is a JSON file beside it. Nothing leaves the machine.
//   githubHands({ repo })        what a real run uses: the same steps against a real remote, with `gh pr create`.
//                                NOT used by any test or run in this repository: M1's real run waits for Simon's seal.
//   verifyHands()                V1: read the files, measure in a child process, run the repository's own tests.
import { readdirSync, readFileSync, writeFileSync, mkdirSync, mkdtempSync, rmSync, existsSync, statSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join, dirname, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { tlsGroups, suite } from '../layer/index.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const ID = ['-c', 'user.name=pq-migrate', '-c', 'user.email=pq-migrate@users.noreply.github.com', '-c', 'commit.gpgsign=false'];
const SKIP = new Set(['.git', 'node_modules']);

/** listFiles(dir) → { 'a/b.txt': text } for every text file under dir, skipping .git and node_modules */
export function listFiles(dir) {
  const out = {};
  const go = (d, rel) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      if (SKIP.has(e.name)) continue;
      const p = join(d, e.name), r = rel === '' ? e.name : rel + '/' + e.name;
      if (e.isDirectory()) go(p, r);
      else if (e.isFile() && statSync(p).size < 1000000) { const b = readFileSync(p); if (!b.includes(0)) out[r] = b.toString('utf8'); }
    }
  };
  go(dir, '');
  return out;
}
/** materialise(dir, files) → writes { path: text } under dir */
export function materialise(dir, files) {
  for (const [p, t] of Object.entries(files)) { const f = join(dir, p); mkdirSync(dirname(f), { recursive: true }); writeFileSync(f, t); }
}
export function git(dir, ...args) {
  const r = spawnSync('git', [...ID, ...args], { cwd: dir, encoding: 'utf8' });
  return { ok: r.status === 0, out: (r.stdout || '').trim(), err: (r.stderr || '').trim() };
}
/** runTests(dir) → { ok, output }: the repository's own tests, exactly as `node --test` runs them */
export function runTests(dir) {
  // a test run inside a test run must not think it is the child of the outer one: that hides its failures
  const env = { ...process.env, NODE_OPTIONS: '' };
  delete env.NODE_TEST_CONTEXT;
  const r = spawnSync(process.execPath, ['--test', '--test-timeout=30000'], { cwd: dir, encoding: 'utf8', timeout: 90000, env });
  return { ok: r.status === 0, output: (r.stdout || '') + (r.stderr || '') };
}
/** makeRepo(parent, name, files) → a git repository on branch main with the files committed, and a bare "remote" beside it */
export function makeRepo(parent, name, files) {
  const dir = join(parent, name), remote = join(parent, name + '.git');
  mkdirSync(dir, { recursive: true });
  materialise(dir, files);
  git(dir, 'init', '-q', '-b', 'main');
  git(dir, 'config', 'core.autocrlf', 'false');
  git(dir, 'add', '-A');
  git(dir, 'commit', '-q', '-m', 'the repository as it was');
  mkdirSync(remote, { recursive: true });
  git(remote, 'init', '-q', '--bare');
  git(dir, 'remote', 'add', 'origin', remote);
  return { dir, remote };
}
/** tree(dir) → a hash of every file under dir (not .git): "the working tree is exactly as it was" */
export function tree(dir) {
  const f = listFiles(dir);
  return Object.keys(f).sort().map((p) => p + '\0' + f[p].length + '\0' + f[p]).join('\n');
}
const layerSource = () => {
  const files = { 'pq-agility/index.mjs': readFileSync(join(here, '..', 'layer', 'index.mjs'), 'utf8'), 'pq-agility/suite.json': readFileSync(join(here, '..', 'layer', 'suite.json'), 'utf8') };
  return { files, groups: tlsGroups(suite) };
};

const repoSteps = (open) => ({
  files: (repo) => listFiles(repo),
  layer: () => layerSource(),
  test: (repo) => runTests(repo),
  begin: (repo, branch) => { const r = git(repo, 'checkout', '-q', '-b', branch); if (!r.ok) throw new Error('could not start the branch: ' + r.err); },
  write: (repo, path, text) => { const f = join(repo, path); mkdirSync(dirname(f), { recursive: true }); writeFileSync(f, text); },
  // put the working tree back exactly as the base branch has it, and drop the branch
  abandon: (repo, branch) => { git(repo, 'checkout', '-q', '-f', 'main'); git(repo, 'clean', '-fdq'); git(repo, 'branch', '-q', '-D', branch); },
  commit: (repo, _branch, message) => { git(repo, 'add', '-A'); const c = git(repo, 'commit', '-q', '-m', message); if (!c.ok) throw new Error('nothing to commit: ' + c.err); return { head: git(repo, 'rev-parse', 'HEAD').out }; },
  push: (repo, branch) => ({ ok: git(repo, 'push', '-q', 'origin', branch).ok }),
  openPr: open,
});

/** rehearsalHands({ parent }) → hands for migrate(): the pull request is a JSON file in `parent`, nothing goes anywhere */
export function rehearsalHands({ parent }) {
  let n = 0;
  return repoSteps(async (pr) => { n++; const f = join(parent, `pr-${n}.json`); writeFileSync(f, JSON.stringify({ ...pr, rehearsal: true }, null, 1) + '\n'); return { url: 'local://' + f.replace(/\\/g, '/') }; });
}
/** githubHands({ repo }) → the same steps against a real remote; opens a real pull request. NEVER called by a test or a run here. */
export function githubHands({ repo }) {
  return repoSteps(async (pr) => {
    const r = spawnSync('gh', ['pr', 'create', '--repo', repo, '--head', pr.head, '--base', pr.base, '--title', pr.title, '--body', pr.body], { encoding: 'utf8' });
    if (r.status !== 0) throw new Error('gh pr create failed: ' + (r.stderr || '').slice(0, 200));
    return { url: r.stdout.trim() };
  });
}
/** verifyHands() → hands for verify(): files, the child-process probe, the repository's tests */
export function verifyHands() {
  return {
    files: (repo) => listFiles(repo),
    probe: (repo) => {
      const r = spawnSync(process.execPath, [join(here, 'probe-run.mjs'), resolve(repo)], { encoding: 'utf8', timeout: 60000 });
      const line = (r.stdout || '').trim().split('\n').pop();
      try { return JSON.parse(line); } catch { throw new Error('the probe gave no answer: ' + (r.stderr || '').slice(0, 200)); }
    },
    test: (repo) => runTests(repo),
  };
}
export const tempParent = () => mkdtempSync(join(tmpdir(), 'pqm-'));
export const cleanup = (dir) => { if (existsSync(dir)) rmSync(dir, { recursive: true, force: true }); };

export default Object.freeze({ listFiles, materialise, git, runTests, makeRepo, tree, rehearsalHands, githubHands, verifyHands, tempParent, cleanup });
