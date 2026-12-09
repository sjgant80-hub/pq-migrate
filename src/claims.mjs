// claims.mjs — this build's claims, each a verdict worked out from a recorded run and nothing else. A claim with no run
// behind it is PENDING (pass: null): never passed, never failed, by default. The bars here are the bars in CLAIMS.md,
// written and sealed BEFORE the runs; no bar is moved after a run, and a claim that fails stays on the page, failed.
//
//   CLAIMS                the claims, each with its bar in words and the test that rules on its part of a run
//   verdicts(run)         → [{ id, name, bar, pass, result }]; run = { p1, m1, v1 }, each the record src/run.mjs makes
//   receipts(run)         → the page's receipts: [{ was, now, label }], one for each claim whose run is on file
// Pure and total: garbage in gives pending or failed, never a throw.
const get = (o, k) => { try { return o[k]; } catch { return undefined; } };
const count = (v) => (Number.isInteger(v) ? Math.max(v, 0) : 0);
const list = (x) => (Array.isArray(x) ? x : []);
const pct = (a, b) => (b > 0 ? Math.round((1000 * a) / b) / 10 : 0);

export const RECALL_FLOOR = 0.85, CORRECT = 3, WRONG = 4, ORIGINAL = 1;

const side = (r) => ({ found: count(get(r, 'found')), where: count(get(r, 'locationOnly')), fp: count(get(r, 'falsePositives')), wrong: count(get(r, 'wrongVerdict')) });
const p1 = (run) => {
  const total = count(get(get(run, 'corpus'), 'expected')), decoys = count(get(get(run, 'corpus'), 'decoys'));
  const a = side(get(run, 'certScan')), b = side(get(run, 'audit'));
  const committed = get(run, 'committedOk') === true;
  const pass = committed && a.found >= Math.ceil(RECALL_FLOOR * total) && a.found > b.found && a.found <= total && a.wrong === 0 && a.fp === 0;
  return { pass, result: `${a.found} of ${total} planted uses found by cert-scan (${pct(a.found, total)}%), against ${b.found} of ${total} (${pct(b.found, total)}%) by the audit as it stands; ${a.wrong} certificates given the wrong verdict; ${a.fp} of ${decoys} safe lines flagged by cert-scan (${b.fp} by the audit)` };
};
const v1 = (run) => {
  const good = list(get(run, 'correct')), bad = list(get(run, 'wrong')), orig = list(get(run, 'original'));
  const verified = good.filter((x) => get(x, 'verified') === true).length;
  const caught = bad.filter((x) => get(x, 'verified') === false && list(get(x, 'failed')).includes(get(x, 'catches'))).length;
  const slipped = bad.filter((x) => get(x, 'verified') !== false).length;
  const old = orig.filter((x) => get(x, 'verified') === false).length;
  const pass = good.length === CORRECT && verified === CORRECT && bad.length === WRONG && caught === WRONG && slipped === 0 && orig.length === ORIGINAL && old === ORIGINAL;
  return { pass, result: `${verified} of ${good.length} correct migrations verified; ${caught} of ${bad.length} subtly wrong ones caught by the check named in advance (${slipped} slipped through); ${old} of ${orig.length} unmigrated repositories failed` };
};
const m1 = (run) => {
  const opened = list(get(run, 'opened')), held = list(get(run, 'held'));
  const good = opened.filter((x) => get(x, 'status') === 'opened' && get(x, 'testsBefore') === true && get(x, 'testsAfter') === true && get(x, 'swapped') === true && get(x, 'merged') === false && typeof get(x, 'url') === 'string').length;
  const kept = held.filter((x) => get(x, 'status') === 'held' && get(x, 'pr') === null && get(x, 'treeRestored') === true).length;
  const pass = opened.length >= 1 && good === opened.length && held.length >= 1 && kept === held.length;
  return { pass, result: `${good} of ${opened.length} pull requests opened with the tests green before and after and the old setting gone, none merged by the tool; ${kept} of ${held.length} breaking migrations held back and never opened` };
};

export const CLAIMS = [
  { id: 'P1', part: 'p1', name: 'It finds the locks, P-256 certificate chains among them, better than the audit does', test: p1,
    bar: `on a blind corpus whose hashes were committed before any scan: cert-scan finds at least ${RECALL_FLOOR * 100}% of the planted P-256 certificate chains and RSA and elliptic-curve uses, and more of them than the audit as it stands; every certificate it finds gets the right deadline verdict (a CA with a P-256 key, or not). Control: not one line of GREEN primitives (SHA-256, AES-256 and the rest) is flagged` },
  { id: 'M1', part: 'm1', name: 'It opens a tested migration pull request, and holds back one that breaks the tests', test: m1, waits: 'sealed and pushed; the run on real repositories waits for Simon\'s seal',
    bar: 'on the repositories Simon names: each pull request opened builds, passes the repository\'s own tests before and after, and has swapped the primitive; none is merged by the tool. Control: a migration that breaks the repository\'s tests is held back and never opened, and the working tree is put back exactly' },
  { id: 'V1', part: 'v1', name: 'It tells a correct migration from a subtly wrong one', test: v1,
    bar: `${CORRECT} correct migrations verify: a hybrid handshake succeeds, the tests still pass, no silent fallback. ${WRONG} subtly wrong ones (still fall back to P-256, leave the post-quantum half out of the key, or go on with one primitive when the other fails) are each caught by the check named before the run. Control: the unmigrated repository fails` },
];

export function verdicts(run) {
  return CLAIMS.map((c) => {
    const part = get(run, c.part);
    if (part === null || typeof part !== 'object') return { id: c.id, name: c.name, bar: c.bar, pass: null, result: c.waits ?? 'the run has not been made' };
    let r;
    try { r = c.test(part); } catch { r = { pass: false, result: 'the record cannot be read' }; }
    return { id: c.id, name: c.name, bar: c.bar, pass: r.pass === true, result: r.result };
  });
}

export function receipts(run) {
  const out = [], p = get(run, 'p1'), v = get(run, 'v1');
  if (p !== null && typeof p === 'object') {
    const total = count(get(get(p, 'corpus'), 'expected'));
    out.push({ was: `${count(get(get(p, 'audit'), 'found'))} of ${total}`, now: `${count(get(get(p, 'certScan'), 'found'))} of ${total}`, label: 'planted uses found on the blind corpus: the audit as it stands, then cert-scan' });
  }
  if (v !== null && typeof v === 'object') {
    const bad = list(get(v, 'wrong'));
    out.push({ was: `${bad.length} wrong`, now: `${bad.filter((x) => get(x, 'verified') === false).length} caught`, label: 'subtly wrong migrations, then those the verifier refused' });
  }
  return out;
}

export default { RECALL_FLOOR, CORRECT, WRONG, ORIGINAL, CLAIMS, verdicts, receipts };
