import { test } from 'node:test';
import assert from 'node:assert/strict';
import C, { CLAIMS, RECALL_FLOOR, CORRECT, WRONG, ORIGINAL, verdicts, receipts } from '../src/claims.mjs';

const p1 = (o = {}) => ({
  committedOk: true,
  corpus: { files: 170, expected: 138, decoys: 87 },
  certScan: { found: 130, locationOnly: 131, falsePositives: 0, wrongVerdict: 0 },
  audit: { found: 100, locationOnly: 125, falsePositives: 3, wrongVerdict: 0 },
  ...o,
});
const v1 = (o = {}) => ({
  correct: [{ id: 'a', verified: true }, { id: 'b', verified: true }, { id: 'c', verified: true }],
  wrong: [1, 2, 3, 4].map((n) => ({ id: 'w' + n, catches: 'tls-no-fallback', verified: false, failed: ['x', 'tls-no-fallback'] })),
  original: [{ id: 'o', verified: false }],
  ...o,
});
const m1 = (o = {}) => ({
  opened: [{ status: 'opened', testsBefore: true, testsAfter: true, swapped: true, merged: false, url: 'https://x/pull/1' }],
  held: [{ status: 'held', pr: null, treeRestored: true }],
  ...o,
});
const verdict = (id, run) => verdicts(run).find((v) => v.id === id);

test('the claims are the spec\'s three, with the spec\'s controls', () => {
  assert.deepEqual(CLAIMS.map((c) => c.id), ['P1', 'M1', 'V1']);
  assert.deepEqual(CLAIMS.map((c) => c.part), ['p1', 'm1', 'v1']);
  assert.match(CLAIMS[0].bar, /Control: not one line of GREEN primitives \(SHA-256, AES-256/);
  assert.match(CLAIMS[1].bar, /Control: a migration that breaks the repository's tests is held back and never opened/);
  assert.match(CLAIMS[2].bar, /Control: the unmigrated repository fails/);
  assert.match(CLAIMS[0].bar, /85%/);
  assert.equal(RECALL_FLOOR, 0.85);
  assert.deepEqual([CORRECT, WRONG, ORIGINAL], [3, 4, 1]);
  assert.match(CLAIMS[1].waits, /waits for Simon's seal/);
  assert.equal(CLAIMS[0].waits, undefined);
  assert.equal(C.verdicts, verdicts);
});

test('with no run on file every claim is pending, and M1 says what it waits for', () => {
  const v = verdicts({});
  assert.deepEqual(v.map((x) => x.pass), [null, null, null]);
  assert.equal(v[0].result, 'the run has not been made');
  assert.match(v[1].result, /waits for Simon's seal/);
  assert.deepEqual(verdicts(null).map((x) => x.pass), [null, null, null]);
  assert.deepEqual(verdicts({ p1: 5, v1: 'x', m1: null }).map((x) => x.pass), [null, null, null]);
  assert.deepEqual(receipts({}), []);
  assert.deepEqual(receipts(null), []);
});

test('P1 passes only when every part of its bar holds', () => {
  assert.equal(verdict('P1', { p1: p1() }).pass, true);
  assert.match(verdict('P1', { p1: p1() }).result, /130 of 138 planted uses found by cert-scan \(94.2%\), against 100 of 138 \(72.5%\) by the audit as it stands; 0 certificates given the wrong verdict; 0 of 87 safe lines flagged by cert-scan \(3 by the audit\)/);
  const cs = (o) => p1({ certScan: { found: 130, falsePositives: 0, wrongVerdict: 0, ...o } });
  assert.equal(verdict('P1', { p1: cs({ found: 118 }) }).pass, true, '118 of 138 is 85.5%: the floor');
  assert.equal(verdict('P1', { p1: cs({ found: 117 }) }).pass, false, '117 of 138 is 84.8%');
  assert.equal(verdict('P1', { p1: cs({ found: 138 }) }).pass, true);
  assert.equal(verdict('P1', { p1: cs({ found: 139 }) }).pass, false, 'more found than planted is not a result');
  assert.equal(verdict('P1', { p1: cs({ wrongVerdict: 1 }) }).pass, false);
  assert.equal(verdict('P1', { p1: cs({ falsePositives: 1 }) }).pass, false);
  assert.equal(verdict('P1', { p1: p1({ committedOk: false }) }).pass, false);
  assert.equal(verdict('P1', { p1: p1({ committedOk: 'yes' }) }).pass, false);
  const au = (found) => p1({ audit: { found, falsePositives: 0 } });
  assert.equal(verdict('P1', { p1: au(129) }).pass, true, 'one ahead of the audit is ahead');
  assert.equal(verdict('P1', { p1: au(130) }).pass, false, 'level with the audit is not above it');
  assert.equal(verdict('P1', { p1: au(131) }).pass, false);
  assert.equal(verdict('P1', { p1: p1({ corpus: { expected: 0, decoys: 0 } }) }).pass, false);
  assert.match(verdict('P1', { p1: p1({ corpus: { expected: 0, decoys: 0 }, certScan: { found: 0 }, audit: { found: 0 } }) }).result, /0 of 0 planted uses found by cert-scan \(0%\), against 0 of 0 \(0%\) by the audit/);
  assert.equal(verdict('P1', { p1: p1({ corpus: { expected: 0, decoys: 0 }, certScan: { found: 0 }, audit: { found: 0 } }) }).pass, false, 'nothing found of nothing planted is not above the audit');
  assert.match(verdict('P1', { p1: p1({ certScan: { found: -5 } }) }).result, /0 of 138 planted uses found by cert-scan \(0%\)/);
  assert.equal(verdict('P1', { p1: {} }).pass, false);
  assert.equal(verdict('P1', { p1: { certScan: 5 } }).pass, false);
  assert.equal(verdict('P1', { p1: p1({ certScan: { found: -3 } }) }).pass, false);
  assert.equal(verdict('P1', { p1: p1({ certScan: { found: 130.5, falsePositives: 0, wrongVerdict: 0 } }) }).pass, false);
});

test('V1 passes only when every correct migration verifies and every wrong one is caught by the check named in advance', () => {
  assert.equal(verdict('V1', { v1: v1() }).pass, true);
  assert.match(verdict('V1', { v1: v1() }).result, /3 of 3 correct migrations verified; 4 of 4 subtly wrong ones caught by the check named in advance \(0 slipped through\); 1 of 1 unmigrated repositories failed/);
  assert.equal(verdict('V1', { v1: v1({ correct: v1().correct.slice(0, 2) }) }).pass, false, 'two correct ones is not three');
  assert.equal(verdict('V1', { v1: v1({ correct: [{ verified: true }, { verified: true }, { verified: false }] }) }).pass, false);
  assert.equal(verdict('V1', { v1: v1({ correct: [{ verified: true }, { verified: true }, { verified: 'yes' }] }) }).pass, false);
  const wrongs = (w) => v1({ wrong: w });
  const bad = (o) => ({ id: 'w', catches: 'tls-no-fallback', verified: false, failed: ['tls-no-fallback'], ...o });
  assert.equal(verdict('V1', { v1: wrongs([bad(), bad(), bad(), bad()]) }).pass, true);
  assert.equal(verdict('V1', { v1: wrongs([bad(), bad(), bad(), bad({ verified: true })]) }).pass, false);
  assert.match(verdict('V1', { v1: wrongs([bad(), bad(), bad(), bad({ verified: true })]) }).result, /3 of 4 subtly wrong ones caught.*\(1 slipped through\)/);
  assert.equal(verdict('V1', { v1: wrongs([bad(), bad(), bad(), bad({ failed: ['another-check'] })]) }).pass, false, 'caught, but not by the check named');
  assert.equal(verdict('V1', { v1: wrongs([bad(), bad(), bad(), bad({ failed: 'tls-no-fallback' })]) }).pass, false);
  assert.equal(verdict('V1', { v1: wrongs([bad(), bad(), bad()]) }).pass, false, 'three wrong ones is not four');
  assert.equal(verdict('V1', { v1: wrongs([bad(), bad(), bad(), bad({ verified: undefined })]) }).pass, false);
  assert.equal(verdict('V1', { v1: v1({ original: [{ verified: true }] }) }).pass, false);
  assert.equal(verdict('V1', { v1: v1({ original: [] }) }).pass, false);
  assert.equal(verdict('V1', { v1: v1({ original: [{ verified: false }, { verified: false }] }) }).pass, false);
  assert.equal(verdict('V1', { v1: {} }).pass, false);
});

test('M1 passes only on pull requests that were checked, unmerged, with a control that was held and put back', () => {
  assert.equal(verdict('M1', { m1: m1() }).pass, true);
  assert.match(verdict('M1', { m1: m1() }).result, /1 of 1 pull requests opened with the tests green before and after and the old setting gone, none merged by the tool; 1 of 1 breaking migrations held back and never opened/);
  const open = (o) => m1({ opened: [{ ...m1().opened[0], ...o }] });
  for (const o of [{ status: 'held' }, { testsBefore: false }, { testsAfter: false }, { testsAfter: undefined }, { swapped: false }, { merged: true }, { merged: undefined }, { url: null }]) assert.equal(verdict('M1', { m1: open(o) }).pass, false, JSON.stringify(o));
  const held = (o) => m1({ held: [{ ...m1().held[0], ...o }] });
  for (const o of [{ status: 'opened' }, { pr: { url: 'x' } }, { treeRestored: false }, { treeRestored: null }]) assert.equal(verdict('M1', { m1: held(o) }).pass, false, JSON.stringify(o));
  assert.equal(verdict('M1', { m1: m1({ opened: [] }) }).pass, false, 'nothing opened proves nothing');
  assert.equal(verdict('M1', { m1: m1({ held: [] }) }).pass, false, 'no control proves nothing');
  assert.equal(verdict('M1', { m1: m1({ opened: [m1().opened[0], { ...m1().opened[0], merged: true }] }) }).pass, false);
  assert.equal(verdict('M1', { m1: m1({ opened: [m1().opened[0], m1().opened[0]], held: [m1().held[0], m1().held[0]] }) }).pass, true);
  assert.equal(verdict('M1', { m1: {} }).pass, false);
});

test('a record that cannot be read fails its claim instead of throwing', () => {
  const trap = new Proxy({}, { get() { throw new Error('boom'); } });
  const v = verdicts({ p1: trap, v1: trap, m1: trap });
  assert.deepEqual(v.map((x) => x.pass), [false, false, false]);
  const evil = { p1: { get certScan() { throw new Error('x'); } } };
  assert.equal(verdict('P1', evil).pass, false);
});

test('receipts show only the runs that are on file', () => {
  const r = receipts({ p1: p1(), v1: v1() });
  assert.deepEqual(r, [
    { was: '100 of 138', now: '130 of 138', label: 'planted uses found on the blind corpus: the audit as it stands, then cert-scan' },
    { was: '4 wrong', now: '4 caught', label: 'subtly wrong migrations, then those the verifier refused' },
  ]);
  assert.equal(receipts({ p1: p1() }).length, 1);
  assert.equal(receipts({ v1: v1() }).length, 1);
  assert.equal(receipts({ m1: m1() }).length, 0, 'M1 has no receipt until its run');
  assert.equal(receipts({ v1: v1({ wrong: [{ verified: false }, { verified: true }, { verified: undefined }] }) })[0].now, '1 caught');
  assert.equal(receipts({ p1: { corpus: {}, certScan: {}, audit: {} } })[0].was, '0 of 0');
});
