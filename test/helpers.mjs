// helpers.mjs — a sample run that meets every bar, for the genome's birth card and the tests. It is a shape, not a result:
// nothing here was measured, and the page never reads it.
const wrong = (id, catches) => ({ id, catches, verified: false, failed: [catches] });
export const sampleRun = () => ({
  p1: { committedOk: true, corpus: { files: 30, expected: 40, decoys: 10 }, certScan: { found: 38, locationOnly: 38, falsePositives: 0, wrongVerdict: 0 }, audit: { found: 30, locationOnly: 36, falsePositives: 1, wrongVerdict: 0 } },
  v1: {
    correct: [{ id: 'a', verified: true, failed: [] }, { id: 'b', verified: true, failed: [] }, { id: 'c', verified: true, failed: [] }],
    wrong: [wrong('w1', 'tls-no-fallback'), wrong('w2', 'tls-no-fallback'), wrong('w3', 'kem-needs-pq'), wrong('w4', 'kem-fails-closed')],
    original: [{ id: 'o', verified: false, failed: ['no-old-primitive'] }],
  },
  m1: { opened: [{ status: 'opened', testsBefore: true, testsAfter: true, swapped: true, merged: false, url: 'https://example.invalid/pull/1' }], held: [{ status: 'held', pr: null, treeRestored: true }] },
});
