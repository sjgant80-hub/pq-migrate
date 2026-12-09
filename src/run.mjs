// run.mjs — the arithmetic of the sealed runs: what counts as finding a planted use, for cert-scan and for the audit alike.
//
//   SEEDS                     the seed of the blind corpus, written down before any scan (its hash was committed first)
//   auditFindings(files)      → [{ path, line, family }]   what the audit as it stands finds, named in cert-scan's families
//   certFindings(files)       → the same, from cert-scan
//   score(corpus, findings)   → { found, locationOnly, falsePositives, wrongVerdict, unlabelled, byFamily, missed, extras }
//   runP1(corpus, committed)  → the record of the P-1 run: both scanners on one corpus, scored by one rule
//   runV1(results)            → the record of the V-1 run, from what the verifier said of each repository
//   runM1Rehearsal(results)   → the record of the M-1 rehearsal on made-up repositories (a rehearsal, not the claim's run)
// One rule for both scanners. A planted CERTIFICATE counts as found only when the scanner names its family exactly (a
// P-256 certificate authority is not a P-256 site certificate: Chrome's rule turns on that). Any other planted use counts
// when the scanner names the same class: elliptic curve (P-256 or another), RSA, or legacy. "Location only" gives the
// audit credit for any finding at the place, certificate or not, so its number is not understated.
import { scanFiles, FAMILY_LIST } from './cert-scan.mjs';
import { scan as auditScan } from '../vendor/organs/quantum-exposure/detect.mjs';

export const SEEDS = Object.freeze({ blind: 20261209 });
export const NEAR = 2;   // a finding within this many lines of a planted use is at its place

// the audit's primitive names, put into cert-scan's families; null for what is not one of them
export const AUDIT_FAMILY = Object.freeze({
  'p-256': 'p256',
  'p-384': 'ecc', 'p-521': 'ecc', secp256k1: 'ecc', ecdh: 'ecc', ecdsa: 'ecc', ed25519: 'ecc', ed448: 'ecc', x25519: 'ecc', x448: 'ecc', 'jwt-es': 'ecc', 'jwt-eddsa': 'ecc', 'ssh-ecdsa': 'ecc', 'ssh-ed25519': 'ecc', 'nacl-box': 'ecc', 'nacl-sign': 'ecc',
  rsa: 'rsa', 'rsa-oaep': 'rsa', 'rsa-pss': 'rsa', 'rsa-pkcs1': 'rsa', 'jwt-rs': 'rsa', 'jwt-ps': 'rsa', 'ssh-rsa': 'rsa',
  dsa: 'legacy', sha1: 'legacy', md5: 'legacy', des: 'legacy', '3des': 'legacy', rc4: 'legacy',
  'x509-classic': 'cert',
});
export const CERT_FAMILIES = Object.freeze(['p256-ca-cert', 'p256-leaf-cert', 'rsa-cert', 'ecc-cert']);
const CLASS = Object.freeze({ p256: 'ec', ecc: 'ec', 'p256-ca-cert': 'ec', 'p256-leaf-cert': 'ec', 'ecc-cert': 'ec', rsa: 'rsa', 'rsa-cert': 'rsa', legacy: 'legacy' });

/** auditFindings({ path: text }) → what the audit finds, one { path, line, family } for each hit it names in a family */
export function auditFindings(files) {
  const out = [];
  for (const path of Object.keys(files).sort()) {
    for (const h of auditScan(path, files[path])) {
      const family = Object.hasOwn(AUDIT_FAMILY, h.primitive) ? AUDIT_FAMILY[h.primitive] : null;
      if (family !== null) out.push({ path, line: h.line, family });
    }
  }
  return out;
}
/** certFindings({ path: text }) → cert-scan's findings, as { path, line, family } */
export const certFindings = (files) => scanFiles(files).map((f) => ({ path: f.path, line: f.line, family: f.family }));

/** accepts(expected, finding) → does the finding count as finding the planted use? (the same file and place are checked apart) */
export function accepts(e, f) {
  if (CERT_FAMILIES.includes(e.family)) return f.family === e.family;
  return CLASS[e.family] !== undefined && CLASS[e.family] === CLASS[f.family];
}
const near = (e, f) => f.path === e.file && Math.abs(f.line - e.line) <= NEAR;

/** score(corpus, findings) → how well one scanner did on one corpus */
export function score(corpus, findings) {
  const expected = corpus.expected, decoys = corpus.decoys;
  const byFamily = {};
  for (const fam of FAMILY_LIST) byFamily[fam] = { found: 0, total: 0 };
  const missed = [];
  let found = 0, locationOnly = 0, wrongVerdict = 0;
  for (const e of expected) {
    const slot = byFamily[e.family] || (byFamily[e.family] = { found: 0, total: 0 });
    slot.total++;
    const here = findings.filter((f) => near(e, f));
    if (here.length > 0) locationOnly++;
    if (here.some((f) => accepts(e, f))) { found++; slot.found++; } else missed.push({ file: e.file, line: e.line, family: e.family });
    const sibling = ['p256-ca-cert', 'p256-leaf-cert'];
    if (sibling.includes(e.family) && findings.some((f) => f.path === e.file && f.line === e.line && sibling.includes(f.family) && f.family !== e.family)) wrongVerdict++;
  }
  const onDecoy = (f) => decoys.some((d) => d.file === f.path && d.line === f.line);
  const falsePositives = findings.filter(onDecoy).length;
  const unlabelled = findings.filter((f) => !onDecoy(f) && !expected.some((e) => near(e, f)));
  return { found, locationOnly, falsePositives, wrongVerdict, unlabelled: unlabelled.length, byFamily, missed, extras: findings.filter(onDecoy).map((f) => ({ file: f.path, line: f.line, family: f.family })) };
}

/** runP1(corpus, committed) → the record; committed says the corpus matched every hash written down before the scan */
export function runP1(corpus, committed) {
  const certs = score(corpus, certFindings(corpus.files));
  const audit = score(corpus, auditFindings(corpus.files));
  const union = score(corpus, [...certFindings(corpus.files), ...auditFindings(corpus.files)]);
  return {
    part: 'p1', seed: SEEDS.blind, committedOk: committed === true,
    corpus: { files: Object.keys(corpus.files).length, expected: corpus.expected.length, decoys: corpus.decoys.length },
    certScan: certs, audit, bothTogether: { found: union.found, falsePositives: union.falsePositives },
  };
}

/** runV1(results) → the record; results = { correct: [...], wrong: [...], original: [...] } of { id, verified, failed, checks, catches? } */
export function runV1(results) {
  const row = (x) => ({ id: x.id, ...(x.catches === undefined ? {} : { catches: x.catches }), verified: x.verified === true, failed: [...x.failed], checks: x.checks.map((c) => ({ id: c.id, ok: c.ok === true, skipped: c.skipped === true })) });
  return { part: 'v1', correct: results.correct.map(row), wrong: results.wrong.map(row), original: results.original.map(row) };
}

/** runM1Rehearsal(results) → the record of M1 on made-up repositories; each result is { id, expect, outcome, treeSame } */
export function runM1Rehearsal(results) {
  const rows = results.map((r) => ({
    id: r.id, expect: r.expect, status: r.outcome.status, matches: r.outcome.status === r.expect,
    testsBefore: r.outcome.tests.before, testsAfter: r.outcome.tests.after,
    edits: r.outcome.edits.map((e) => ({ path: e.path, count: e.count })), manual: r.outcome.manual.length,
    opened: r.outcome.pr !== null, merged: r.outcome.pr === null ? false : r.outcome.pr.merged === true,
    treeRestored: r.outcome.status === 'opened' ? null : r.treeSame === true,
  }));
  return { part: 'm1-rehearsal', note: 'made-up repositories in a temporary folder; the pull request is a file on the same disk; this is the engine rehearsed, NOT the claim\'s run', rows };
}

export default Object.freeze({ SEEDS, NEAR, AUDIT_FAMILY, CERT_FAMILIES, auditFindings, certFindings, accepts, score, runP1, runV1, runM1Rehearsal });
