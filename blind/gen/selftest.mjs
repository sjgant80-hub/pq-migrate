// Self-test for gen.mjs. Uses node:crypto here (the generator itself does not).
import { X509Certificate } from 'node:crypto';
import { generate } from './gen.mjs';

let failures = 0;
const fail = (msg) => { failures++; console.error('FAIL:', msg); };
const check = (cond, msg) => { if (!cond) fail(msg); };

const FAMILIES = ['p256-ca-cert', 'p256-leaf-cert', 'rsa-cert', 'ecc-cert', 'p256', 'rsa', 'ecc', 'legacy'];
const CERT_FAMILIES = new Set(['p256-ca-cert', 'p256-leaf-cert', 'rsa-cert', 'ecc-cert']);

// 1. Determinism: same seed gives identical JSON.
const a1 = JSON.stringify(generate(20261209));
const a2 = JSON.stringify(generate(20261209));
check(a1 === a2, 'determinism: same seed produced different output');

// 2. Different seeds differ.
const seeds = Array.from({ length: 20 }, (_, i) => i + 1);
const byseed = {};
for (const s of seeds) byseed[s] = generate(s);
check(JSON.stringify(byseed[1]) !== JSON.stringify(byseed[2]), 'different seeds 1 and 2 gave identical output');
const distinct = new Set(seeds.map((s) => JSON.stringify(byseed[s].expected)));
check(distinct.size === seeds.length, 'expected lists are not distinct across seeds 1..20');

// Parse a PEM block starting at 1-based line n of text.
function pemAt(lines, n) {
  const out = [];
  for (let i = n - 1; i < lines.length; i++) {
    out.push(lines[i]);
    if (/^-----END CERTIFICATE-----$/.test(lines[i])) return out.join('\n') + '\n';
  }
  return null;
}

for (const s of seeds) {
  const { files, expected, decoys } = byseed[s];
  const nFiles = Object.keys(files).length;
  check(nFiles >= 140 && nFiles <= 220, `seed ${s}: file count ${nFiles} outside 140..220`);
  const linesOf = (f) => (files[f] === undefined ? null : files[f].split('\n'));

  const counts = {};
  const expSet = new Set();
  for (const e of expected) {
    counts[e.family] = (counts[e.family] || 0) + 1;
    check(FAMILIES.includes(e.family), `seed ${s}: unknown family ${e.family}`);
    const L = linesOf(e.file);
    check(L !== null, `seed ${s}: expected file missing ${e.file}`);
    if (!L) continue;
    check(Number.isInteger(e.line) && e.line >= 1 && e.line <= L.length, `seed ${s}: bad line ${e.file}:${e.line}`);
    const text = L[e.line - 1] || '';
    expSet.add(`${e.file}:${e.line}`);
    if (CERT_FAMILIES.has(e.family)) {
      check(text === '-----BEGIN CERTIFICATE-----', `seed ${s}: cert family not at BEGIN line ${e.file}:${e.line}`);
      const pem = pemAt(L, e.line);
      let cert = null;
      try { cert = new X509Certificate(pem); } catch (err) { fail(`seed ${s}: X509 parse failed ${e.file}:${e.line} ${err.message}`); }
      if (cert) {
        const k = cert.publicKey;
        const isCa = e.family === 'p256-ca-cert' || e.family === 'rsa-cert' || e.family === 'ecc-cert' ? null : false;
        if (e.family === 'p256-ca-cert') check(cert.ca === true, `seed ${s}: p256-ca not CA ${e.file}:${e.line}`);
        if (e.family === 'p256-leaf-cert') check(cert.ca === false, `seed ${s}: p256-leaf is CA ${e.file}:${e.line}`);
        if (e.family === 'rsa-cert') check(k.asymmetricKeyType === 'rsa', `seed ${s}: rsa-cert wrong key ${e.file}:${e.line}`);
        if (e.family === 'ecc-cert') check(k.asymmetricKeyType === 'ec' && k.asymmetricKeyDetails.namedCurve === 'secp384r1', `seed ${s}: ecc-cert wrong curve ${e.file}:${e.line}`);
        if (e.family.startsWith('p256-')) check(k.asymmetricKeyType === 'ec' && k.asymmetricKeyDetails.namedCurve === 'prime256v1', `seed ${s}: p256 cert wrong curve ${e.file}:${e.line}`);
        if (e.family === 'rsa-cert') check([2048, 3072, 4096].includes(k.asymmetricKeyDetails.modulusLength), `seed ${s}: rsa size ${e.file}:${e.line}`);
        void isCa;
      }
    } else {
      check(text.trim().length > 0, `seed ${s}: empty planted line ${e.file}:${e.line}`);
      if (/tls\.crt:/.test(text)) {
        const b64 = text.split(':').slice(1).join(':').trim();
        const pem = atob(b64);
        const cert = new X509Certificate(pem);
        const k = cert.publicKey;
        const want = { p256: ['ec', 'prime256v1'], rsa: ['rsa', undefined], ecc: ['ec', 'secp384r1'] }[e.family];
        check(want && k.asymmetricKeyType === want[0] && (want[1] === undefined || k.asymmetricKeyDetails.namedCurve === want[1]),
          `seed ${s}: k8s tls.crt key mismatch ${e.file}:${e.line}`);
      }
    }
  }
  for (const f of FAMILIES) check((counts[f] || 0) >= 8, `seed ${s}: family ${f} count ${counts[f] || 0} < 8`);

  for (const d of decoys) {
    const L = linesOf(d.file);
    check(L !== null, `seed ${s}: decoy file missing ${d.file}`);
    if (!L) continue;
    check(Number.isInteger(d.line) && d.line >= 1 && d.line <= L.length, `seed ${s}: bad decoy line ${d.file}:${d.line}`);
    check(!expSet.has(`${d.file}:${d.line}`), `seed ${s}: decoy also expected ${d.file}:${d.line}`);
    check(typeof d.why === 'string' && d.why.length > 0, `seed ${s}: decoy without why`);
  }
}

const sample = generate(20261209);
const tally = {};
for (const e of sample.expected) tally[e.family] = (tally[e.family] || 0) + 1;
if (failures === 0) {
  console.log('SELFTEST PASS (20 seeds, determinism, distinctness, all cert PEMs parsed)');
} else {
  console.log(`SELFTEST FAIL: ${failures} problems`);
}
console.log(JSON.stringify({ seed: 20261209, files: Object.keys(sample.files).length, expected: sample.expected.length, perFamily: tally, decoys: sample.decoys.length }));
process.exitCode = failures === 0 ? 0 : 1;
