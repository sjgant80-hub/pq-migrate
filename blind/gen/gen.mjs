// Seeded, deterministic test-corpus generator. Pure: same seed -> byte-identical output.
// export function generate(seed) -> { files, expected, decoys }
import { makeRng } from './prng.mjs';
import { REPOS_A } from './repos-a.mjs';
import { REPOS_B } from './repos-b.mjs';
import { REPOS_C } from './repos-c.mjs';
import { certRepos } from './certs.mjs';
import { extraDocs } from './extras.mjs';

const PKI_NAMES = ['pki-issuer', 'vault-pki', 'internal-pki', 'issuer-vault'];
const EDGE_NAMES = ['edge-certs', 'edge-tls-bundles', 'cert-archive'];

export function generate(seed) {
  const rng = makeRng(seed >>> 0);
  const used = new Set();
  const uniqueName = (options) => {
    let n = rng.pick(options);
    while (used.has(n)) n = `${rng.pick(options)}-${rng.range(2, 9)}`;
    used.add(n);
    return n;
  };

  // Application repos: each template picks its own name and builds its docs.
  const specs = rng.shuffle([...REPOS_A, ...REPOS_B, ...REPOS_C]);
  const repos = [];
  for (const spec of specs) {
    const name = uniqueName(spec.names);
    const docs = spec.build(rng);
    docs.push(...extraDocs(rng, docs));
    repos.push({ name, docs });
  }

  // Certificate chains, spread over two PKI-style repos.
  const pkiName = uniqueName(PKI_NAMES);
  const edgeName = uniqueName(EDGE_NAMES);
  const certs = certRepos(rng, [pkiName, edgeName]);
  for (const name of [pkiName, edgeName]) repos.push({ name, docs: certs[name] });

  // Repo order varies with the seed as well.
  const ordered = rng.shuffle(repos);

  const files = {};
  const expected = [];
  const decoys = [];
  for (const repo of ordered) {
    for (const doc of repo.docs) {
      const key = `${repo.name}/${doc.path}`;
      if (key in files) throw new Error(`duplicate file ${key}`);
      files[key] = doc.text();
      for (const e of doc.exp) expected.push({ file: key, line: e.line, family: e.family });
      for (const d of doc.dec) decoys.push({ file: key, line: d.line, why: d.why });
    }
  }
  expected.forEach((e, i) => { e.id = `PQ-${String(i + 1).padStart(4, '0')}`; });
  // Keep the id first in each record for readability.
  const expectedOut = expected.map((e) => ({ id: e.id, file: e.file, line: e.line, family: e.family }));
  return { files, expected: expectedOut, decoys };
}
