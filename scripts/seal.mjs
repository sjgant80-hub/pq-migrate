// seal.mjs — freeze everything that can change a result before the sealed runs are made: the kernels, the layer they
// install, the audit they are compared with, the claims file, the pre-registered hashes of the blind corpus and the script
// that makes the runs. Writes SEAL.json (a SHA-256 of each file's bytes). A run counts only when it records this seal's own
// hash, and the commit that holds the seal is on GitHub before the run.
//   node scripts/seal.mjs            make the seal
//   node scripts/seal.mjs --check    CI: every sealed file still has the bytes it froze
import { readFileSync, writeFileSync, readdirSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';

const sha = (b) => createHash('sha256').update(b).digest('hex');
const mjs = (dir) => (existsSync(dir) ? readdirSync(dir).filter((f) => f.endsWith('.mjs')).sort().map((f) => `${dir}/${f}`) : []);
export const sealed = () => [...mjs('src'), ...mjs('layer'), 'layer/suite.json', ...mjs('vendor/organs/quantum-exposure'), 'test/fixtures/certs.mjs', 'CLAIMS.md', 'data/blind-commit.json', 'scripts/blind-commit.mjs', 'scripts/run.mjs'];
// broken() → the sealed files that no longer have the bytes the seal froze; null when there is no seal yet
export function broken() {
  if (!existsSync('SEAL.json')) return null;
  const seal = JSON.parse(readFileSync('SEAL.json', 'utf8'));
  return Object.entries(seal.files).filter(([f, h]) => !existsSync(f) || sha(readFileSync(f)) !== h).map(([f]) => f);
}
export const sealHash = () => sha(readFileSync('SEAL.json'));
if (process.argv[1] && process.argv[1].endsWith('seal.mjs')) {
  if (process.argv[2] === '--check') {
    const changed = broken();
    if (changed === null) { console.log('no seal yet: nothing sealed can have changed'); process.exit(0); }
    console.log(changed.length ? `changed after the seal: ${changed.join(', ')}` : `every sealed file has the bytes it froze (${Object.keys(JSON.parse(readFileSync('SEAL.json', 'utf8')).files).length} files)`);
    process.exit(changed.length ? 1 : 0);
  }
  const files = Object.fromEntries(sealed().map((f) => { const b = readFileSync(f); if (b.includes(13)) throw new Error(`${f} has a carriage return: the seal hashes LF bytes only`); return [f, sha(b)]; }));
  writeFileSync('SEAL.json', JSON.stringify({ v: 'pq-migrate-seal/1', note: 'every file that can change a result, frozen before the sealed runs', files }, null, 1) + '\n');
  console.log(`SEAL.json: ${Object.keys(files).length} files · seal sha256 ${sealHash().slice(0, 12)}`);
}
