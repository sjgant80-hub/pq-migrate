// blind-commit.mjs — pre-register the blind corpus BEFORE any scan: write only its hashes, never a file of it.
//   node scripts/blind-commit.mjs <generator folder> <seed>        writes data/blind-commit.json
// The generator is a seeded, pure function (generate(seed) → { files, expected, decoys }). What is committed first is the
// hash of the tree it makes, the hash of its labels, the hash of the generator's own files and the hash of the seed. The
// run reveals the seed and the generator, makes the corpus again, and refuses to scan unless every hash still matches.
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { join, resolve } from 'node:path';

export const sha = (x) => createHash('sha256').update(x).digest('hex');
/** treeHash(files) → sha256 over "path NUL sha256(content) LF" for every path in sorted order */
export const treeHash = (files) => sha(Object.keys(files).sort().map((p) => p + '\0' + sha(files[p]) + '\n').join(''));
export const labelsHash = (corpus) => sha(JSON.stringify({ expected: corpus.expected, decoys: corpus.decoys }));
/** genHash(folder) → sha256 over "name NUL sha256(bytes) LF" for every file of the generator folder, sorted, line endings as LF */
export function genHash(dir) {
  const names = readdirSync(dir).filter((f) => f.endsWith('.mjs')).sort();
  return sha(names.map((f) => f + '\0' + sha(readFileSync(join(dir, f), 'utf8').replace(/\r\n/g, '\n')) + '\n').join(''));
}
export const counts = (corpus) => {
  const per = {};
  for (const e of corpus.expected) per[e.family] = (per[e.family] || 0) + 1;
  return { files: Object.keys(corpus.files).length, expected: corpus.expected.length, decoys: corpus.decoys.length, perFamily: per };
};

if (process.argv[1] && resolve(process.argv[1]) === resolve(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'))) {
  const dir = resolve(process.argv[2] || ''), seed = Number(process.argv[3]);
  if (!Number.isInteger(seed) || seed < 0) { console.error('usage: node scripts/blind-commit.mjs <generator folder> <seed>'); process.exit(1); }
  const { generate } = await import(pathToFileURL(join(dir, 'gen.mjs')).href);
  const corpus = generate(seed);
  const again = generate(seed);
  if (treeHash(again.files) !== treeHash(corpus.files)) { console.error('the generator is not deterministic: refusing to commit'); process.exit(1); }
  const out = { v: 'pq-migrate-blind/1', treeSha256: treeHash(corpus.files), labelsSha256: labelsHash(corpus), generatorSha256: genHash(dir), seedSha256: sha(String(seed)), counts: counts(corpus), note: 'Only hashes are committed. The corpus has not been scanned, and no file of it has been read by Kar.' };
  writeFileSync('data/blind-commit.json', JSON.stringify(out, null, 1) + '\n');
  console.log(JSON.stringify(out, null, 1));
}
