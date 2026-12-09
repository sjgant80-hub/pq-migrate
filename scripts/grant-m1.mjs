// grant-m1.mjs — FOR SIMON ONLY. M1 writes to repositories, so its run on real repositories is sealed and pushed and waits
// for his seal. This writes data/m1-grant.json: his own words and the repositories he names, for this exact seal's hash.
// Kar does not run it and does not write the words for him; scripts/run.mjs m1 refuses to run without the file, and refuses
// a file written for another seal.
//   node scripts/grant-m1.mjs "<your own words>" <owner/repo>=<local clone folder> [<owner/repo>=<folder> ...]
// Each named repository is a repository you are content to have a pull request opened on; the control repository (where the
// migration breaks the tests) is named with a leading "control:" — control:owner/repo=folder.
import { writeFileSync } from 'node:fs';
import { broken, sealHash } from './seal.mjs';

const [words, ...named] = process.argv.slice(2);
if (!words || !words.trim() || named.length === 0 || !named.every((x) => /^(?:control:)?[\w.-]+\/[\w.-]+=.+$/.test(x))) {
  console.error('usage: node scripts/grant-m1.mjs "<your own words>" <owner/repo>=<local clone folder> [control:<owner/repo>=<folder>] ...');
  process.exit(1);
}
const changed = broken();
if (changed === null || changed.length) { console.error('the seal does not hold, so there is nothing to grant'); process.exit(1); }
const repos = named.map((x) => { const control = x.startsWith('control:'); const [repo, dir] = x.replace(/^control:/, '').split(/=(.+)/); return { repo, dir, control }; });
writeFileSync('data/m1-grant.json', JSON.stringify({ words: words.trim(), seal: sealHash(), repos, at: new Date().toISOString() }, null, 1) + '\n');
console.log('data/m1-grant.json written for seal ' + sealHash().slice(0, 12) + '. Now: node scripts/run.mjs m1 (this opens real pull requests), then commit data/run-m1.json and add "m1" to data/published.json parts.');
