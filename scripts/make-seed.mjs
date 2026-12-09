// make-seed.mjs — write seed.json: the genome's birth card for this build. Its good case is a run that meets every bar,
// its bad case is the same run with cert-scan below the bar, and a thing that is not a run is out of its lane.
//   node scripts/make-seed.mjs
import { writeFileSync } from 'node:fs';
import { sampleRun } from '../test/helpers.mjs';

const good = sampleRun(), bad = sampleRun();
bad.p1.certScan.found = 10;
writeFileSync('seed.json', JSON.stringify({
  genome: '1', name: 'pq-migrate', kind: 'repo',
  purpose: 'Automated post-quantum migration: finds legacy cryptography and P-256 certificate chains, opens tested hybrid-migration pull requests, and verifies the old lock is really gone. Claims sealed before each run; failures stay on the page.',
  lane: { id: 'pq-migrate-claims', accepts: 'a recorded run: the p1, v1 and m1 records that src/run.mjs makes', refuses: 'anything that is not a run' },
  interface: { in: JSON.stringify(good), out: 'verified when every claim passes on the run; unverified when any fails; refused when what is given is not a run' },
  judge: { what: 'a run is verified only when every pre-registered claim passes on it', run: 'node genome/judge.mjs', cases: { good, bad } },
  boundary: { run: 'node genome/lane.mjs', inLane: good, outOfLane: { topping: 'cheese' }, escalate: 'kar' },
  health: { run: 'node genome/health.mjs' }, tombstone: { apply: 'node genome/tombstone.mjs apply', restore: 'node genome/tombstone.mjs restore' },
  provenance: { repo: 'sjgant80-hub/pq-migrate', by: 'Kar, for Simon Gant', born: '2026-12-09', grownFrom: 'sjgant80-hub/house-standard' },
}) + '\n');
console.log('seed.json written');
