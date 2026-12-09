// probe-run.mjs — measure one migrated repository in a process of its own, so its code never runs inside the verifier.
//   node src/probe-run.mjs <repository folder>        prints one JSON line: { layer, kem, tls }
import { existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { probeKem, probeTls } from './probe.mjs';
import { testCert } from './testcert.mjs';

const repo = resolve(process.argv[2] || '.');
const msg = (e) => String(e && e.message ? e.message : e).slice(0, 160);
const out = { layer: false, kem: null, tls: null };
const layer = join(repo, 'pq-agility', 'index.mjs');
if (existsSync(layer)) {
  out.layer = true;
  try {
    const mod = await import(pathToFileURL(layer).href);
    mod.tlsGroups();
    out.kem = probeKem(mod);
  } catch (e) { out.kem = { roundtrip: false, secretLength: 0, pq: null, classical: null, brokenPq: null, error: msg(e) }; }
}
const server = join(repo, 'server.mjs');
if (existsSync(server)) {
  try {
    const m = await import(pathToFileURL(server).href);
    if (typeof m.startServer === 'function') out.tls = await probeTls(m.startServer, testCert());
  } catch (e) { out.tls = { error: 'the repository\'s server could not be loaded: ' + msg(e) }; }
}
console.log(JSON.stringify(out));
process.exit(0);
