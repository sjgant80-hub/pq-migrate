// testcert.mjs — a throwaway certificate for a local test server, made by the openssl on the machine and never kept.
// Ed25519, so the test server is not itself a P-256 use. Used only by the probes and the rehearsal.
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const EXES = ['openssl', 'C:/Program Files/Git/mingw64/bin/openssl.exe', 'C:/Program Files/Git/usr/bin/openssl.exe'];
/** testCert() → { key, cert } (PEM buffers); throws when there is no openssl to make one */
export function testCert() {
  const dir = mkdtempSync(join(tmpdir(), 'pqm-cert-'));
  try {
    const args = ['req', '-x509', '-newkey', 'ed25519', '-nodes', '-keyout', join(dir, 'k.pem'), '-out', join(dir, 'c.pem'), '-subj', '/CN=localhost', '-days', '2'];
    for (const exe of EXES) {
      const r = spawnSync(exe, args, { stdio: 'ignore', env: { ...process.env, MSYS_NO_PATHCONV: '1' } });
      if (r.status === 0) return { key: readFileSync(join(dir, 'k.pem')), cert: readFileSync(join(dir, 'c.pem')) };
    }
    throw new Error('openssl is needed to make a test certificate');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
export default Object.freeze({ testCert });
