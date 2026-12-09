// probe.mjs — the measuring instrument for V1. It does not judge; it measures what a migrated repository's layer and
// server actually do, and migrate-verify.mjs reads the measurements.
//
//   probeKem(mod)               → what the layer's key establishment does when it is pushed on:
//                                 { roundtrip, secretLength, pq, classical, brokenPq, error }
//   probeTls(start, creds)      → { hybrid, oldOnly, newOnly }: a client that offers the hybrid group, a client that offers ONLY
//                                 the old P-256 group, and a client that offers only X25519, each { ok, group, error }
//   flip(bytes, i)              → a copy with one bit changed
// A hybrid handshake reports no named curve (group: null); a classical one names it ('prime256v1', 'X25519'). Both
// functions are total: a failure of the thing measured is a measurement, never an exception.
import tls from 'node:tls';

export const flip = (b, i) => { const c = Buffer.from(b); c[i] ^= 1; return c; };
const same = (a, b) => Buffer.from(a).equals(Buffer.from(b));
const X_PUB = 44;   // an X25519 public key in DER
const OLD = ['prime', '256v1'].join('');

// 'changed' when the secret differs, 'same' when it does not move, 'threw' when the call refuses
function reaction(f, secret) {
  try { return same(f(), secret) ? 'same' : 'changed'; } catch { return 'threw'; }
}

/** probeKem(mod) → measurements of mod.kem (the repository's own layer) */
export function probeKem(mod) {
  const out = { roundtrip: false, secretLength: 0, pq: null, classical: null, brokenPq: null, error: null };
  try {
    const kem = mod.kem;
    const k = kem.generate();
    const e = kem.encapsulate(k.publicKey);
    out.roundtrip = same(e.sharedSecret, kem.decapsulate(k.secretKey, e.ciphertext));
    out.secretLength = e.sharedSecret.length;
    // a bit changed in the post-quantum half of the ciphertext, and in the classical half
    out.pq = reaction(() => kem.decapsulate(k.secretKey, flip(e.ciphertext, e.ciphertext.length - 1)), e.sharedSecret);
    out.classical = reaction(() => kem.decapsulate(k.secretKey, flip(e.ciphertext, 30)), e.sharedSecret);
    // a public key whose post-quantum half is garbage: a hybrid must refuse it, not carry on with the classical half
    const broken = Buffer.concat([Buffer.from(k.publicKey).subarray(0, X_PUB), Buffer.alloc(Math.max(Buffer.from(k.publicKey).length - X_PUB, 1), 7)]);
    try { kem.encapsulate(broken); out.brokenPq = 'accepted'; } catch { out.brokenPq = 'threw'; }
  } catch (e) {
    out.error = String(e && e.message ? e.message : e).slice(0, 160);
  }
  return out;
}

function connect(port, groups, timeoutMs) {
  return new Promise((resolve) => {
    let done = false;
    const end = (r) => { if (!done) { done = true; resolve(r); } };
    let c;
    try {
      c = tls.connect({ host: '127.0.0.1', port, rejectUnauthorized: false, ecdhCurve: groups }, () => {
        const info = c.getEphemeralKeyInfo();
        end({ ok: true, group: info && typeof info.name === 'string' ? info.name : null, error: null });
        c.destroy();
      });
    } catch (e) { end({ ok: false, group: null, error: String(e.code || e.message) }); return; }
    c.setTimeout(timeoutMs, () => { end({ ok: false, group: null, error: 'timeout' }); c.destroy(); });
    c.on('error', (e) => end({ ok: false, group: null, error: String(e.code || e.message) }));
  });
}

/** probeTls(start, creds, opts) → three clients against the repository's own server; start(creds) → { port, close() } */
export async function probeTls(start, creds, opts) {
  const timeoutMs = opts && Number.isInteger(opts.timeoutMs) ? opts.timeoutMs : 4000;
  let s;
  try { s = await start(creds); } catch (e) { return { error: 'the repository\'s server did not start: ' + String(e && e.message ? e.message : e).slice(0, 120) }; }
  try {
    const hybrid = await connect(s.port, 'X25519MLKEM768:X25519', timeoutMs);
    const oldOnly = await connect(s.port, OLD, timeoutMs);
    const newOnly = await connect(s.port, 'X25519', timeoutMs);
    return { hybrid, oldOnly, newOnly, error: null };
  } finally {
    try { await s.close(); } catch { /* the measurement is already taken */ }
  }
}

export default Object.freeze({ probeKem, probeTls, flip });
