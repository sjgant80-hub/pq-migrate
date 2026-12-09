#!/usr/bin/env node
// live-chains.mjs — read the certificate chain each named host serves, and say which ones Chrome's 15 March 2027 rule
// reaches (a certificate authority certificate with a P-256 key in the chain as served). A TLS handshake and nothing more:
// no request is made, nothing is sent but the host name. Run on one day and dated; it is an observation, not a claim.
//   node tools/live-chains.mjs [host ...] [--out data/live-chains.json]
// The served chain holds the site certificate and its intermediates; the root is in the browser's store and is not sent,
// so a P-256 root is not seen here (Chrome says 3 roots are P-256). This under-counts, and the page says so.
import tls from 'node:tls';
import { writeFileSync } from 'node:fs';
import { parseCert } from '../src/cert-scan.mjs';

const HOSTS = ['www.google.com', 'www.youtube.com', 'github.com', 'www.cloudflare.com', 'www.microsoft.com', 'www.amazon.com', 'www.apple.com', 'en.wikipedia.org', 'www.mozilla.org', 'www.anthropic.com',
  'stripe.com', 'www.paypal.com', 'www.bbc.co.uk', 'www.gov.uk', 'www.nhs.uk', 'www.lloydsbank.com', 'www.barclays.co.uk', 'www.hsbc.co.uk', 'www.ft.com', 'www.theguardian.com',
  'www.reddit.com', 'www.netflix.com', 'nginx.org', 'letsencrypt.org', 'www.digicert.com', 'sectigo.com', 'www.shopify.com', 'www.atlassian.com', 'slack.com', 'zoom.us',
  'www.salesforce.com', 'www.ibm.com', 'www.oracle.com', 'www.linkedin.com', 'x.com', 'www.facebook.com', 'www.instagram.com', 'www.spotify.com', 'www.dropbox.com', 'www.npmjs.com',
  'pypi.org', 'www.docker.com', 'kubernetes.io', 'www.python.org', 'nodejs.org', 'go.dev', 'www.rust-lang.org', 'fastly.com', 'www.akamai.com', 'aws.amazon.com'];

const label = (k) => (k.type === 'ec' ? 'ECDSA ' + ({ p256: 'P-256', p384: 'P-384', p521: 'P-521' }[k.curve] || k.curve) : k.type === 'rsa' ? 'RSA ' + k.bits : k.type);
function served(host) {
  return new Promise((resolve) => {
    const s = tls.connect({ host, port: 443, servername: host, rejectUnauthorized: false, timeout: 8000 }, () => {
      const out = [];
      let c = s.getPeerCertificate(true);
      for (let i = 0; c && c.raw && i < 6; i++) {
        out.push(Uint8Array.from(c.raw));
        const next = c.issuerCertificate;
        if (!next || next === c || next.fingerprint256 === c.fingerprint256) break;
        c = next;
      }
      s.destroy();
      resolve({ certs: out });
    });
    s.on('timeout', () => { s.destroy(); resolve({ error: 'timeout' }); });
    s.on('error', (e) => resolve({ error: String(e.code || e.message) }));
  });
}

const args = process.argv.slice(2);
const outPath = args.includes('--out') ? args[args.indexOf('--out') + 1] : null;
const hosts = args.filter((a, i) => !a.startsWith('--') && args[i - 1] !== '--out');
const rows = [];
for (const host of hosts.length > 0 ? hosts : HOSTS) {
  const got = await served(host);
  if (got.error) { rows.push({ host, error: got.error }); continue; }
  const certs = got.certs.map((raw, i) => { const c = parseCert(raw); return c === null ? { role: i === 0 ? 'site' : 'authority', key: 'unreadable', ca: false } : { role: i === 0 ? 'site' : 'authority', key: label(c.key), ca: i > 0 || c.ca }; });
  rows.push({ host, certs, p256Authority: certs.filter((c) => c.role === 'authority' && c.key === 'ECDSA P-256').length, deadline: certs.some((c) => c.ca && c.key === 'ECDSA P-256') });
}
const read = rows.filter((r) => r.certs);
const record = { part: 'live-chains', note: 'chains as served on the day named; the root is not sent, so a P-256 root is not seen', readOn: new Date().toISOString().slice(0, 10), hosts: rows.length, read: read.length, deadline: read.filter((r) => r.deadline).length, rows };
const text = JSON.stringify(record, null, 1) + '\n';
if (outPath) writeFileSync(outPath, text); else process.stdout.write(text);
console.error(`${read.length} of ${rows.length} hosts read; ${record.deadline} serve a P-256 authority in the chain`);
