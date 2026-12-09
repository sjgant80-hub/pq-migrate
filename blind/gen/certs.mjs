// Certificate bundles: real X.509 chains with a seeded mix of key types.
// Fixed quotas per corpus (leaves: 9 P-256, 5 RSA, 5 P-384; CAs: same mix),
// shuffled by the seed, so every cert family is always well represented.
import { pickKey, privateKeyPem, csrPem } from './keys.mjs';
import { buildCert, validity, certFamily } from './x509.mjs';
import { Doc } from './doc.mjs';
import { b64text } from './der.mjs';

const HOSTS = ['edge', 'api', 'portal', 'billing', 'ledger', 'auth', 'shop', 'admin', 'status', 'mail', 'files', 'ops'];
const WORDS = ['Harbour', 'Pennine', 'Kestrel', 'Linden', 'Ardent', 'Quarry', 'Tidewater', 'Marrow', 'Copper', 'Hollin'];

function plan(rng) {
  const deck = () => [...Array(9).fill('p256'), ...Array(5).fill('rsa'), ...Array(5).fill('p384')];
  const leafKinds = rng.shuffle(deck());
  const caKinds = rng.shuffle(deck());
  const caCounts = rng.shuffle([2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
  const bundles = [];
  for (let i = 0; i < leafKinds.length; i++) {
    bundles.push({ leafKind: leafKinds[i], caKinds: caKinds.splice(0, caCounts[i]) });
  }
  return bundles;
}

// Builds one chain. Returns { host, certs: [{ cert, family }] } with leaf first.
function buildChain(rng, b, i) {
  const host = `${rng.word(HOSTS)}${i + 1}.${rng.word(WORDS).toLowerCase()}.test`;
  const leafKey = pickKey(rng, b.leafKind);
  const caKeys = b.caKinds.map((k) => pickKey(rng, k));
  const caName = (i) => `${rng.word(WORDS)} Issuing CA ${i + 1}`;
  const org = `${rng.word(WORDS)} Trust Services`;
  const out = [];
  let leafIssuer, leafIssuerKey;
  if (caKeys.length === 2) {
    const root = { key: caKeys[1], cn: `${rng.word(WORDS)} Root ${rng.range(1, 4)}` };
    const inter = { key: caKeys[0], cn: caName(0) };
    const rootCert = buildCert(rng, { key: root.key, issuerKey: root.key, cn: root.cn, issuer: root.cn, org, ca: true, ...validity(rng) });
    const interCert = buildCert(rng, { key: inter.key, issuerKey: root.key, cn: inter.cn, issuer: root.cn, org, ca: true, ...validity(rng) });
    out.push(interCert, rootCert);
    leafIssuer = inter.cn; leafIssuerKey = inter.key;
  } else if (caKeys.length === 1) {
    const cn = caName(0);
    out.push(buildCert(rng, { key: caKeys[0], issuerKey: caKeys[0], cn, issuer: cn, org, ca: true, ...validity(rng) }));
    leafIssuer = cn; leafIssuerKey = caKeys[0];
  } else {
    leafIssuer = host; leafIssuerKey = leafKey;
  }
  const leafCert = buildCert(rng, { key: leafKey, issuerKey: leafIssuerKey, cn: host, issuer: leafIssuer, org, ca: false, ...validity(rng) });
  const certs = [leafCert, ...out].map((c) => ({ cert: c, family: certFamily(c.key, c.ca) }));
  return { host, certs };
}

// Returns Doc[] for one chain, placed under dir.
function emit(rng, dir, chain) {
  const [leaf, ...cas] = chain.certs;
  const base = `certs/${chain.host}`;
  const docs = [];
  const add = (doc, c) => doc.plant(c.family, c.cert.lines);
  if (rng.chance(0.5) || cas.length === 0) {
    const d = new Doc(`${base}/fullchain.pem`).add(`# issued for ${chain.host}`);
    for (const c of chain.certs) add(d, c);
    docs.push(d);
  } else {
    const d1 = new Doc(`${base}/cert.pem`).add(`# issued for ${chain.host}`);
    add(d1, leaf);
    docs.push(d1);
    const d2 = new Doc(`${base}/chain.pem`).add('# intermediates and root');
    for (const c of cas) add(d2, c);
    docs.push(d2);
  }
  const leafKey = chain.certs[0].cert.key;
  if (rng.chance(0.5)) {
    const style = leafKey.kind === 'rsa' ? rng.pick(['pkcs1', 'pkcs8']) : rng.pick(['sec1', 'pkcs8']);
    const pk = privateKeyPem(rng, leafKey, style);
    const d = new Doc(`${base}/privkey.pem`).add(`# private key for ${chain.host}`);
    d.plant(pk.family, pk.lines);
    docs.push(d);
  }
  if (rng.chance(0.4)) {
    const fam = leafKey.kind === 'rsa' ? 'rsa' : leafKey.kind === 'p384' ? 'ecc' : 'p256';
    const d = new Doc(`${base}/request.csr`).add(`# signing request for ${chain.host}`);
    d.plant(fam, csrPem(rng, leafKey, chain.host));
    docs.push(d);
  }
  return docs;
}

// Distributes all bundles across the given repo names. Returns { [repo]: Doc[] }.
export function certRepos(rng, repoNames) {
  const result = {};
  for (const r of repoNames) result[r] = [];
  plan(rng).forEach((b, i) => {
    const repo = rng.pick(repoNames);
    const chain = buildChain(rng, b, i);
    result[repo].push(...emit(rng, repo, chain));
  });
  return result;
}

// Kubernetes TLS secret whose tls.crt is base64 of a PEM leaf. Used by a repo template.
export function tlsSecretLeaf(rng, kind) {
  const key = pickKey(rng, kind);
  const host = `${rng.word(HOSTS)}.${rng.word(WORDS).toLowerCase()}.test`;
  const v = validity(rng);
  const c = buildCert(rng, { key, issuerKey: key, cn: host, issuer: host, org: 'Harbour Trust Services', ca: false, ...v });
  const pemText = c.lines.join('\n') + '\n';
  return { b64: b64text(pemText), family: kind === 'rsa' ? 'rsa' : kind === 'p384' ? 'ecc' : 'p256' };
}
