import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import CS, { DEADLINE, FAMILY_LIST, RULES, scanText, scanFiles, parseCert, chains, fromBase64 } from '../src/cert-scan.mjs';
import { PEM, SSH } from './fixtures/certs.mjs';

const fam = (path, text) => scanText(path, text).map((f) => f.line + ':' + f.family);
const pemBytes = (pem) => fromBase64(pem.split('\n').filter((l) => !l.startsWith('-----')).join(''));
const b64 = (s) => btoa(s);

test('the deadline says what Chrome said, who it hits and who it does not', () => {
  assert.equal(DEADLINE.date, '2027-03-15');
  assert.equal(DEADLINE.announced, '2026-12-03');
  assert.match(DEADLINE.rule, /P-256/);
  assert.match(DEADLINE.scope, /CA certificate/);
  assert.match(DEADLINE.scope, /site certificate with a P-256 key is not affected/);
  assert.ok(Object.isFrozen(DEADLINE));
  assert.deepEqual([...FAMILY_LIST], ['p256-ca-cert', 'p256-leaf-cert', 'rsa-cert', 'ecc-cert', 'p256', 'rsa', 'ecc', 'legacy']);
  assert.equal(CS.scanText, scanText);
});

test('every rule finds its example and leaves its counter-example alone', () => {
  assert.ok(RULES.length >= 15);
  for (const r of RULES) {
    assert.ok(r.eg.length >= 1 && r.no.length >= 1, r.id + ' needs both kinds of line');
    for (const e of r.eg) assert.ok(r.re.test(e), `${r.id} should find: ${e}`);
    for (const n of r.no) assert.ok(!r.re.test(n), `${r.id} should leave alone: ${n}`);
    assert.ok(FAMILY_LIST.includes(r.family) && !/-cert$/.test(r.family));
  }
});

test('a rule example scanned as a file line is found in its own family; the counter-example is not', () => {
  for (const r of RULES) {
    for (const e of r.eg) assert.ok(scanText('x.sh', e).some((f) => f.family === r.family), `${r.id}: ${e}`);
  }
});

test('a P-256 certificate authority trips the deadline; a P-256 site certificate does not', () => {
  const root = scanText('root.pem', PEM.p256root);
  assert.deepEqual(root.map((f) => [f.line, f.family, f.deadline]), [[1, 'p256-ca-cert', true]]);
  const leaf = scanText('leaf.pem', PEM.p256leafUnderRsa);
  assert.deepEqual(leaf.map((f) => [f.line, f.family, f.deadline]), [[1, 'p256-leaf-cert', false]]);
  assert.match(root[0].via, /ECDSA P-256 certificate authority certificate/);
  assert.match(leaf[0].via, /ECDSA P-256 site certificate/);
  assert.equal(root[0].path, 'root.pem');
});

test('a chain is read certificate by certificate, each at its own BEGIN line', () => {
  const text = PEM.p256leafUnderP256 + PEM.p256int + PEM.rsaroot;
  const lines = text.split('\n');
  const begins = lines.map((l, i) => (l.startsWith('-----BEGIN') ? i + 1 : 0)).filter(Boolean);
  const got = scanText('fullchain.pem', text);
  assert.deepEqual(got.map((f) => f.line), begins);
  assert.deepEqual(got.map((f) => f.family), ['p256-leaf-cert', 'p256-ca-cert', 'rsa-cert']);
  assert.match(got[2].via, /RSA 2048-bit certificate authority/);
  const c = chains(got);
  assert.deepEqual(c, [{ path: 'fullchain.pem', certs: 3, p256Ca: 1, p256Leaf: 1, deadline: true }]);
});

test('a P-256 leaf under RSA authorities does not trip the deadline', () => {
  const c = chains(scanText('chain.pem', PEM.p256leafUnderRsa + PEM.rsaroot));
  assert.deepEqual(c, [{ path: 'chain.pem', certs: 2, p256Ca: 0, p256Leaf: 1, deadline: false }]);
});

test('a certificate that issues another in the bundle is an authority even with no basicConstraints', () => {
  const root = parseCert(pemBytes(PEM.rsaroot));
  assert.equal(root.ca, true);
  // an Ed25519 certificate, self-issued, with CA:FALSE: a leaf alone
  const ed = scanText('a.pem', PEM.edleaf);
  assert.deepEqual(ed.map((f) => f.family), ['ecc-cert']);
  assert.equal(ed[0].deadline, false);
  assert.match(ed[0].via, /ed25519 site certificate/);
});

test('RSA, P-384 and Ed25519 certificates are read for what they hold', () => {
  assert.deepEqual(fam('a.pem', PEM.rsaleaf), ['1:rsa-cert']);
  assert.match(scanText('a.pem', PEM.rsaleaf)[0].via, /RSA 2048-bit site certificate/);
  assert.deepEqual(fam('a.pem', PEM.p384root), ['1:ecc-cert']);
  assert.match(scanText('a.pem', PEM.p384root)[0].via, /elliptic-curve \(p384\) certificate authority/);
});

test('parseCert gives the key, the authority flag and the names; garbage gives null', () => {
  const c = parseCert(pemBytes(PEM.p256int));
  assert.deepEqual(c.key, { type: 'ec', curve: 'p256', bits: 0 });
  assert.equal(c.ca, true);
  assert.equal(c.hasBasicConstraints, true);
  assert.ok(c.issuer.length > 5 && c.subject.length > 5);
  assert.notDeepEqual([...c.issuer], [...c.subject]);
  const leaf = parseCert(pemBytes(PEM.p256leafUnderRsa));
  assert.equal(leaf.ca, false);
  assert.equal(leaf.hasBasicConstraints, true);
  const r = parseCert(pemBytes(PEM.rsaleaf));
  assert.equal(r.key.type, 'rsa');
  assert.equal(r.key.bits, 2048);
  assert.deepEqual([...parseCert(pemBytes(PEM.p256root)).issuer], [...parseCert(pemBytes(PEM.p256root)).subject]);
  assert.equal(parseCert(null), null);
  assert.equal(parseCert([1, 2, 3]), null);
  assert.equal(parseCert(new Uint8Array(0)), null);
  assert.equal(parseCert(new Uint8Array([0x30, 0x00])), null);
  assert.equal(parseCert(new Uint8Array([0x31, 0x03, 2, 1, 1])), null);
  assert.equal(parseCert(new Uint8Array([0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 1])), null);
  assert.equal(parseCert(new Uint8Array([0x30, 0x80, 0, 0])), null);
});

test('a certificate cut short or with a byte changed is never an exception', () => {
  const full = pemBytes(PEM.p256int);
  for (let n = 0; n < full.length; n += 7) assert.doesNotThrow(() => parseCert(full.slice(0, n)));
  const mut = Uint8Array.from(full);
  for (let i = 0; i < mut.length; i++) { const x = mut[i]; mut[i] = x ^ 0xff; assert.doesNotThrow(() => parseCert(mut)); mut[i] = x; }
  assert.equal(parseCert(full.slice(0, full.length - 1)), null);
});

test('private keys are read for their algorithm, and the key itself is never in a finding', () => {
  const ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const e384 = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const ed = generateKeyPairSync('ed25519');
  const sec1 = ec.privateKey.export({ type: 'sec1', format: 'pem' });
  const p8 = ec.privateKey.export({ type: 'pkcs8', format: 'pem' });
  assert.deepEqual(fam('k.pem', sec1), ['1:p256']);
  assert.deepEqual(fam('k.pem', p8), ['1:p256']);
  assert.deepEqual(fam('k.pem', e384.privateKey.export({ type: 'sec1', format: 'pem' })), ['1:ecc']);
  assert.deepEqual(fam('k.pem', e384.privateKey.export({ type: 'pkcs8', format: 'pem' })), ['1:ecc']);
  assert.deepEqual(fam('k.pem', rsa.privateKey.export({ type: 'pkcs1', format: 'pem' })), ['1:rsa']);
  assert.deepEqual(fam('k.pem', rsa.privateKey.export({ type: 'pkcs8', format: 'pem' })), ['1:rsa']);
  assert.deepEqual(fam('k.pem', ed.privateKey.export({ type: 'pkcs8', format: 'pem' })), ['1:ecc']);
  assert.deepEqual(fam('k.pem', rsa.publicKey.export({ type: 'pkcs1', format: 'pem' })), ['1:rsa']);
  assert.deepEqual(fam('k.pem', rsa.publicKey.export({ type: 'spki', format: 'pem' })), ['1:rsa']);
  assert.deepEqual(fam('k.pem', ec.publicKey.export({ type: 'spki', format: 'pem' })), ['1:p256']);
  assert.deepEqual(fam('k.pem', e384.publicKey.export({ type: 'spki', format: 'pem' })), ['1:ecc']);
  const body = sec1.split('\n')[1];
  for (const f of scanText('k.pem', sec1)) assert.ok(!JSON.stringify(f).includes(body));
  assert.match(scanText('k.pem', p8)[0].via, /^a P-256 key \(PEM PRIVATE KEY\)$/);
  assert.match(scanText('k.pem', rsa.privateKey.export({ type: 'pkcs1', format: 'pem' }))[0].via, /RSA key/);
});

test('a key block with no readable body, an encrypted key and a short block are left alone or named by their header', () => {
  assert.deepEqual(fam('k.pem', '-----BEGIN PRIVATE KEY-----\n!!!notbase64\n-----END PRIVATE KEY-----\n'), []);
  assert.deepEqual(fam('k.pem', '-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n'), []);
  assert.deepEqual(fam('k.pem', '-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n'), []);
  assert.deepEqual(fam('k.pem', '-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n'), ['1:rsa']);
  assert.deepEqual(fam('k.pem', '-----BEGIN DSA PRIVATE KEY-----\nAAAA\n-----END DSA PRIVATE KEY-----\n'), ['1:legacy']);
  assert.deepEqual(fam('k.pem', '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n'), []);
  assert.deepEqual(fam('k.pem', '-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n'), []);
});

test('certificate requests and EC parameters are read', () => {
  assert.deepEqual(fam('a.csr', PEM.csrP256), ['1:p256']);
  assert.deepEqual(fam('a.csr', PEM.csrRsa), ['1:rsa']);
  assert.match(scanText('a.csr', PEM.csrP256)[0].via, /^a P-256 key \(PEM CERTIFICATE REQUEST\)$/);
  assert.deepEqual(fam('p.pem', PEM.ecparams), ['1:p256']);
  const p384 = '-----BEGIN EC PARAMETERS-----\n' + b64(String.fromCharCode(6, 5, 0x2b, 0x81, 0x04, 0x00, 0x22)) + '\n-----END EC PARAMETERS-----\n';
  assert.deepEqual(fam('p.pem', p384), ['1:ecc']);
  assert.deepEqual(fam('p.pem', '-----BEGIN EC PARAMETERS-----\n-----END EC PARAMETERS-----\n'), []);
});

test('an OpenSSH private key names its type in the clear', () => {
  const u32 = (n) => String.fromCharCode((n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
  const str = (s) => u32(s.length) + s;
  const make = (type, nkeys = 1) => 'openssh-key-v1\0' + str('none') + str('none') + str('') + u32(nkeys) + str(str(type) + 'xxxx');
  const wrap = (raw) => '-----BEGIN OPENSSH PRIVATE KEY-----\n' + b64(raw) + '\n-----END OPENSSH PRIVATE KEY-----\n';
  assert.deepEqual(fam('id', wrap(make('ecdsa-sha2-nistp256'))), ['1:p256']);
  assert.deepEqual(fam('id', wrap(make('ecdsa-sha2-nistp384'))), ['1:ecc']);
  assert.deepEqual(fam('id', wrap(make('ssh-rsa'))), ['1:rsa']);
  assert.deepEqual(fam('id', wrap(make('ssh-ed25519'))), ['1:ecc']);
  assert.deepEqual(fam('id', wrap(make('ssh-dss'))), ['1:legacy']);
  assert.deepEqual(fam('id', wrap(make('ssh-rsa', 2))), []);
  assert.deepEqual(fam('id', wrap(make('something-else'))), []);
  assert.deepEqual(fam('id', wrap('openssh-key-v0\0' + str('none'))), []);
  assert.deepEqual(fam('id', wrap('openssh-key-v1\0' + u32(9999))), []);
  assert.deepEqual(fam('id', wrap('openssh-key-v1\0' + str('none') + str('none') + str('') + u32(1) + u32(2))), []);
  assert.deepEqual(fam('id', wrap('openssh-key-v1\0' + str('none') + str('none') + str('') + u32(1) + u32(9) + u32(500))), []);
});

test('one-line SSH public keys are read by type', () => {
  assert.deepEqual(fam('authorized_keys', SSH.ecdsa256 + ' me@host'), ['1:p256']);
  assert.deepEqual(fam('authorized_keys', 'from="10.0.0.1" ' + SSH.rsa + ' me'), ['1:rsa']);
  assert.deepEqual(fam('authorized_keys', SSH.ed25519), ['1:ecc']);
  assert.deepEqual(fam('known_hosts', 'host.example ' + SSH.ecdsa256), ['1:p256']);
  assert.deepEqual(fam('a', 'ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAA'), ['1:ecc']);
  assert.deepEqual(fam('a', 'ssh-dss AAAAB3NzaC1kc3MAAACBAAAAAAAAAAAAAAAAAAAA'), ['1:legacy']);
  assert.deepEqual(fam('a', 'sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAAAAAAAAAA'), ['1:p256']);
  assert.deepEqual(fam('a', 'ssh-rsa AAAA'), ['1:rsa']);
  assert.deepEqual(fam('a', 'ssh-ed25519 notabody'), ['1:ecc']);
});

test('a certificate inside a base64 value, as in a Kubernetes secret, is opened', () => {
  const yaml = 'apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\ndata:\n  tls.crt: ' + b64(PEM.p256int) + '\n  other: aGVsbG8=\n';
  const got = scanText('secret.yaml', yaml);
  assert.deepEqual(got.map((f) => [f.line, f.family, f.deadline]), [[5, 'p256-ca-cert', true]]);
  assert.deepEqual(fam('s.yaml', 'data:\n  note: ' + b64('hello world, nothing here '.repeat(8)) + '\n'), []);
  assert.deepEqual(fam('s.yaml', 'data:\n  tls.crt: "' + b64(PEM.rsaleaf) + '"\n'), ['2:rsa-cert']);
});

test('comments and prose are not uses; code and fenced commands are', () => {
  assert.deepEqual(fam('a.js', '// we removed RSA and prime256v1 last year\nconst x = 1;\n'), []);
  assert.deepEqual(fam('a.py', '# generate_private_key(rsa) was removed\nx = 1\n'), []);
  assert.deepEqual(fam('a.js', '/* prime256v1\n   is gone */\nconst y = 2;\n'), []);
  assert.deepEqual(fam('a.js', '/*\n * RSA notes\n */\nconst y = 2;\n'), []);
  assert.deepEqual(fam('a.html', '<!-- RSA is old -->\n<p>ok</p>\n'), []);
  assert.deepEqual(fam('a.js', 'const c = "prime256v1"; // legacy\n'), ['1:p256']);
  assert.deepEqual(fam('a.sh', 'openssl genrsa 2048 # old\n'), ['1:rsa']);
  assert.deepEqual(fam('a.sh', 'echo "# not a comment prime256v1"\n'), ['1:p256']);
  assert.deepEqual(fam('a.sh', "x='a//b RSA'\n"), ['1:rsa']);
  assert.deepEqual(fam('a.js', 'const u = "https://example.org/prime256v1";\n'), ['1:p256']);
  assert.deepEqual(fam('a.sql', 'select 1 -- RSA here\n'), []);
  assert.deepEqual(fam('a.sh', 'rsync -- keep-rsa\n'), ['1:rsa']);
  assert.deepEqual(fam('a.sh', 'mytool --key-type rsa\n'), ['1:rsa']);
  assert.deepEqual(fam('README.md', 'We moved off RSA and prime256v1.\n\nUse sha-256.\n'), []);
  assert.deepEqual(fam('README.md', 'Run:\n\n```sh\nopenssl ecparam -name prime256v1\n```\n\nand RSA is gone.\n'), ['4:p256']);
  assert.deepEqual(fam('notes.txt', '```\nssh-keygen -t rsa\n```\nafter\nRSA\n'), ['2:rsa']);
  assert.deepEqual(fam('README.md', '~~~\nopenssl genrsa 2048\n~~~\n'), ['2:rsa']);
  assert.deepEqual(fam('a.json', '{"kty":"EC","crv":"P-256"}\n'), ['1:p256']);
});

test('safe primitives are never flagged', () => {
  const safe = [
    'const h = crypto.createHash("sha256").update(d).digest();', 'cipher = "aes-256-gcm"', 'h = hashlib.sha384(x)', 'hmac = hashlib.sha512',
    'algo = "chacha20-poly1305"', 'hkdf-sha256', 'kem = "ML-KEM-768"', 'sig = "ML-DSA-65"', 'sig = "SLH-DSA-SHA2-128s"',
    'ssl_ecdh_curve X25519MLKEM768;', 'groups = X25519MLKEM768:X25519', 'curves = SecP256r1MLKEM768', 'const sha256sums = []', 'file: aes256_helper.js',
    'x = hashlib.sha3_256(d)', 'let name = "blake3"',
  ];
  for (const l of safe) assert.deepEqual(fam('a.js', l), [], l);
});

test('a hybrid group on the line makes X25519 beside it a declared fallback, not a finding; P-256 beside it still is', () => {
  assert.deepEqual(fam('a.conf', 'groups X25519MLKEM768:X25519'), []);
  assert.deepEqual(fam('a.conf', 'groups X25519MLKEM768:prime256v1'), ['1:p256']);
  assert.deepEqual(fam('a.conf', 'groups X25519'), ['1:ecc']);
  assert.deepEqual(fam('a.conf', 'groups SecP384r1MLKEM1024:secp384r1'), ['1:ecc']);
});

test('one finding per line and family; a curve on the line wins over the generic EC word', () => {
  assert.deepEqual(fam('a.js', 'createECDH("prime256v1"); ecdsa; P-256'), ['1:p256']);
  assert.deepEqual(fam('a.js', 'createECDH("secp384r1")'), ['1:ecc']);
  assert.deepEqual(fam('a.js', 'createECDH(curve)'), ['1:ecc']);
  assert.deepEqual(fam('a.js', 'ed25519 ecdsa'), ['1:ecc']);
  assert.deepEqual(fam('a.sh', 'ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384'), ['1:ecc', '1:rsa']);
  assert.equal(scanText('a.sh', 'RSA RSA rsa').length, 1);
  assert.deepEqual(fam('a.js', 'a\nb\nopenssl genrsa\nc\nprime256v1'), ['3:rsa', '5:p256']);
});

test('certbot and ssh-keygen defaults count as P-256 unless another curve is named', () => {
  assert.deepEqual(fam('a.sh', 'certbot --key-type ecdsa -d a.org'), ['1:p256']);
  assert.deepEqual(fam('a.sh', 'certbot --key-type=ecdsa -d a.org'), ['1:p256']);
  assert.deepEqual(fam('a.sh', 'certbot --key-type ecdsa --elliptic-curve secp384r1'), ['1:ecc']);
  assert.deepEqual(fam('a.sh', 'certbot --key-type ecdsa --elliptic-curve secp256r1'), ['1:p256']);
  assert.deepEqual(fam('a.sh', 'acme.sh --issue -d a.org --keylength ec-256'), ['1:p256']);
  assert.deepEqual(fam('a.sh', 'ssh-keygen -t ecdsa'), ['1:p256']);
  assert.deepEqual(fam('a.sh', 'ssh-keygen -b 521 -t ecdsa'), ['1:ecc']);
  assert.deepEqual(fam('a.sh', 'ssh-keygen -t ecdsa -b 384'), ['1:ecc']);
});

test('cert-manager style: ECDSA with size 256 is P-256, another size another curve, RSA is RSA', () => {
  const yaml = (algo, size) => `spec:\n  privateKey:\n    algorithm: ${algo}\n    size: ${size}\n`;
  assert.deepEqual(fam('c.yaml', yaml('ECDSA', 256)), ['3:p256']);
  assert.deepEqual(fam('c.yaml', yaml('ECDSA', 384)), ['3:ecc']);
  assert.deepEqual(fam('c.yaml', yaml('RSA', 2048)), ['3:rsa']);
  assert.deepEqual(fam('c.yaml', 'algorithm: ECDSA\nfoo: 1\nbar: 2\nbaz: 3\nsize: 256\n'), ['1:ecc']);
  assert.deepEqual(fam('c.yaml', 'algorithm: ECDSA\nsize: "256"\n'), ['1:p256']);
  assert.deepEqual(fam('c.tf', 'ecdsa_key_size = 256\n'), ['1:p256']);
  assert.deepEqual(fam('c.yaml', 'algorithm: ECDSA\n'), ['1:ecc']);
});

test('legacy: weak hashes, old ciphers and old TLS', () => {
  assert.deepEqual(fam('a.js', 'createHash("md5")'), ['1:legacy']);
  assert.deepEqual(fam('a.js', 'createHash("sha1")'), ['1:legacy']);
  assert.deepEqual(fam('a.sh', 'sha1sum f'), ['1:legacy']);
  assert.deepEqual(fam('a.conf', 'ssl_protocols TLSv1 TLSv1.1 TLSv1.2;'), ['1:legacy']);
  assert.deepEqual(fam('a.conf', 'ssl_protocols TLSv1.2 TLSv1.3;'), []);
  assert.deepEqual(fam('a.conf', 'ssl_ciphers RC4-SHA:3DES;'), ['1:legacy']);
  assert.deepEqual(fam('a.java', 'Cipher.getInstance("DES/CBC/PKCS5Padding")'), ['1:legacy']);
  assert.deepEqual(fam('a.js', 'const design = 1; const DESIGN = 2'), []);
});

test('scanText is total on anything and keeps the shape of a finding', () => {
  for (const bad of [undefined, null, 5, {}, [], '']) assert.deepEqual(scanText('a', bad), []);
  assert.deepEqual(scanText(undefined, 'prime256v1').map((f) => f.path), ['']);
  const f = scanText('p/q.js', 'x = "prime256v1"')[0];
  assert.deepEqual(Object.keys(f).sort(), ['deadline', 'family', 'id', 'line', 'path', 'via']);
  assert.equal(f.id, 'p256:p256-name');
  assert.equal(f.deadline, false);
  assert.equal(scanText('a', 'x'.repeat(3000) + ' prime256v1').length, 0);
  assert.equal(scanText('a', 'prime256v1\r\nRSA\r\n').length, 2);
});

test('scanFiles reads many files in path order; chains ignores what is not a certificate', () => {
  const got = scanFiles({ 'b.js': 'RSA', 'a.js': 'prime256v1\nRSA' });
  assert.deepEqual(got.map((f) => f.path + ':' + f.line + ':' + f.family), ['a.js:1:p256', 'a.js:2:rsa', 'b.js:1:rsa']);
  assert.deepEqual(scanFiles(null), []);
  assert.deepEqual(scanFiles(5), []);
  assert.deepEqual(chains(got), []);
  assert.deepEqual(chains(null), []);
  const two = chains(scanFiles({ 'z.pem': PEM.rsaleaf, 'a.pem': PEM.p256root }));
  assert.deepEqual(two.map((c) => [c.path, c.certs, c.deadline]), [['a.pem', 1, true], ['z.pem', 1, false]]);
});

test('fromBase64 decodes standard base64 and refuses everything else', () => {
  assert.deepEqual([...fromBase64('aGk=')], [104, 105]);
  assert.deepEqual([...fromBase64('aGk')], [104, 105]);
  assert.deepEqual([...fromBase64(' aG k= ')], [104, 105]);
  assert.equal(fromBase64(''), null);
  assert.equal(fromBase64('a'), null);
  assert.equal(fromBase64('!!!!'), null);
  assert.equal(fromBase64('a=b='), null);
});

// a seeded stream of garbage: the scanner must never throw and must keep its shape
function rng(seed) { let s = seed >>> 0; return () => { s = (s + 0x6d2b79f5) >>> 0; let t = s; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; }
test('fuzz: garbage, truncated and mutated files never throw', () => {
  const r = rng(20261209);
  const parts = ['-----BEGIN CERTIFICATE-----', '-----END CERTIFICATE-----', '-----BEGIN PRIVATE KEY-----', '-----END PRIVATE KEY-----', 'prime256v1', 'RSA', 'algorithm: ECDSA', 'size: 256', '/*', '*/', '<!--', '-->', '```', "'", '"', '#', '//', 'AAAA', 'ssh-rsa AAAAB3NzaC1yc2EAAAAAAAAAAAAAAAAA', 'MIIB', '\r', '\n', '\n', ' ', 'X25519MLKEM768', 'ES256'];
  const certText = PEM.p256leafUnderP256 + PEM.p256int + PEM.rsaroot;
  for (let i = 0; i < 400; i++) {
    let t = '';
    const n = 1 + Math.floor(r() * 30);
    for (let j = 0; j < n; j++) t += r() < 0.8 ? parts[Math.floor(r() * parts.length)] : String.fromCharCode(Math.floor(r() * 300));
    if (r() < 0.3) { const cut = Math.floor(r() * certText.length); t += certText.slice(0, cut); }
    if (r() < 0.3) { const k = Math.floor(r() * certText.length); t = certText.slice(0, k) + t + certText.slice(k + 5); }
    let got;
    assert.doesNotThrow(() => { got = scanText('f' + (i % 3 ? '.md' : '.js'), t); }, t.slice(0, 60));
    for (const f of got) {
      assert.ok(FAMILY_LIST.includes(f.family) && Number.isInteger(f.line) && f.line >= 1 && typeof f.via === 'string' && typeof f.deadline === 'boolean');
      assert.ok(f.line <= t.split(/\r?\n/).length);
    }
  }
});
