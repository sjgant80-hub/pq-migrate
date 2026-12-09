// Repo templates, part C: Kubernetes, containers, SSH, OpenSSL scripts, issuance, and a decoy-only lab.
import { Doc } from './doc.mjs';
import { fill } from './filler.mjs';
import { sshLine } from './keys.mjs';
import { tlsSecretLeaf } from './certs.mjs';

export const REPOS_C = [
  {
    names: ['cluster-certs', 'k8s-cert-manager'],
    build(rng) {
      const c = new Doc('cert-manager/certificate.yaml');
      c.add(['apiVersion: cert-manager.io/v1', 'kind: Certificate', 'metadata:', '  name: web-tls', 'spec:', '  secretName: web-tls', ...fill(rng, 'yaml', 1), '  commonName: web.example.test']);
      c.plant('p256', '  privateKey: {algorithm: ECDSA, size: 256}');
      c.add(['  issuerRef:', '    name: internal-ca']);
      const i = new Doc('cert-manager/issuer.yaml');
      i.add(['apiVersion: cert-manager.io/v1', 'kind: Certificate', 'metadata:', '  name: legacy-tls', 'spec:', '  secretName: legacy-tls', '  commonName: legacy.example.test']);
      i.plant('rsa', '  privateKey: {algorithm: RSA, size: 2048}');
      const b = new Doc('cert-manager/certificate-b.yaml');
      b.add(['apiVersion: cert-manager.io/v1', 'kind: Certificate', 'metadata:', '  name: partner-tls', 'spec:', '  secretName: partner-tls']);
      b.plant('ecc', '  privateKey: {algorithm: ECDSA, size: 384}');
      const s = new Doc('cert-manager/secret.yaml');
      const leaf = tlsSecretLeaf(rng, rng.pick(['p256', 'rsa', 'p384']));
      s.add(['apiVersion: v1', 'kind: Secret', 'metadata:', '  name: web-tls-copy', 'type: kubernetes.io/tls', 'data:']);
      s.plant(leaf.family, `  tls.crt: ${leaf.b64}`);
      s.add(['  tls.key: ""']);
      return [c, i, b, s];
    },
  },
  {
    names: ['docker-stack', 'container-platform'],
    build(rng) {
      const d = new Doc('Dockerfile');
      d.add(['FROM alpine:3.20', 'RUN apk add --no-cache openssl', ...fill(rng, 'dk', 1)]);
      d.plant('p256', 'RUN openssl ecparam -name prime256v1 -genkey -noout -out /run/tls.key');
      d.add(['CMD ["/usr/local/bin/app"]']);
      const y = new Doc('docker-compose.yml');
      y.add(['services:', '  app:', '    image: app:latest', '    environment:', ...fill(rng, 'yaml', 1)]);
      y.plant('rsa', '      TLS_KEY_ALGORITHM: RSA');
      y.add(['      LOG_LEVEL: info']);
      const m = new Doc('Makefile');
      m.add(fill(rng, 'mk', 2).slice(0, 2));
      m.add(['ca.key:']);
      m.plant('rsa', '\topenssl genrsa -out ca.key 2048');
      m.add(['checksums:']);
      m.plant('legacy', '\tmd5sum dist/*.tar.gz > dist/MD5SUMS');
      m.decoy('SHA-256 checksum file, safe', '\tsha256sum dist/*.tar.gz > dist/SHA256SUMS');
      return [d, y, m];
    },
  },
  {
    names: ['bastion-ssh', 'ssh-gateway'],
    build(rng) {
      const a = new Doc('ssh/authorized_keys');
      a.add(['# keys rotated quarterly', ...fill(rng, 'conf', 1).slice(0, 0)]);
      a.plant('p256', sshLine(rng, 'ecdsa256', 'ops@bastion'));
      a.plant('rsa', sshLine(rng, 'rsa', 'ci@runner'));
      a.plant('ecc', sshLine(rng, 'ed25519', 'alice@laptop'));
      const c = new Doc('ssh/sshd_config.notes');
      c.add(['# sshd notes', 'Port 22']);
      c.decoy('prose about a removed primitive, not a use', '# ssh-rsa host keys were removed in 2024; do not restore them');
      return [a, c];
    },
  },
  {
    names: ['openssl-scripts', 'pki-scripts'],
    build(rng) {
      const cnf = new Doc('openssl.cnf');
      cnf.add(['[ req ]', 'distinguished_name = dn', ...fill(rng, 'ini', 1)]);
      cnf.plant('rsa', 'default_bits = 2048');
      cnf.plant('legacy', 'default_md = md5');
      cnf.decoy('SHA-256 default digest, safe', 'default_md = sha256');
      cnf.add(['[ dn ]', 'CN = web.example.test']);
      const sh = new Doc('scripts/rotate.sh');
      sh.add(['#!/bin/sh', 'set -eu', 'OUT="${1:-out}"', 'mkdir -p "$OUT"']);
      sh.plant('p256', 'openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$OUT/key.pem"');
      sh.add(['openssl req -new -key "$OUT/key.pem" -subj "/CN=web" -out "$OUT/req.csr"']);
      sh.plant('legacy', 'openssl dgst -sha1 -sign "$OUT/key.pem" -out "$OUT/sig.bin" "$OUT/msg.txt"');
      return [cnf, sh];
    },
  },
  {
    names: ['issuer-py', 'ca-tools-python'],
    build(rng) {
      const csr = new Doc('issuer/csr.py');
      csr.add(['from cryptography.hazmat.primitives.asymmetric import ec', ...fill(rng, 'py', 1)]);
      csr.plant('ecc', 'key = ec.generate_private_key(ec.SECP384R1())');
      csr.add(['print(key)']);
      const root = new Doc('issuer/root.py');
      root.add(['from cryptography.hazmat.primitives.asymmetric import rsa', ...fill(rng, 'py', 1)]);
      root.plant('rsa', 'key = rsa.generate_private_key(public_exponent=65537, key_size=4096)');
      const leaf = new Doc('issuer/leaf.py');
      leaf.add(['from cryptography.hazmat.primitives.asymmetric import ec', ...fill(rng, 'py', 1)]);
      leaf.plant('p256', 'key = ec.generate_private_key(ec.SECP256R1())');
      leaf.decoy('SHA-256 signing hash, safe', 'builder.sign(key, hashes.SHA256())');
      return [csr, root, leaf];
    },
  },
  {
    names: ['pqc-lab', 'post-quantum-notes'],
    build(rng) {
      const r = new Doc('README.md');
      r.add(['# pqc lab', 'Experiments with post-quantum primitives.', '']);
      r.decoy('prose sentence about a removed primitive, not a use', 'We removed RSA from the handshake experiments in March.');
      r.decoy('prose sentence about a post-quantum primitive, not a use', 'ML-KEM-768 is the candidate we keep testing.');
      const k = new Doc('kem.py');
      k.add(['# key encapsulation experiments']);
      k.decoy('ML-KEM-768 is a post-quantum KEM, safe', 'KEM = "ML-KEM-768"');
      const s = new Doc('sig.py');
      s.add(['# signature experiments']);
      s.decoy('ML-DSA-65 is a post-quantum signature, safe', 'SIG = "ML-DSA-65"');
      s.decoy('SLH-DSA is a post-quantum signature, safe', 'HASH_SIG = "SLH-DSA-SHA2-128s"');
      const h = new Doc('names_sha256.py');
      h.add(['# caches keyed by digest']);
      h.decoy('variable name contains sha256 but is a plain dict', 'sha256_digest_cache = {}');
      const t = new Doc('aes256.toml');
      t.add(['[cipher]']);
      t.decoy('AES-256-GCM, safe', 'name = "aes256-gcm"');
      const p = new Doc('certs/placeholder.pem');
      p.add(['# placeholder: paste your certificate here']);
      p.decoy('PEM-looking header with no key body, placeholder only', '-----BEGIN CERTIFICATE-----');
      p.add(['<paste certificate body>', '-----END CERTIFICATE-----']);
      return [r, k, s, h, t, p];
    },
  },
  {
    names: ['ci-pipelines', 'release-automation'],
    build(rng) {
      const w = new Doc('.github/workflows/release.yml');
      w.add(['name: release', 'on:', '  push:', '    tags: ["v*"]', 'jobs:', '  sign:', '    runs-on: ubuntu-latest', '    steps:', '      - uses: actions/checkout@v4', ...fill(rng, 'yaml', 1)]);
      w.plant('p256', '        run: openssl ecparam -name prime256v1 -genkey -noout -out release.key');
      w.plant('ecc', '        run: ssh-keygen -t ed25519 -f ops_key -N ""');
      w.plant('rsa', '        run: openssl req -newkey rsa:2048 -nodes -keyout rsa.key -out rsa.csr -subj /CN=ci');
      w.decoy('SHA-256 checksum of artifacts, safe', '        run: sha256sum dist/* > SHA256SUMS');
      const t = new Doc('traefik.yml');
      t.add(['tls:', '  options:', '    default:', '      curvePreferences:']);
      t.plant('p256', '        - P-256');
      t.plant('legacy', '      minVersion: VersionTLS10');
      return [w, t];
    },
  },
];
