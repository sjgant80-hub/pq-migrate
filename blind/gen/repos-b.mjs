// Repo templates, part B: web crypto, JWKS, Terraform, Ansible, and edge/proxy configs.
import { Doc } from './doc.mjs';
import { fill } from './filler.mjs';

export const REPOS_B = [
  {
    names: ['web-crypto-app', 'browser-keys-js'],
    build(rng) {
      const k = new Doc('app/keygen.js');
      k.add(['// browser key generation', ...fill(rng, 'js', 2), 'async function makeKeys() {']);
      k.plant('p256', rng.pick(["  const alg = { name: 'ECDSA', namedCurve: 'P-256' };", "  const alg = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' };"]));
      k.add(['  return crypto.subtle.generateKey(alg, true, ["sign", "verify"]);', '}']);
      const r = new Doc('app/rsa.js');
      r.add(['// legacy signing path', 'async function makeRsa() {']);
      r.plant('rsa', "  const rsaAlg = { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, hash: 'SHA-256' };");
      r.add(['  return crypto.subtle.generateKey(rsaAlg, true, ["sign", "verify"]);', '}']);
      const c = new Doc('app/curves.js');
      c.add(fill(rng, 'js', 2));
      c.plant('ecc', "const agree = { name: 'ECDH', namedCurve: 'P-521' };");
      c.add(fill(rng, 'js', 1));
      const p = new Doc('app/pq.js');
      p.add(['// post-quantum roadmap notes']);
      p.decoy('ML-KEM-768 is a post-quantum KEM, safe', "const kem = 'ML-KEM-768';");
      p.decoy('ML-DSA-65 is a post-quantum signature, safe', "const sig = 'ML-DSA-65';");
      p.decoy('X25519MLKEM768 is a hybrid post-quantum TLS group, safe', "const group = 'X25519MLKEM768';");
      p.decoy('SLH-DSA is a post-quantum signature, safe', "const stateless = 'SLH-DSA-SHA2-128s';");
      return [k, r, c, p];
    },
  },
  {
    names: ['jwks-service', 'identity-keys'],
    build(rng) {
      const j = new Doc('config/jwks.json');
      j.add(['{', '  "keys": [', '    {', '      "kty": "EC",', '      "kid": "ec-2026",', '      "use": "sig",']);
      j.plant('p256', '      "crv": "P-256",');
      j.add(['      "x": "HnQ2wq3x0V7K1mN0rZs0bI2oq0pG3fS9kq4mZ1uYj2I",', '      "y": "t0j8nQb3eL4hZ7rX1cV6pS2wM9aG5kD0oF3yI8uN1sE"', '    },', '    {', '      "kty": "RSA",']);
      j.plant('rsa', '      "alg": "RS256",');
      j.add(['      "kid": "rsa-2026",', '      "n": "rR2uY9oK1pE7zQ3tL8mV0aB6cH4jX5wS2dF9gN1kP7iU3yT6rE0wQ8sA2zX4cV5b", ', '      "e": "AQAB"', '    },', '    {', '      "kty": "OKP",', '      "kid": "ed-2026",']);
      j.plant('ecc', '      "crv": "Ed25519",');
      j.add(['      "x": "9bQ3kZ1tR7wY2pL6vC0nM4hJ8fD5sG3aX1eI7uO0yK2"', '    }', '  ]', '}']);
      const a = new Doc('auth/issue.py');
      a.add(['import jwt', 'def issue_ec(claims, key):', ...fill(rng, 'py', 1)]);
      a.plant('p256', '    return jwt.encode(claims, key, algorithm="ES256")');
      a.add(['def issue_rsa(claims, key):']);
      a.plant('rsa', '    return jwt.encode(claims, key, algorithm="RS256")');
      a.decoy('HS256 is an HMAC over SHA-256, safe', '    return jwt.encode(claims, shared, algorithm="HS256")');
      return [j, a];
    },
  },
  {
    names: ['network-tf', 'infra-terraform'],
    build(rng) {
      const m = new Doc('main.tf');
      m.add(['resource "tls_private_key" "edge" {', '  algorithm   = "ECDSA"', ...fill(rng, 'hcl', 1)]);
      m.plant('p256', rng.pick(['  ecdsa_curve = "P256"', '  ecdsa_curve = "P256" # matches the gateway']));
      m.add(['}']);
      const c = new Doc('certs.tf');
      c.add(['resource "tls_private_key" "legacy" {']);
      c.plant('rsa', '  algorithm = "RSA"');
      c.add(['  rsa_bits  = 2048', '}']);
      const g = new Doc('gcp.tf');
      g.add(['resource "tls_private_key" "partner" {', '  algorithm   = "ECDSA"']);
      g.plant('ecc', '  ecdsa_curve = "P384"');
      g.add(['}']);
      const v = new Doc('variables.tf');
      v.add(['variable "region" {', '  default = "eu-west-2"', '}']);
      v.decoy('prose note about a removed primitive, not a use', 'variable "note" { default = "we dropped RSA in v3, keep this for history" }');
      return [m, c, g, v];
    },
  },
  {
    names: ['hardening-ansible', 'host-baseline'],
    build(rng) {
      const s = new Doc('roles/ssh/tasks/main.yml');
      s.add(['- name: host ecdsa key', '  block:', ...fill(rng, 'yaml', 1)]);
      s.plant('p256', '    cmd: ssh-keygen -t ecdsa -b 256 -f /etc/ssh/ssh_host_ecdsa_key -N ""');
      s.add(['  when: ansible_facts.os_family != "Windows"']);
      const r = new Doc('roles/ssh/tasks/rsa.yml');
      r.add(['- name: host rsa key', '  block:']);
      r.plant('rsa', '    cmd: ssh-keygen -t rsa -b 4096 -f /etc/ssh/ssh_host_rsa_key -N ""');
      const e = new Doc('roles/ssh/tasks/ed.yml');
      e.add(['- name: host ed key', '  block:']);
      e.plant('ecc', '    cmd: ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N ""');
      const w = new Doc('roles/web/tasks/tls.yml');
      w.add(['- name: web tls', '  template:', ...fill(rng, 'yaml', 1)]);
      w.plant('legacy', '  ssl_protocols: TLSv1 TLSv1.1 TLSv1.2;');
      w.add(['  notify: reload web']);
      return [s, r, e, w];
    },
  },
  {
    names: ['nginx-edge', 'edge-nginx'],
    build(rng) {
      const n = new Doc('nginx.conf');
      n.add(['worker_processes auto;', 'http {', ...fill(rng, 'conf', 1), '    server {', '        listen 443 ssl;']);
      n.plant('p256', '        ssl_ecdh_curve prime256v1:secp384r1;');
      n.add(['        server_name edge.example.test;', '    }', '}']);
      const l = new Doc('conf.d/legacy.conf');
      l.add(['server {', '    listen 8443 ssl;']);
      l.plant('legacy', '    ssl_protocols TLSv1 TLSv1.1;');
      l.add(['}']);
      const h = new Doc('conf.d/hybrid.conf');
      h.add(['server {', '    listen 9443 ssl;']);
      h.decoy('hybrid post-quantum group, safe', '    ssl_ecdh_curve X25519MLKEM768:X25519;');
      h.add(['}']);
      return [n, l, h];
    },
  },
  {
    names: ['apache-front', 'httpd-front'],
    build(rng) {
      const s = new Doc('conf/httpd-ssl.conf');
      s.add(['Listen 443', '<VirtualHost *:443>', ...fill(rng, 'conf', 1), '    SSLEngine on']);
      s.plant('p256', '    SSLOpenSSLConfCmd ECDHParameters prime256v1');
      s.plant('legacy', '    SSLProtocol -all +TLSv1 +TLSv1.1');
      s.decoy('TLS 1.3 AEAD suite, safe', '    SSLCipherSuite TLS_AES_256_GCM_SHA384');
      s.add(['</VirtualHost>']);
      const k = new Doc('conf/rsa-kex.conf');
      k.add(['# legacy vhost', '<VirtualHost *:8443>']);
      k.plant('rsa', '    SSLCipherSuite TLS_RSA_WITH_AES_128_GCM_SHA256');
      k.add(['</VirtualHost>']);
      return [s, k];
    },
  },
  {
    names: ['lb-haproxy', 'haproxy-edge'],
    build(rng) {
      const c = new Doc('haproxy.cfg');
      c.add(['global', '    daemon', ...fill(rng, 'conf', 1), '', 'frontend fe_https']);
      c.plant('p256', '    bind :443 ssl crt /etc/ssl/edge.pem curves secp256r1');
      c.add(['    default_backend be_app', '']);
      c.plant('rsa', '    ssl-default-bind-ciphers TLS_RSA_WITH_AES_128_GCM_SHA256');
      c.plant('legacy', '    ssl-default-bind-options ssl-min-ver TLSv1');
      c.decoy('AEAD cipher, safe', '    # ChaCha20-Poly1305 kept for mobile clients');
      return [c];
    },
  },
  {
    names: ['mesh-envoy', 'envoy-mesh'],
    build(rng) {
      const e = new Doc('envoy.yaml');
      e.add(['static_resources:', '  listeners:', '  - name: https', ...fill(rng, 'yaml', 1), '    tls_context:']);
      e.plant('p256', '          ecdh_curves: [ P-256 ]');
      e.plant('legacy', '          tls_minimum_protocol_version: TLSv1_0');
      e.plant('rsa', '          cipher_suites: [ TLS_RSA_WITH_AES_256_GCM_SHA384 ]');
      e.decoy('ChaCha20 cipher preference, safe', '          # ChaCha20-Poly1305 preferred on phones');
      return [e];
    },
  },
  {
    names: ['sites-caddy', 'caddy-edge'],
    build(rng) {
      const c = new Doc('Caddyfile');
      c.add(['# sites', 'a.example.test {', '    tls {']);
      c.plant('p256', '        key_type p256');
      c.add(['    }', '    reverse_proxy app:8080', '}', '', 'b.example.test {', '    tls {']);
      c.plant('rsa', '        key_type rsa2048');
      c.add(['    }', '}', '', 'c.example.test {', '    tls {']);
      c.plant('ecc', '        key_type ed25519');
      c.add(['    }', '}', ...fill(rng, 'conf', 1)]);
      return [c];
    },
  },
];
