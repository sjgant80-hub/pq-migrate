// Repo templates, part A: application code in JS, Python, Go, Java, Rust, C#, C, Ruby, PHP.
import { Doc } from './doc.mjs';
import { fill } from './filler.mjs';

const curve = (rng) => rng.pick(['prime256v1', 'secp256r1']);

export const REPOS_A = [
  {
    names: ['edge-gateway', 'gateway-node', 'api-edge-js'],
    build(rng) {
      const t = new Doc('src/tls.js');
      t.add(fill(rng, 'js', rng.range(2, 7)));
      t.plant('p256', `const ecdh = crypto.createECDH('${curve(rng)}');`);
      t.add(fill(rng, 'js', 2));
      t.decoy('SHA-256 used as a digest, not a key or certificate use', "const etag = crypto.createHash('sha256').update(body).digest('hex');");
      const j = new Doc('src/jwt.js');
      j.add(fill(rng, 'js', rng.range(3, 6)));
      j.plant('p256', "  algorithms: ['ES256'],");
      j.add(fill(rng, 'js', 3));
      const l = new Doc('src/legacy-jwt.js');
      l.add(fill(rng, 'js', 2));
      l.plant('rsa', "const pair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });");
      l.add(fill(rng, 'js', 1));
      l.plant('legacy', "const oldDigest = crypto.createHash('md5').update(blob).digest('hex');");
      const a = new Doc('src/aead.js');
      a.add(fill(rng, 'js', 2));
      a.decoy('AES-256-GCM is a safe symmetric AEAD', "const cipher = 'aes-256-gcm';");
      a.decoy('ChaCha20-Poly1305 is a safe AEAD', "const alt = 'chacha20-poly1305';");
      a.decoy('HKDF with SHA-256 is safe', "const okm = hkdf('sha256', ikm, salt, info, 32);");
      return [t, j, l, a];
    },
  },
  {
    names: ['billing-py', 'invoice-service-py', 'ledger-py'],
    build(rng) {
      const k = new Doc('billing/keys.py');
      k.add(['from cryptography.hazmat.primitives.asymmetric import ec', ...fill(rng, 'py', rng.range(1, 4))]);
      k.plant('p256', rng.pick(['key = ec.generate_private_key(ec.SECP256R1())', 'key = ec.generate_private_key(curve=ec.SECP256R1())']));
      k.add(fill(rng, 'py', 2));
      const s = new Doc('billing/sign.py');
      s.add(fill(rng, 'py', rng.range(2, 5)));
      s.plant('rsa', 'pk = rsa.generate_private_key(public_exponent=65537, key_size=2048)');
      s.add(fill(rng, 'py', 2));
      const c = new Doc('billing/checksum.py');
      c.add(fill(rng, 'py', 3));
      c.plant('legacy', 'digest = hashlib.md5(payload).hexdigest()');
      c.add(fill(rng, 'py', 1));
      c.decoy('SHA-256 digest of a payload, safe', 'strong = hashlib.sha256(payload).hexdigest()');
      const r = new Doc('docs/README.md');
      r.add(['# billing', 'Invoices, credits and refunds.', '']);
      r.decoy('prose sentence about a removed primitive, not a use', 'In 3.0 we removed RSA signing from the default path.');
      r.add(['', 'See the runbook for on-call steps.']);
      return [k, s, c, r];
    },
  },
  {
    names: ['edge-proxy-go', 'proxy-go-service'],
    build(rng) {
      const m = new Doc('cmd/proxy/main.go');
      m.add(['package main', '', 'import (', '\t"log"', ')', '', ...fill(rng, 'go', 2)]);
      m.plant('p256', `\tkey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)`);
      m.add(fill(rng, 'go', 2));
      m.decoy('SHA-256 of the request body, safe', '\tsum := sha256.Sum256(body)');
      const t = new Doc('internal/tlsconf/conf.go');
      t.add(['package tlsconf', '', 'import "crypto/tls"', '', 'func Config() *tls.Config {', '\treturn &tls.Config{']);
      t.plant('ecc', '\t\tCurvePreferences: []tls.CurveID{tls.CurveP384},');
      t.add(['\t}', '}']);
      const r = new Doc('internal/keys/rsa.go');
      r.add(['package keys', '', 'import "crypto/rand"', ...fill(rng, 'go', 1)]);
      r.plant('rsa', '\tk, err := rsa.GenerateKey(rand.Reader, 2048)');
      r.add(['\t_ = k', '\t_ = err']);
      const a = new Doc('internal/keys/aes.go');
      a.add(['package keys', '']);
      a.decoy('AES-256 with GCM is safe', '\tblock, _ := aes.NewCipher(key32) // AES-256, used with GCM');
      return [m, t, r, a];
    },
  },
  {
    names: ['ledger-java', 'core-ledger-jvm'],
    build(rng) {
      const k = new Doc('src/main/java/ledger/KeySetup.java');
      k.add(['package ledger;', 'import java.security.*;', 'import java.security.spec.*;', 'class KeySetup {', ...fill(rng, 'java', 2)]);
      k.plant('p256', `        kpg.initialize(new ECGenParameterSpec("${curve(rng)}"));`);
      k.add(['    }', '}']);
      const l = new Doc('src/main/java/ledger/Legacy.java');
      l.add(['package ledger;', 'import javax.crypto.*;', 'class Legacy {', ...fill(rng, 'java', 1)]);
      l.plant('legacy', '    Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");');
      l.add(fill(rng, 'java', 1));
      l.plant('legacy', '    MessageDigest md = MessageDigest.getInstance("SHA-1");');
      l.add(['}']);
      const w = new Doc('src/main/java/ledger/RsaWrap.java');
      w.add(['package ledger;', 'import java.security.*;', 'class RsaWrap {', ...fill(rng, 'java', 2)]);
      w.plant('rsa', '    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");');
      w.add(['    }', '}']);
      const d = new Doc('src/main/java/ledger/Digest.java');
      d.add(['package ledger;', 'class Digest {']);
      d.decoy('SHA-256 digest, safe', '    MessageDigest md = MessageDigest.getInstance("SHA-256");');
      d.add(['}']);
      const kt = new Doc('src/main/kotlin/ledger/WalletKeys.kt');
      kt.add(['package ledger', 'import java.security.KeyPairGenerator', 'import java.security.spec.ECGenParameterSpec', 'object WalletKeys {', ...fill(rng, 'kt', 1), '    fun make() {', '        val kpg = KeyPairGenerator.getInstance("EC")']);
      kt.plant('p256', `        kpg.initialize(ECGenParameterSpec("${curve(rng)}"))`);
      kt.plant('rsa', '        val oaep = javax.crypto.Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")');
      kt.add(['    }', '}']);
      return [k, l, w, d, kt];
    },
  },
  {
    names: ['signer-rust', 'rs-signing-core'],
    build(rng) {
      const s = new Doc('src/sign.rs');
      s.add(['use ring::signature;', '', ...fill(rng, 'rs', rng.range(1, 3))]);
      s.plant('p256', 'static ALG: &signature::EcdsaSigningAlgorithm = &signature::ECDSA_P256_SHA256_ASN1_SIGNING;');
      s.add(fill(rng, 'rs', 1));
      const v = new Doc('src/verify.rs');
      v.add(['use ring::signature;', ...fill(rng, 'rs', 2)]);
      v.plant('rsa', 'static RSA: &signature::RsaParameters = &signature::RSA_PKCS1_2048_8192_SHA256;');
      const e = new Doc('src/edsig.rs');
      e.add(fill(rng, 'rs', 2));
      e.plant('ecc', 'use ed25519_dalek::SigningKey;');
      const c = new Doc('Cargo.toml');
      c.add(['[package]', 'name = "signer"', 'version = "0.4.0"', '', '[dependencies]']);
      c.decoy('SHA-2 hashing crate, safe', 'sha2 = "0.10"');
      c.decoy('AES-GCM crate, safe', 'aes-gcm = "0.10"');
      return [s, v, e, c];
    },
  },
  {
    names: ['portal-dotnet', 'portal-csharp'],
    build(rng) {
      const k = new Doc('Portal/Keys.cs');
      k.add(['using System.Security.Cryptography;', 'namespace Portal;', 'public static class Keys {', ...fill(rng, 'cs', 2)]);
      k.plant('p256', '    using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);');
      k.add(['}']);
      const s = new Doc('Portal/Sign.cs');
      s.add(['using System.Security.Cryptography;', 'namespace Portal;', 'public static class Sign {', ...fill(rng, 'cs', 1)]);
      s.plant('rsa', '    using var rsa = RSA.Create(2048);');
      s.add(['}']);
      const l = new Doc('Portal/Legacy.cs');
      l.add(['using System.Security.Cryptography;', 'namespace Portal;', 'public static class Legacy {']);
      l.plant('legacy', '    using var md5 = MD5.Create();');
      l.plant('legacy', '    var tdes = new TripleDESCryptoServiceProvider();');
      l.add(['}']);
      const h = new Doc('Portal/Hash.cs');
      h.add(['namespace Portal;', 'public static class Hash {']);
      h.decoy('SHA-256 hashing, safe', '    var digest = SHA256.HashData(bytes);');
      h.add(['}']);
      const a = new Doc('Portal/Cipher.cs');
      a.add(['namespace Portal;', 'public static class Cipher {']);
      a.decoy('AES-GCM with a 256-bit key, safe', '    var aes = new AesGcm(key32);');
      a.add(['}']);
      return [k, s, l, h, a];
    },
  },
  {
    names: ['openssl-tool-c', 'native-crypto-c'],
    build(rng) {
      const e = new Doc('src/ec.c');
      e.add(['#include <openssl/ec.h>', '#include <openssl/obj_mac.h>', 'int make_group(void) {', ...fill(rng, 'c', 1)]);
      e.plant('p256', '    EC_GROUP *g = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);');
      e.add(['    return g != NULL;', '}']);
      const r = new Doc('src/rsa.c');
      r.add(['#include <openssl/rsa.h>', 'int make_rsa(RSA *rsa, BIGNUM *e) {', ...fill(rng, 'c', 2)]);
      r.plant('rsa', '    RSA_generate_key_ex(rsa, 3072, e, NULL);');
      r.add(['    return 1;', '}']);
      const l = new Doc('src/legacy.c');
      l.add(['#include <openssl/evp.h>', 'void legacy(void) {']);
      l.plant('legacy', '    const EVP_CIPHER *c = EVP_des_ede3_cbc();');
      l.add(fill(rng, 'c', 1));
      l.plant('legacy', '    const EVP_CIPHER *rc = EVP_rc4();');
      l.add(['}']);
      const h = new Doc('src/hash.c');
      h.add(['#include <openssl/evp.h>', 'void digest(void) {']);
      h.decoy('SHA-512 digest, safe', '    const EVP_MD *md = EVP_sha512();');
      h.add(['}']);
      return [e, r, l, h];
    },
  },
  {
    names: ['webhooks-ruby', 'hooks-rb'],
    build(rng) {
      const s = new Doc('lib/signer.rb');
      s.add(['require "openssl"', 'module Hooks', ...fill(rng, 'rb', 2)]);
      s.plant('p256', "    key = OpenSSL::PKey::EC.generate('prime256v1')");
      s.add(['  end', 'end']);
      const l = new Doc('lib/legacy_sig.rb');
      l.add(['require "openssl"', 'module Hooks']);
      l.plant('legacy', '  def self.old(body) = OpenSSL::Digest::MD5.hexdigest(body)');
      l.add(['end']);
      const r = new Doc('lib/rsa_pair.rb');
      r.add(['require "openssl"', 'module Hooks', ...fill(rng, 'rb', 1)]);
      r.plant('rsa', '  rsa = OpenSSL::PKey::RSA.new(4096)');
      r.add(['end']);
      const m = new Doc('lib/hmac.rb');
      m.add(['require "openssl"', 'module Hooks']);
      m.decoy('HMAC-SHA256 for webhook bodies, safe', "  def self.sig(body) = OpenSSL::HMAC.hexdigest('SHA256', secret, body)");
      m.add(['end']);
      return [s, l, r, m];
    },
  },
  {
    names: ['storefront-php', 'shop-php'],
    build(rng) {
      const k = new Doc('src/Crypto/Keys.php');
      k.add(['<?php', 'namespace App\\Crypto;', 'final class Keys {', ...fill(rng, 'php', 1), '    public static function config(): array {', '        return [']);
      k.plant('p256', `            'curve_name' => '${curve(rng)}',`);
      k.add(['        ];', '    }', '}']);
      const r = new Doc('src/Crypto/Rsa.php');
      r.add(['<?php', 'namespace App\\Crypto;', 'final class Rsa {', '    public static function config(): array {', '        return [']);
      r.plant('rsa', '            \'private_key_type\' => OPENSSL_KEYTYPE_RSA,');
      r.add(['            \'private_key_bits\' => 2048,', '        ];', '    }', '}']);
      const l = new Doc('src/Crypto/Legacy.php');
      l.add(['<?php', 'namespace App\\Crypto;', 'final class Legacy {']);
      l.plant('legacy', "    public static function old($d, $k, $iv) { return openssl_encrypt($d, 'des-ede3-cbc', $k, 0, $iv); }");
      l.add(['}']);
      const c = new Doc('src/Crypto/Cipher.php');
      c.add(['<?php', 'namespace App\\Crypto;', 'final class Cipher {']);
      c.decoy('AES-256-GCM, safe', "    public static function seal($d, $k, $iv) { return openssl_encrypt($d, 'aes-256-gcm', $k, 0, $iv, $tag); }");
      c.add(['}']);
      return [k, r, l, c];
    },
  },
];
