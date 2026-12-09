// rules-config.mjs — service configuration, declarative resources and dependency manifests. TLS settings of servers and
// proxies (nginx, Apache, HAProxy, Envoy, Traefik, Caddy, ingress-nginx, Istio, PostgreSQL, MySQL, Redis, Kafka, Spring,
// Tomcat, MongoDB, RabbitMQ, Consul, Vault), certificates and keys declared as resources (cert-manager, Kubernetes,
// Terraform, CloudFormation, Ansible, cloud KMS, Vault), password hashes and JSON Web Keys written into configuration,
// and the single-purpose crypto libraries a manifest declares. Then the shapes trust takes beyond code: lockfiles and
// checksum files (go.sum, Pipfile.lock, flake.lock, pubspec.lock, Podfile.lock, mix.lock, Gemfile.lock, composer.lock,
// NuGet and Deno locks, Gradle verification metadata, SHA256SUMS), settings templates (.env.example) and settings named
// with a prefix of their own, .NET and Java settings (appsettings.json, web.config machineKey, Spring, Keycloak realms,
// OAuth and OIDC clients), XML Signature and Encryption algorithm URIs and SAML metadata, and template values (a value a
// template fills in is nothing unless a literal default sits beside it). The nginx and Apache directives that name a
// checksum, cipher or key: secure links (MD5, or the HMAC secure_link_hmac names), digest authentication, TLS signature
// algorithms, session ticket keys, the ACME certificates nginx and mod_md ask for, mod_session_crypto's cipher.
//   { NAME, applies(kind, path), RULES: [[regex (global), fn(match, text, index, path) → [[primitive, axis, via], ...]], ...] }
// It reads a setting with its value, never a bare word: a TLS key must name a protocol, a cipher or a group, a certificate
// key must name a file, a library must sit in a dependencies section. A key is read in every spelling (snake_case,
// kebab-case, camelCase, dotted Java properties, a prefix of the application's own) and a setting under a UI, help,
// example or ban-list block, or named for one, is a label.
// Every table is plain words split when it loads, and every lookup is a Map, so no word reads as a use of this file.
import { table, aesOf, cipherOf, HASHES, HMACS } from './lexicon.mjs';

export const NAME = 'config';

const C = 'confidentiality', I = 'integrity', ID = 'identity';
const map = (spec) => new Map(Object.entries(table(spec)));
const base = (path) => String(path).replace(/\\/g, '/').split('/').pop().toLowerCase();
const norm = (s) => String(s).trim().toLowerCase().replace(/[-_.]+/g, '-');
const nk = (s) => String(s).toLowerCase().replace(/[-_]/g, '');
// the text before i on its line (at most 300 characters), and how deep a line sits (the "- " of a list item counts)
const before = (t, i) => t.slice(Math.max(0, i - 300), i).split('\n').pop();
const ind = (l) => /^[ \t]*(?:-[ \t]+)?/.exec(l)[0].length;

const NEVER = /(?!)/;
const APPLY = new Map([
  ['hcl', /^/], ['xml', /^/], ['json', /^/], ['key', /^/],
  ['hash', /\.(?:ya?ml|toml|conf|cfg|ini|cnf|properties|nginx|htaccess|lock|nix|sha\d+|md5)$|^(?:caddyfile|gemfile|pipfile|setup\.py|mix\.exs|go\.sum)$|^(?:requirements|constraints)[\w.-]*\.txt$|^(?:(?:sha\d+|md5|b2)?sums?|checksums?)(?:\.txt)?$/],
  ['js', /^go\.mod$|\.gradle(?:\.kts)?$/],
]);
// translations are words for people: a locale folder, or a file named for a language
// (and so is a documentation site's own configuration: its variables fill pages)
const LOCALE = /(?:^|\/)(?:i18n|l10n|locales?|translations?)\/|(?:^|\/)(?:en|fr|de|es|it|pt|nl|ja|zh|ko|ru|pl|sv|da|fi|nb|tr|ar|he|cs|uk|el|hu|ro|id|th|vi|hi)(?:[-_][a-z]{2})?\.json$|(?:^|\/)(?:mkdocs\.ya?ml|_config\.ya?ml|book\.toml|antora\.ya?ml|docfx\.json|\.readthedocs\.ya?ml)$/i;
/** applies(kind, path) → configuration, resource and manifest files: every HCL, XML and JSON file but translations, every
 *  key file, the configuration kinds among #-comment files (settings, .htaccess, lockfiles, go.sum, Nix files, checksum files; not
 *  scripts or Python), go.mod and Gradle builds */
export function applies(kind, path) { return (APPLY.get(kind) ?? NEVER).test(base(path)) && !LOCALE.test(String(path).replace(/\\/g, '/')); }

// integrity for hashes and MACs, confidentiality for ciphers, key agreement, TLS, password hashing and key files, else identity
const axisOf = (p) => (/^(?:sha|md5|blake|hmac|sri|git)/.test(p) ? I : /^(?:aes|chacha|xsalsa|nacl-box|x25519|x448|ml-kem|dh|ecdh|rc4|des|3des|dtls|tls|bcrypt|argon2|scrypt|pbkdf2|hkdf|rsa-oaep|private)/.test(p) ? C : ID);

// ── key algorithms, as clouds, Vault, Ansible, cert-manager and proxies spell them ──────────────────────────────────────
const HMAC_BITS = map('1:hmac-sha1 224:unknown 256:hmac-sha256 384:hmac-sha384 512:hmac-sha512');
const CURVE = '(?<![a-z])(?:p|ec|ecdsa|secp|nistp)[_-]?';
const KEYALG = [
  [/ml[_-]?kem|xwing|kyber/i, () => ['ml-kem']],
  [/ml[_-]?dsa|dilithium/i, () => ['ml-dsa']],
  [/slh[_-]?dsa|sphincs/i, () => ['slh-dsa']],
  [/hmac[_-]?(?:sha[_-]?)?(?:2[_-])?(1|224|256|384|512)?(?!\d)/i, (m) => [HMAC_BITS.get(m[1] ?? '256')]],
  [/aes[_-]?(128|192|256)/i, (m) => [aesOf(m[1])]],
  [/^aes/i, () => ['aes-unknown']],
  [/symmetric_default|google_symmetric_encryption/i, () => ['aes-256']],
  [/^oct(?:-hsm)?(?:_(\d+))?/i, (m) => [aesOf(m[1])]],
  [/chacha20/i, () => ['chacha20-poly1305']],
  [/rsa[\w-]*?oaep|oaep/i, () => ['rsa-oaep']],
  [/rsa[\w-]*?pss/i, () => ['rsa-pss']],
  [/rsa[\w-]*?pkcs1|withrsa/i, () => ['rsa-pkcs1']],
  [/rsa|^(?:1024|2048|3072|4096|8192)(?!\d)/i, () => ['rsa']],
  [/p[_-]?256[_-]?k|secp256k1/i, () => ['secp256k1']],
  [/ed25519/i, () => ['ed25519']], [/ed448/i, () => ['ed448']], [/x25519/i, () => ['x25519']], [/x448/i, () => ['x448']],
  [new RegExp(CURVE + '521', 'i'), () => ['ecdsa', 'p-521']],
  [new RegExp(CURVE + '384', 'i'), () => ['ecdsa', 'p-384']],
  [new RegExp(CURVE + '256|prime256v1', 'i'), () => ['ecdsa', 'p-256']],
  [/ecdsa|^ecc?(?:[_-]|$)/i, () => ['ecdsa']],
  [/(?:^|\W)dsa/i, () => ['dsa']],
];
/** keyAlg(s) → the primitives a key-type name stands for; ['unknown'] when it is a key but not one this table knows */
function keyAlg(s) {
  for (const [re, out] of KEYALG) { const m = re.exec(s); if (m) return out(m); }
  return ['unknown'];
}
// what a key is for, when the resource says: MAC first (GENERATE_VERIFY_MAC also says VERIFY)
const USAGE = [[/mac/i, I], [/sign|verify/i, ID], [/crypt|wrap|agree|kem/i, C]];
/** keyHits(s, usage, via) → hits for a key type; an elliptic-curve key used for agreement is ECDH */
function keyHits(s, usage, via) {
  const ax = USAGE.find(([re]) => re.test(usage))?.[1];
  return keyAlg(s).map((p) => { const a = ax ?? axisOf(p); return [a === C && p === 'ecdsa' ? 'ecdh' : p, a, via]; });
}
const known = (hits) => hits.filter((h) => h[0] !== 'unknown');
// the size or curve set beside a key type: "_521", "_P384" (a prefix of the setting's own counts: CERT_KEY_SIZE, JWT_EC_CURVE)
const SIZE = /\b(?:(?:[a-z\d]+_)*(?:key_?size|key_?bits|ecdsa_curve|curve)|rsa_bits|size|bits|named_curve|curve_?name)["']?[ \t]*[:=][ \t]*["']?([\w-]+)/gi;
const sizes = (s) => [...s.matchAll(SIZE)].map((m) => '_' + m[1]).join('');

// ── where a match sits ──────────────────────────────────────────────────────────────────────────────────────────────
/** siblings(t, i) → the line i sits on and the lines beside it at the same depth or deeper, up to a shallower line */
function siblings(t, i) {
  const up = t.slice(Math.max(0, i - 3000), i).split('\n'), pre = up.pop(), cur = ind(pre), down = t.slice(i, i + 3000).split('\n');
  const keep = (ls) => { const out = []; for (const l of ls) { if (l.trim() && ind(l) < cur) break; out.push(l); } return out; };
  const here = pre + down.shift();
  return [...keep(up.reverse()), here, ...keep(down)].join('\n');
}
/** children(t, i, cur) → the line at i and at most 40 lines below it that sit deeper than cur */
function children(t, i, cur) {
  const down = t.slice(i, i + 3000).split('\n'), out = [down.shift()];
  for (const l of down.slice(0, 40)) { if (l.trim() && ind(l) <= cur) break; out.push(l); }
  return out.join('\n');
}
/** parents(t, i) → the YAML keys (or indented JSON keys) a match sits under, nearest first */
function parents(t, i) {
  const lines = t.slice(Math.max(0, i - 4000), i).split('\n'), out = [];
  let cur = ind(lines.pop());
  for (const l of lines.reverse()) {
    const m = /^([ \t]*(?:-[ \t]+)?)["']?([\w.\/-]+)["']?[ \t]*:(?:[ \t]|$)/.exec(l);
    if (m?.[1].length < cur) { out.push(m[2]); cur = m[1].length; }
  }
  return out;
}
/** opens(t, i) → the keys of the open {…} and […] of JSON or a flow map a match sits in, nearest first */
function opens(t, i) {
  let w = t.slice(Math.max(0, i - 4000), i), prev;
  do { prev = w; w = w.replace(/\{[^{}]*\}|\[[^[\]]*\]/g, ''); } while (w !== prev);
  return [...w.matchAll(/["']?([\w.\/-]+)["']?[ \t]*[:=][ \t]*[{[]/g)].map((m) => m[1]).reverse();
}
/** owners(t, i) → every key a match sits under, nearest first: the open {…} and […] of JSON or a flow map, then YAML */
const owners = (t, i) => [...opens(t, i), ...parents(t, i)];
// a block written for people or listing what is refused: what sits under it is a label, an example or a ban, not a setting
const LABELS = /^(?:ui|i18n|l10n|locales?|messages?|msg|strings|texts?|titles?|copy|docs?|documentation|annotation|readme|changelog|notes?|comments?|summary|usage|help|descriptions?|examples?|samples?|placeholders?|hints?|tooltips?|translations?|glossary|faq|banned|forbidden|deprecated|disallowed|denied|denylist|blocklist|rejected|choices|enum)$/i;
/** doc(t, i) → the YAML document around i (between --- lines), at most 6000 characters either side */
const doc = (t, i) => t.slice(Math.max(0, i - 6000), i).split(/^---/m).pop() + t.slice(i, i + 6000).split(/^---/m)[0];
/** hclType(t, i) → the type of the Terraform resource whose block holds i ('' when none) */
// (the last resource header before i, unless its block has closed: terraform fmt closes a resource with } at column 0)
function hclType(t, i) {
  const w = t.slice(Math.max(0, i - 6000), i), h = [...w.matchAll(/resource[ \t]+"([\w-]+)"[ \t]+"[^"\n]*"[ \t]*\{/g)].pop();
  return /\n\}/.test(w.slice(h?.index ?? w.length)) ? '' : h?.[1] ?? '';
}
/** section(t, i) → the TOML or INI section a line sits in ('' before any) */
const section = (t, i) => [...t.slice(Math.max(0, i - 20000), i).matchAll(/^[ \t]*\[\[?([^\]\n]+)\]/gm)].pop()?.[1].trim() ?? '';
// a setting whose block says enabled: false is not in force
const OFF = /(?:^|[\s{,])["']?enabled?["']?[ \t]*[:=][ \t]*["']?(?:false|no|off)\b/im;

// ── TLS settings ──────────────────────────────────────────────────────────────────────────────────────────────────────
// type: G groups or curves offered, P protocols, ciphers or a policy pinned, Z protocols or ciphers taken away, C a
// certificate loaded, K a private key loaded, B a store holding both, D Diffie-Hellman parameters, A client certificates
// required, E TLS switched on, S how passwords are hashed, T a key type, R certificates issued for it, M a TLS mode, N a
// certificate named under tls, L enabled under ssl or tls, KS a cloud KMS key spec, AL a key, token, hash or cipher
// algorithm, H the digest certificates are signed with, RB an RSA key size, X certificate request settings, EN Kerberos
// encryption types, SA the TLS signature algorithms offered, TK a TLS session ticket (or QUIC token) key file.
// A name is written with _ between its words and read with -, _ or nothing there; "+" joins two words.
const KEYS = [
  'G ssl_openssl_conf_cmd+ecdh_parameters ssl_conf_command+ecdh_parameters ssl_ecdh_curve ssl_ecdh_curves ssl_groups ecdh_curves ecdh_curve curve_preferences jdk.tls.named_groups ssl_default_bind_curves ssl_default_server_curves named_groups named_curves supported_groups elliptic_curves tls_groups tls_curves tls_ecdh_curve curves groups ecdhe ssl_conf_command+groups ssl_conf_command+curves ssl_openssl_conf_cmd+groups ssl_openssl_conf_cmd+curves ssl_curve_list ssl_curves',
  'P ssl_protocols ssl_ciphers ssl_protocol ssl_cipher_suite ssl_proxy_protocol ssl_proxy_cipher_suite ssl_default_bind_ciphers ssl_default_bind_ciphersuites ssl_default_bind_options ssl_default_server_ciphers ssl_default_server_ciphersuites ssl_default_server_options ssl_min_ver ssl_max_ver tls_minimum_protocol_version tls_maximum_protocol_version cipher_suites ciphers cipher_suite cipher_list min_protocol_version max_protocol_version ssl_min_protocol_version ssl_max_protocol_version tls_version tls_versions ssl_cipher ssl_ciphersuites tls_ciphersuites tls_protocols tls_ciphers tls_protos tls_cipher_config ssl.enabled.protocols ssl.protocol ssl.cipher.suites enabled_protocols ssl_enabled_protocols protocols include_protocols include_cipher_suites jdk.tls.client.protocols jdk.tls.server.protocols https.protocols https_protocols protocol_min protocol_max min_version max_version min_tls_version max_tls_version tls_min_version tls_max_version tls_version_min tls_version_max minimum_tls_version minimum_protocol_version ssl_minimal_tls_version_enforced tls_security_policy security_policy security_policy_name ssl_policy tls_policy policy_name ssl_negotiation_policy aws_load_balancer_ssl_negotiation_policy ssl_conf_command+ciphersuites ssl_conf_command+min_protocol ssl_conf_command+cipher_string ssl_openssl_conf_cmd+min_protocol ssl_openssl_conf_cmd+ciphersuites ssl_openssl_conf_cmd+cipher_string ssl_min_protocol ssl_cipher_list ssl_version ssl_version_min supported_protocols min_protocol cipher_string',
  'Z disabled_protocols exclude_protocols exclude_cipher_suites jdk.tls.disabled_algorithms tls_disabled_protocols',
  'C md_certificate_file ssl_certificate certificate_body ssl_client_certificate ssl_trusted_certificate ssl_certificate_file ssl_certificate_chain_file ssl_ca_certificate_file ssl_ca_certificate_path ssl_proxy_ca_certificate_file ssl_proxy_ca_certificate_path ssl_proxy_machine_certificate_path ssl_proxy_machine_certificate_chain_file certificate_chain cert_chain_file trusted_ca trusted_certificate cert_file ca_files ca_file cacert_file ca_cert ca_certs ca_cert_file certificate_file certificate_path cert_path tls_cert_file tls_ca_cert_file tls_client_cert_file tls_ca_file tls_cert tls_ca tls_ca_cert ssl_cert_file ssl_ca_file ssl_cert ssl_ca ssl.certificate ssl.truststore.location ssl.keystore.certificate.chain trust_store truststore_file crt crt_list cert certificate ca root_ca root_ca_file client_ca client_ca_file ssl_root_cert trusted_ca_file certificate_authorities certificate.files truststore.path aws_load_balancer_ssl_cert',
  'K md_certificate_key_file ssl_certificate_key ssl_certificate_key_file key_file tls_key_file tls_client_key_file ssl_key_file ssl_key ssl.key private_key_file private_key private_key_path certificate_private_key tls_key tls_key_path ssl_key_path tls_private_key_file cert_key certificate.key_files ansible_ssh_private_key_file ssh_private_key_file ssh_key_file',
  'B ssl_proxy_machine_certificate_file key_store keystore_file ssl.keystore.location certificate_keystore_file certificate_key_file tls_certificate_key_file pem_key_file keystore.path key_store_path certificate.key_store_file keystore.location',
  'D ssl_dhparam ssl_dh ssl_openssl_conf_cmd+dh_parameters ssl_dh_param_file tune.ssl.default_dh_param ssl_dh_params_file tls_dh_params_file tls_dhe_params dhparam dh_params dh_param_file',
  'A ssl_verify_client ssl.client.auth client_auth client_auth_type auth_tls_verify_client verify_client verify_client_cert require_client_cert tls_auth_clients require_client_certificate certificate_verification client_certificate_mode proxy_ssl_verify ssl_proxy_verify client_cert_auth verify_incoming verify_incoming_rpc verify_incoming_https fail_if_no_peer_cert',
  'E ssl tls ssl_engine ssl_proxy_engine ssl_enabled tls_enabled enable_ssl enable_tls use_ssl use_tls ssl.enabled tls.enabled require_secure_transport tls_port ssl_port tls_verify start_tls listeners.ssl.default',
  'S password_encryption sasl.mechanism sasl.enabled.mechanisms sasl_mechanism sasl_mechanisms authentication_mechanisms auth_mechanism default_authentication_plugin authentication_policy postgres_host_auth_method auth_method auth_host auth_local',
  'T key_type', 'R cert_resolver certificates_resolvers cert-manager.io/cluster-issuer cert-manager.io/issuer', 'M mode', 'N secret_name credential_name certificate_refs', 'L enabled',
  'KS customer_master_key_spec key_spec',
  'AL algorithm algorithms alg key_algorithm key_alg signing_algorithm signature_algorithm sig_alg signing_alg signing_algs jwt_algorithm jwt_alg jwt_signing_algorithm token_algorithm jws_alg jws_algorithm jws_algorithms id_token_signed_response_alg id_token_signing_alg_values_supported default_signature_algorithm token_endpoint_auth_signing_alg request_object_signing_alg userinfo_signed_response_alg hash_algorithm hashing_algorithm digest_algorithm checksum_algorithm password_hash_algorithm password_hashing_algorithm cipher cipher_algorithm cipher_name encryption_cipher encryption_algorithm symmetric_algorithm enc valid_algorithms validation_algorithm password_hasher password_hashers hasher hash_driver hash_algo password_hash_algo password_algorithm password_scheme alg_values_supported enc_values_supported signature_method digest_method data_encryption_algorithm key_encryption_algorithm signing_method cert_fingerprint_algorithm mac_algorithm hmac_algorithm jwe_alg jwe_enc signature_alg digest oidc_id_token_signed_response_alg oidc_id_token_encrypted_response_alg oidc_id_token_encrypted_response_enc oidc_user_info_signed_response_alg oidc_user_info_encrypted_response_alg oidc_user_info_encrypted_response_enc mellon_signature_method',
  'SA ssl_conf_command+signature_algorithms ssl_conf_command+client_signature_algorithms ssl_conf_command+sigalgs ssl_conf_command+client_sigalgs ssl_openssl_conf_cmd+signature_algorithms ssl_openssl_conf_cmd+client_signature_algorithms ssl_openssl_conf_cmd+sigalgs ssl_openssl_conf_cmd+client_sigalgs ssl_default_bind_sigalgs ssl_default_server_sigalgs ssl_default_bind_client_sigalgs ssl_default_server_client_sigalgs sigalgs signature_algorithms tls_signature_algorithms jdk.tls.client.signature_schemes jdk.tls.server.signature_schemes',
  'TK ssl_session_ticket_key ssl_session_ticket_key_file tls_ticket_keys quic_host_key',
  'H default_md', 'RB default_bits rsa_key_size rsa_key_bits','X distinguished_name x509_extensions req_extensions', 'EN default_tkt_enctypes default_tgs_enctypes permitted_enctypes supported_enctypes',
].flatMap((l) => { const [type, ...names] = l.split(' '); return names.map((n) => [n, type]); });
// names read only by the tail of a key (they name a file a TLS endpoint need not load: a SAML or JWT signing key, a
// Kestrel certificate), so a TLS endpoint is not assumed from them
const TAIL_KEYS = [
  'C certificate_location cert_location certificate_file_path truststore_location trust_store_path trust_store_file tls_crt ca_crt',
  'K key_path key_location private_key_location signing_key_path signing_key_file private_key_filename',
  'B keystore_location key_store_location pfx_path pfx_file pkcs12_file store_path',
  'C trust_store_location',
].flatMap((l) => { const [type, ...names] = l.split(' '); return names.map((n) => [n, type]); });
const KEYN = new Map([...KEYS, ...TAIL_KEYS].map(([n, type]) => [nk(n), type]));
// a key may follow a prefix that names which side of the connection it sets: client_tls_ciphers, peer-cert-file
// (or the server it configures: nginx_ssl_protocols in Ansible variables, smtpd_tls_protocols, KC_HTTPS_PROTOCOLS)
const PREFIX = '(?:(?:client|server|proxy|upstream|downstream|backend|frontend|admin|grpc|uwsgi|internal|external|peer|cluster|listener|replication|kc|nginx|apache|httpd|haproxy|postgres|postgresql|pg|mysql|mariadb|redis|kafka|rabbitmq|mongo|mongodb|elasticsearch|traefik|envoy|caddy|vault|consul|etcd|smtp|smtpd|lmtp|imap|ldap|mail|db|database|web|api|app)[-_])?';
const keySrc = (n) => n.replace(/\./g, '\\.').replace(/\+/g, '[ \\t]+').replace(/[-_]/g, '[-_]?');
// a key in its spellings: "key value", "key: value", "key = value", "key"=, "key" =>, an XML attribute; -Dkey= and --key=
const keyRe = (names) => new RegExp(`(?<![\\w$-](?<!-D)(?<!--))${PREFIX}(${names.sort((a, b) => b.length - a.length).map(keySrc).join('|')})["']?(?=[ \\t]*[:=]|[ \\t]+[^\\s:=])`, 'gi');
const ALL_KEYS = keyRe(KEYS.map(([n]) => n));
// where a key may start: a line (after indentation, a list dash, a quote or a dotted or slashed prefix), after { ( , ; ? &
// inside an XML tag, after -D or --, or among the options of an HAProxy bind or server line
// (a ";" that starts a line is an INI comment, not a separator)
const KEYPOS = /^[ \t]*(?:-[ \t]+)?["']?[\w.\/-]*$|(?:\S[ \t]*[,;?&]|[{(])[ \t]*["']?[\w.\/-]*$|<\w[^>]*[ \t]$|(?:^|[\s"'=])(?:-D|--)$|^[ \t]*(?:bind|server|default-server)[ \t][^\n]*[ \t]$/;
const HAPROXY = /^[ \t]*(?:bind|server|default-server)[ \t]/;

/** valueAt(t, j, one) → the value after a key: a [flow list] across lines, the deeper lines below when the line holds
 * none (a block list or map), or the rest of the line up to a ";", or a quoted string (only its first word for an HAProxy
 * option) */
function valueAt(t, j, one) {
  const r = t.slice(j, j + 2000), head = /^["']?[ \t]*(?:[:=]>?)?[ \t]*([^\n]*)/.exec(r)[1].trim();
  if (head.startsWith('[')) return /\[[^\]]*/.exec(r)[0];
  if (/^[|>]?$/.test(head)) return children(t, j, ind(before(t, j))).split('\n').slice(1).join('\n');
  const q = /^(["'])(.*?)\1/.exec(head), v = (q ? q[2] : head).split(';')[0];
  return one ? v.split(/\s/)[0] : v;
}

// ── a value a template fills in ─────────────────────────────────────────────────────────────────────────────────────
// A template expression ({{ .Values.x }}, {{ var }}, ${VAR}, <%= … %>, {% … %}) is not resolved here: it gives the literal
// default written beside it (| default "TLSv1.3", default('X25519MLKEM768'), ${VAR:-x}, ${prop:x}, ENV.fetch("X", "x"),
// || "x"), else nothing. A path built on the repository's own folder (Terraform's path.module, Ansible's playbook_dir,
// a file a Helm chart reads with .Files.Get) stays a path inside the repository.
const HOME = /\$\{path\.(?:module|root|cwd)\}|\{\{-?[ \t]*(?:playbook_dir|role_path|inventory_dir)[ \t]*-?\}\}/g;
const CHART = /\{\{-?[^{}\n]*?\.Files\.Get[ \t]+["']([^"'\n]+)["'][^{}\n]*\}\}/g;
const TPL = /\{\{[^{}\n]*\}\}|\{%[^%\n]*%\}|<%[^%\n]*%>|\$\{[^{}\n]*\}/g;
const DEFAULT = /\bd(?:efault)?[ \t]*\(?[ \t]*(["'`])([^"'`\n]*)\1|\bfetch\([^,()\n]*,[ \t]*(["'])([^"'\n]*)\3|\|\|[ \t]*(["'])([^"'\n]*)\5|^\$\{[^:{}]+:[-=]?([^{}]*)\}$|^\$\{\w+[-=]([^{}]*)\}$/;
const fill = (x) => { const d = DEFAULT.exec(x) ?? []; return d[2] ?? d[4] ?? d[6] ?? d[7] ?? d[8] ?? ''; };
/** resolve(v) → the value with each template expression replaced by its literal default, or by nothing */
const resolve = (v) => v.replace(HOME, '.').replace(CHART, './$1').replace(TPL, fill);

const PQ_GROUP = /mlkem|kyber/i;
const CLASSIC_GROUP = /^(?:x25519|x448|p-?(?:256|384|521)|prime256v1|secp(?:256|384|521)r1|secp256k1|curvep(?:256|384|521)|ffdhe(?:2048|3072|4096|6144|8192)|brainpoolp\d+(?:r1|tls13)|nistp(?:256|384|521))$/i;
/** groupsOf(v) → { pq, cl } counts when every word of the value is a TLS group name, else null (a label is not a list) */
function groupsOf(v) {
  const toks = v.match(/[A-Za-z][\w-]*/g) ?? [], pq = toks.filter((x) => PQ_GROUP.test(x)).length, cl = toks.filter((x) => CLASSIC_GROUP.test(x)).length;
  return toks.length && pq + cl === toks.length ? { pq, cl } : null;
}
// does the file name its TLS groups anywhere, under any key that ends as a group key does (APP_TLS_GROUPS, ecdhCurves)?
// (then a protocol or cipher pin says nothing more about key exchange)
const GROUP_ANY = /(?:groups|curves|curve[-_]?(?:preferences|list)|ecdh[-_]?curve|ecdhe)["']?(?=[ \t]*[:=]|[ \t]+[^\s:=])/gi;
const memo = { t: null, v: false };
function named(t) {
  if (memo.t !== t) { memo.t = t; memo.v = [...t.matchAll(GROUP_ANY)].some((m) => groupsOf(resolve(valueAt(t, m.index + m[0].length, HAPROXY.test(before(t, m.index)))))); }
  return memo.v;
}
const marker = (t, via) => (named(t) ? [] : [['tls-classic', C, via]]);

// a value that pins TLS: a protocol version, a cipher-suite name or OpenSSL cipher keyword, or a named policy
// (a bare "1.2" counts only as the whole value)
const STRONG_V = /(?<![a-z\d])(?:tlsv?1(?:[._]?[0-3])?|sslv[23]|tls_1_[0-3]|versiontls1[0-3])(?!\d)|^["']?1\.[0-3]["']?\s*[,;}]?\s*$/i;
const STRONG_C = /(?:^|[\s:'",!+@[-])(?:ECDHE|EECDH|DHE|EDH|AES\d*|CHACHA20|ARIA\d*|CAMELLIA\d*|3DES|DES|RC4|kEECDH|kEDH|kRSA)[-_+:\s'",\]]|TLS_[A-Z0-9]+_|(?:^|[\s:'"])(?:HIGH|MEDIUM|DEFAULT|PROFILE=SYSTEM)(?!\w)|[!-](?:aNULL|eNULL|MD5|RC4|3DES|DES|EXPORT|EXP|LOW)\b|Polic(?:y|ies)[-\d]/;
const pins = (v) => STRONG_V.test(v) || STRONG_C.test(v);
// a value written for people (two plain words in a row, not parts of hyphenated names, or a word that joins a sentence) is
// a label, not a setting
const LABEL = /(?<![\w-])[A-Za-z][a-z]{2,}[ \t]+[a-z]{2,}(?![\w-])|(?:^|[\s,(])(?:and|or|the|is|are|with|for|only|use|not|e\.g\.)(?=[\s,)])/i;
const PQ_POLICY = /(?:^|[\W_])PQ(?:[\W_]|$)|mlkem|kyber/i;
const WEAK = [[/RC4/i, 'rc4'], [/3DES|DES[-_]CBC3|DES[-_]EDE/i, '3des'], [/(?:^|[-_+])DES[-_]CBC[-_]/i, 'des'], [/^(?:TLS_)?(?:DHE|EDH)[-_]/i, 'dh']];
/** weak(v) → broken ciphers a cipher list offers (an entry after ! or - is taken away, not offered) */
function weak(v) {
  const on = (v.match(/[^\s:,;'"[\]]+/g) ?? []).filter((x) => !/^[!-]/.test(x));
  return WEAK.filter(([re]) => on.some((x) => re.test(x))).map(([, p]) => [p, C, 'TLS cipher list offers ' + p]);
}
const PATHISH = /(?:^|[\s"'=:({,[])[\w.$~-]*\/[\w.\/-]*\w|[\w-]\.(?:pem|crt|cer|der|p12|pfx|jks|key|keystore|truststore|bcfks|p7b)\b/i;
const KEYPATH = /(?:classpath:|file:)?[\w.$~{}\\\/:-]*(?:\.(?:pem|key|p12|pfx|jks|keystore|der|p8)\b|id_(?:rsa|ed25519|ecdsa|dsa)(?![\w.]))/i;
/** inRepo(v, k) → private-key-file when the value loads a key by a path inside the repository (relative, or classpath:);
 *  the value is resolved first, so a path built on the repository's folder reads as relative */
function inRepo(v, k) {
  const p = KEYPATH.exec(v);
  return p && !/^(?:file:)?(?:[\/~$%{}\\]|[a-z]:[\\\/])/i.test(p[0]) ? [['private-key-file', C, 'private key file in the repository, ' + k]] : [];
}
// an SSH key file by its conventional name: what it holds, and no TLS endpoint
const SSH_FILE = /id_(rsa|ed25519|ecdsa|dsa)\b/;
const SSH = map('rsa:ssh-rsa rsa1:ssh-rsa ed25519:ssh-ed25519 ecdsa:ssh-ecdsa dsa:dsa');
const sshOf = (k) => SSH.get(String(k).toLowerCase()) ?? 'unknown';
const EMPTY = /^["']?\s*(?:off|none|false|no|0|null|~|disabled?|optional_no_ca)?\s*["']?[,;]?\s*$/i;
const ON = /^["']?(?:on|true|yes|1|required?|always|\d{2,5})["']?[,;]?\s*$/i;
const AUTH = [[/scram-sha-1\b/i, 'pbkdf2-sha1'], [/scram-sha-(?:256|512)/i, 'pbkdf2-sha256'], [/(?:^|[^\w-])md5\b/i, 'md5'], [/mysql_native_password/i, 'sha1'], [/sha256_password|caching_sha2_password/i, 'sha-256']];
const TLSP = /^(?:tls|ssl)$/i;
const DIGEST = new Map(Object.entries(HASHES)), HMAC = new Map(Object.entries(HMACS));
const KRB = [[/^aes256/i, 'aes-256'], [/^aes128/i, 'aes-128'], [/^aes$/i, 'aes-unknown'], [/hmac-sha1/i, 'hmac-sha1'], [/^(?:des3|des-cbc3|des-ede3)/i, '3des'], [/^des-(?:cbc-|hmac)|^des$/i, 'des'], [/^(?:rc4|arcfour)/i, 'rc4']];

// algorithms by name: JOSE (JWS and JWE), and the one word a hash, password-hash, HMAC, signature or cipher setting holds
const JOSE = map('RS256:jwt-rs RS384:jwt-rs RS512:jwt-rs ES256:jwt-es ES384:jwt-es ES512:jwt-es ES256K:jwt-es PS256:jwt-ps PS384:jwt-ps PS512:jwt-ps HS256:jwt-hs HS384:jwt-hs HS512:jwt-hs EDDSA:jwt-eddsa RSA-OAEP:rsa-oaep RSA-OAEP-256:rsa-oaep RSA-OAEP-384:rsa-oaep RSA-OAEP-512:rsa-oaep RSA1_5:rsa-pkcs1 ECDH-ES:ecdh ECDH-ES+A128KW:ecdh:aes-128 ECDH-ES+A192KW:ecdh:aes-192 ECDH-ES+A256KW:ecdh:aes-256 A128KW:aes-128 A192KW:aes-192 A256KW:aes-256 A128GCMKW:aes-128 A192GCMKW:aes-192 A256GCMKW:aes-256 A128GCM:aes-128 A192GCM:aes-192 A256GCM:aes-256 A128CBC-HS256:aes-128 A192CBC-HS384:aes-192 A256CBC-HS512:aes-256 PBES2-HS256+A128KW:pbkdf2-sha256:aes-128 PBES2-HS384+A192KW:pbkdf2-sha256:aes-192 PBES2-HS512+A256KW:pbkdf2-sha256:aes-256');
/** jose(v) → every JOSE algorithm a value names (a JWT signature is identity; a JWE key or content algorithm is secrecy) */
const jose = (v) => (v.match(/[\w+-]+/g) ?? []).flatMap((x) => [].concat(JOSE.get(x.toUpperCase()) ?? []).map((p) => [p, /^jwt/.test(p) ? ID : C, 'JOSE algorithm ' + x]));
const WORD = map([
  'bcrypt:bcrypt bcrypt-sha256:bcrypt argon2:argon2 argon2id:argon2 argon2i:argon2 argon2d:argon2 scrypt:scrypt pbkdf2:pbkdf2-sha1 pbkdf2-sha1:pbkdf2-sha1 pbkdf2-sha256:pbkdf2-sha256 pbkdf2-sha512:pbkdf2-sha256 pbkdf2-stretch:pbkdf2-sha256',
  'sha1:sha1 sha-1:sha1 md5:md5 sha256:sha-256 sha-256:sha-256 sha384:sha-384 sha-384:sha-384 sha512:sha-512 sha-512:sha-512 sha3-256:sha3 sha3-384:sha3 sha3-512:sha3 blake2b:blake2 blake2s:blake2 blake3:blake3',
  'hmac-sha1:hmac-sha1 hmacsha1:hmac-sha1 hmac-sha256:hmac-sha256 hmacsha256:hmac-sha256 hmac-sha384:hmac-sha384 hmacsha384:hmac-sha384 hmac-sha512:hmac-sha512 hmacsha512:hmac-sha512 hmac-md5:hmac-md5 hmacmd5:hmac-md5',
  'pbkdf2withhmacsha1:pbkdf2-sha1 pbkdf2withhmacsha256:pbkdf2-sha256 pbkdf2withhmacsha384:pbkdf2-sha256 pbkdf2withhmacsha512:pbkdf2-sha256 md5withrsa:rsa-pkcs1 sha1withrsa:rsa-pkcs1 sha256withrsa:rsa-pkcs1 sha384withrsa:rsa-pkcs1 sha512withrsa:rsa-pkcs1 sha256withecdsa:ecdsa sha384withecdsa:ecdsa sha512withecdsa:ecdsa rsassa-pss:rsa-pss xchacha20-poly1305:chacha20-poly1305 xsalsa20-poly1305:xsalsa20-poly1305',
].join(' '));
const CIPHER = /^(?:aes|chacha20|des|3des|rc4)(?![a-z])/;
// one-time passwords, webhooks and MACs take a hash name and use it as an HMAC
const OTP = /otp|mfa|2fa|hmac|webhook|(?:^|[\W_])mac(?:[\W_]|$)/i;
// a signature named by its key and hash (RSA_SHA256, rsa-sha1, ECDSA_SHA384, DSA_SHA1, HMAC_SHA512: Keycloak, OAuth 1,
// XML Signature): the key, and the hash with it when the hash is broken
const SIGW = /^(rsa|ecdsa|dsa|hmac)-?(sha-?1|sha-?256|sha-?384|sha-?512|md5)$/;
const SIGKEY = map('rsa:rsa-pkcs1 ecdsa:ecdsa dsa:dsa');
const sigWord = (w) => { const s = SIGW.exec(w) ?? []; const h = DIGEST.get(s[2]), k = SIGKEY.get(s[1]); return k ? [[k, ID, 'signature ' + w], ...(/^(?:sha1|md5)$/.test(h) ? [[h, ID, 'signature ' + w]] : [])] : s[1] ? [[HMAC.get(s[2]), I, 'signature ' + w]] : []; };
// a password hasher by its class (Django's PASSWORD_HASHERS) or constant (PHP's PASSWORD_ARGON2ID)
const HASHER = map('argon2:argon2 bcryptsha256:bcrypt bcrypt:bcrypt pbkdf2:pbkdf2-sha256 pbkdf2sha1:pbkdf2-sha1 scrypt:scrypt sha1:sha1 md5:md5 unsaltedsha1:sha1 unsaltedmd5:md5 password-bcrypt:bcrypt password-default:bcrypt password-argon2i:argon2 password-argon2id:argon2');
const hasher = (w) => { const p = HASHER.get(/(?:^|\.)(\w+)passwordhasher$/.exec(w)?.[1] ?? w); return p ? [[p, C, 'password hasher ' + w.split('.').pop()]] : []; };
// a JCA transformation (DESede/CBC/PKCS5Padding, RSA/ECB/OAEPWithSHA-256AndMGF1Padding, RSA/ECB/PKCS1Padding, ARCFOUR)
const JCA = [[/^(?:desede|tripledes)/, '3des'], [/^rsa\/[^\/]*\/oaep/, 'rsa-oaep'], [/^rsa\/[^\/]*\/pkcs1/, 'rsa-pkcs1'], [/^arcfour/, 'rc4']];
const jca = (w) => JCA.filter(([re]) => re.test(w)).map(([, p]) => [p, C, 'cipher ' + w]);
// key-ish setting names, and the blocks a key algorithm is set under
const KEYNAME = /^(?:key|sign|signature|encryption)/;
const KEYOWNER = /key|cert|tls|ssl|pki|acme|sign|issuer|^ca$/i;
/** word(v, mac) → what a one-word algorithm setting names: a password hash, hash (an HMAC under a one-time password),
 *  HMAC, signature or cipher; [] when it names none */
function word(v, mac) {
  const w = (/[\w.\/+-]+/.exec(v)?.[0] ?? '').toLowerCase().replace(/_/g, '-'), p = WORD.get(w);
  const q = (mac && HMAC.get(w)) || p;
  return q ? [[q, axisOf(q), 'algorithm ' + w]] : CIPHER.test(w) ? [[cipherOf(w), C, 'cipher ' + w]] : [...sigWord(w), ...hasher(w), ...jca(w)];
}

// ── XML Signature and XML Encryption algorithm URIs (SAML metadata, signed documents, SAML settings) ───────────────
// …/xmldsig#rsa-sha1, …/xmldsig-more#rsa-sha256, …/xmlenc#sha256, …/xmlenc11#aes256-gcm, …#rsa-oaep-mgf1p, …#rsa-1_5
const W3C = /https?:\/\/www\.w3\.org\/(?:2000\/09\/xmldsig|200[17]\/0[45]\/xmldsig-more|2001\/04\/xmlenc|2009\/xmlenc11|2009\/xmldsig11|2021\/04\/xmldsig-more)#([\w-]+)/;
const W3CHASH = map('sha1:sha1 md5:md5 sha256:sha-256 sha384:sha-384 sha512:sha-512 sha3-256:sha3 sha3-384:sha3 sha3-512:sha3');
const W3CENC = [
  [/^(?:kw-)?aes(128|192|256)(?:-cbc|-gcm)?$/, (m) => aesOf(m[1])], [/^(?:kw-)?tripledes(?:-cbc)?$/, () => '3des'],
  [/^rsa-oaep(?:-mgf1p)?$/, () => 'rsa-oaep'], [/^rsa-1_5$/, () => 'rsa-pkcs1'], [/^dh(?:-es)?$/, () => 'dh'], [/^ecdh-es$/, () => 'ecdh'],
];
/** w3c(frag) → what an XML Signature or Encryption algorithm names: a signature (its key, and a broken hash with it), a
 *  MAC, a digest, or a cipher, key transport or key agreement */
function w3c(frag) {
  const f = frag.toLowerCase(), via = 'XML algorithm ' + frag.slice(0, 30), mgf = /^(?:(sha\d+)-rsa-mgf1|rsa-pss)$/.exec(f), ed = /^eddsa-(ed25519|ed448)$/.exec(f);
  if (mgf) return [['rsa-pss', ID, via], ...(mgf[1] === 'sha1' ? [['sha1', ID, via]] : [])];
  if (ed) return [[ed[1], ID, via]];
  const h = W3CHASH.get(f), cipher = W3CENC.find(([re]) => re.test(f));
  return h ? [[h, I, via]] : cipher ? [[cipher[1](cipher[0].exec(f)), C, via]] : sigWord(f).map(([p, a]) => [p, a, via]);
}

// ── TLS signature algorithms (OpenSSL SignatureAlgorithms and sigalgs, Envoy, Java SignatureSchemes) ─────────────────
// a TLS 1.3 scheme (rsa_pss_rsae_sha256, rsa_pkcs1_sha1, ecdsa_secp384r1_sha384, ed25519, mldsa65) or an OpenSSL key+hash
// pair (RSA+SHA256, RSA-PSS+SHA384, ECDSA+SHA1): the key it signs with, its curve, and a broken hash with it
const SIGSCHEME = [
  [/^rsa_pss_|^(?:rsa-)?pss\+/, 'rsa-pss'], [/^rsa_pkcs1_|^rsa\+/, 'rsa-pkcs1'], [/^ecdsa[_+]/, 'ecdsa'], [/^dsa\+/, 'dsa'],
  [/_secp256r1_/, 'p-256'], [/_secp384r1_/, 'p-384'], [/_secp521r1_/, 'p-521'], [/^ed25519$/, 'ed25519'], [/^ed448$/, 'ed448'],
  [/^ml-?dsa-?\d/, 'ml-dsa'], [/[_+]sha-?1$/, 'sha1'], [/[_+]md5$/, 'md5'],
];
/** sigalgs(v) → what each signature scheme a list offers signs with ([] when it names none) */
const sigalgs = (v) => (v.match(/[\w+-]+/g) ?? []).flatMap((x) => SIGSCHEME.filter(([re]) => re.test(x.toLowerCase())).map(([, p]) => [p, ID, 'TLS signature scheme ' + x.slice(0, 40)]));
// a session ticket key (and nginx's QUIC token key) is a file of secret key bytes; one kept by a relative path sits in the
// repository (as does an ingress-nginx ticket key written as base64 in place of a path)
const RELPATH = /^(?![\/~$%{\\]|[a-z]:[\\\/])[\w.]/i;

const KV = {
  // a list that offers an ML-KEM hybrid is a post-quantum offer; a classic fallback beside it does not make it classic
  G: (v, t, k) => { const g = groupsOf(v); return g ? (g.pq ? [['tls-pq-hybrid', C, 'TLS groups ' + k]] : g.cl ? [['tls-classic', C, 'TLS groups ' + k]] : []) : []; },
  P: (v, t, k) => (pins(v) ? [...(PQ_POLICY.test(v) ? [['tls-pq-hybrid', C, 'TLS policy ' + k]] : marker(t, 'TLS settings ' + k)), ...weak(v)] : []),
  Z: (v, t, k) => (pins(v) ? marker(t, 'TLS settings ' + k) : []),
  C: (v, t, k) => (PATHISH.test(v) ? [['x509-classic', ID, 'certificate loaded, ' + k], ...marker(t, 'TLS certificate ' + k)] : []),
  K: (v, t, k) => { const s = SSH_FILE.exec(v); return PATHISH.test(v) ? [...inRepo(v, k), ...(s ? [[sshOf(s[1]), ID, 'SSH key file ' + k]] : marker(t, 'TLS key ' + k))] : []; },
  B: (v, t, k) => [...KV.C(v, t, k), ...KV.K(v, t, k)],
  D: (v, t, k) => (EMPTY.test(v) ? [] : [['dh', C, 'DH parameters ' + k]]),
  A: (v, t, k) => (EMPTY.test(v) ? [] : [['x509-classic', ID, 'client certificates required, ' + k]]),
  E: (v, t, k) => (ON.test(v) ? marker(t, 'TLS switched on, ' + k) : []),
  S: (v, t, k) => AUTH.filter(([re]) => re.test(v)).map(([, p]) => [p, C, 'password hashing ' + k]),
  T: (v, t, k, i) => known(keyHits(v + sizes(siblings(t, i)), '', 'key type ' + k)),
  R: (v, t, k) => [['x509-classic', ID, 'certificates issued, ' + k], ...marker(t, 'TLS certificates issued, ' + k)],
  M: (v, t, k, i) => {
    if (/^["']?(?:require|prefer|allow)(?:TLS|SSL)\b/i.test(v)) return marker(t, 'TLS mode ' + v.slice(0, 20));
    const p = owners(t, i)[0], mutual = /^["']?(?:SIMPLE|MUTUAL|ISTIO_MUTUAL|OPTIONAL_MUTUAL|Terminate)\b/.exec(v), strict = /^["']?(?:STRICT|PERMISSIVE)\b/.test(v);
    const tls = TLSP.test(p) && mutual, mtls = /^mtls$/i.test(p) && strict;
    return [...(tls || mtls ? [['tls-classic', C, 'TLS mode ' + k]] : []), ...(mtls || /MUTUAL/.test(tls) ? [['x509-classic', ID, 'mutual TLS certificates']] : [])];
  },
  N: (v, t, k, i) => (TLSP.test(owners(t, i)[0]) && !EMPTY.test(v) ? [['x509-classic', ID, 'TLS certificate secret ' + k], ...marker(t, 'TLS certificate secret ' + k)] : []),
  L: (v, t, k, i) => (TLSP.test(owners(t, i)[0]) ? KV.E(v, t, k) : []),
  KS: (v, t, k, i) => (/^\w+$/.test(v) ? keyHits(v, /\b(?:key_usage|keyusage)["']?[ \t]*[:=][ \t]*["']?(\w+)/i.exec(siblings(t, i))?.[1] ?? '', 'KMS key spec ' + v) : []),
  H: (v, t, k) => { const h = DIGEST.get((/[\w-]+/.exec(v)?.[0] ?? '').toLowerCase()); return h ? [[h, axisOf(h), 'certificate digest ' + k]] : []; },
  RB: (v, t, k) => (/^["']?\d{3,5}\b/.test(v) ? [['rsa', ID, 'RSA key size ' + k]] : []),
  X: (v, t, k) => (EMPTY.test(v) ? [] : [['x509-classic', ID, 'certificate request settings ' + k]]),
  SSH: (v, t, k) => sshAlgs(k, v),
  XS: (v, t, k) => (EMPTY.test(v) ? [] : [['x509-classic', ID, 'certificate from the store, ' + k]]),
  EN: (v, t, k) => { const tok = v.match(/[\w-]+/g) ?? []; return KRB.filter(([re]) => tok.some((x) => re.test(x))).map(([, p]) => [p, axisOf(p), 'Kerberos enctype ' + p]); },
  // a list of TLS schemes is a TLS pin; a value that names none is read as an algorithm setting (JWS names, RSA-SHA256)
  SA: (v, t, k, i, full) => { const s = sigalgs(v); return s.length ? [...s, ...marker(t, 'TLS signature algorithms ' + k)] : KV.AL(v, t, k, i, full); },
  TK: (v, t, k) => (EMPTY.test(v) ? [] : [...(RELPATH.test(v) ? [['private-key-file', C, 'TLS ticket key in the repository, ' + k]] : []), ...marker(t, 'TLS ticket key ' + k)]),
  // full: the whole key's words when the setting was read by the tail of its name (AUTH_TOTP_ALGORITHM, signing.key.alg)
  AL: (v, t, k, i, full = '') => {
    const named = jose(v), uri = W3C.exec(v);
    if (named.length) return named;
    if (uri) return w3c(uri[1]);
    const own = owners(t, i), one = /^[^[\n][^\n]*$/.test(v) ? word(v, own.some((o) => OTP.test(o)) || OTP.test(before(t, i) + ' ' + full)) : [];
    if (one.length) return one;
    const s = sizes(siblings(t, i));
    if (/^(?:tls_|google_kms|google_privateca|google_service_account_key|aws_acm|vault_|oci_kms|azurerm_key_vault|acme_)/.test(hclType(t, i)) || /AWS::(?:CertificateManager|ACMPCA)/.test(doc(t, i))) return known(keyHits(v + s, v, 'key algorithm ' + k));
    if (/^privatekey$/i.test(own[0])) return known(keyHits(v + (s || '_256'), v, 'cert-manager private key'));
    return KEYNAME.test(k) || own.some((o) => KEYOWNER.test(o)) || KEYOWNER.test(full) ? known(keyHits(v + s, v, 'key algorithm ' + k)) : [];
  },
};
// a block value that is itself a map (an OpenAPI or JSON Schema property: type, enum, example) is no setting's value,
// except under a certificate or key setting, whose block names the file
const MAPV = /^\{|^[ \t]*["']?[\w.\/-]+["']?[ \t]*:(?:[ \t]|$)/m, MAPLESS = /^(?:AL|G|P|Z|T|KS|H|RB|S|D|EN|SSH|SA|TK)$/;
const SCHEMA = /(?:^|[{,])[ \t]*["']?(?:type|enum|default|examples?|description|format|pattern|items|properties|title|const|\$ref)["']?[ \t]*:/m;
/** say(type, k, v, t, i, full) → what a setting of this type says with this value (template expressions resolved);
 *  nothing when the value reads as a sentence, defines a schema property or is a map where a map is no value, or (for a setting that says something) its block is off or a
 *  label */
function say(type, k, raw, t, i, full) {
  const v = resolve(raw);
  if (LABEL.test(v) || SCHEMA.test(v) || (MAPLESS.test(type) ? MAPV : NEVER).test(v)) return [];
  const said = KV[type](v, t, k, i, full);
  return said.length && !OFF.test(siblings(t, i)) && !owners(t, i).some((o) => LABELS.test(o)) ? said : [];
}
function kv(m, t, i) {
  const pre = before(t, i), k = m[1].toLowerCase().replace(/[ \t]+/g, ' ');
  // (a dotted prefix written for people says so too: app.ui.label.algorithm)
  return KEYPOS.test(pre) && !wordsOf(/[\w.\/-]*$/.exec(pre)[0]).some((x) => NOT.test(x)) ? say(KEYN.get(nk(k.replace(' ', '+'))), k, valueAt(t, i + m[0].length, HAPROXY.test(pre)), t, i) : [];
}

// ── a setting by the tail of its name ─────────────────────────────────────────────────────────────────────────────────
// Settings templates and application settings name a setting with a prefix of their own (AUTH_JWT_ALGORITHM,
// app.jwt.private-key-path, OidcSigningAlg, Kestrel's Certificates:Default:KeyPath): the setting is the longest tail of the
// key's words this module knows. Read this way are the kinds a value proves: algorithms (signature algorithms too), key types and sizes, key, store and
// certificate files (the value must name such a file), groups, DH parameters, client certificates and password hashing;
// a TLS protocol or cipher pin only in a settings template, where every key carries the application's prefix; an SSH
// key exchange, cipher, MAC or host key list by the words ssh and kex. A key with a
// word that marks it as a label, a ban or a switch-off says nothing, and a public key is not a private key file.
const wordsOf = (k) => String(k).replace(/([a-z\d])([A-Z])/g, '$1 $2').toLowerCase().match(/[a-z\d]+/g) ?? [];
// (an SSH key's type is read by the SSH rules beside it, except in a settings template)
const TAILED = new Set('G C K B D T KS AL SA H RB A S'.split(' ')), TEMPLATED = new Set([...TAILED, 'P', 'Z']), UNSSH = new Set([...TAILED].filter((x) => x !== 'T'));
const NOT = /^(?:ui|i18n|l10n|captions?|display|readme|changelog|glossary|faq|labels?|notes?|hints?|help|desc|descriptions?|examples?|samples?|placeholders?|titles?|texts?|docs?|tooltips?|messages?|banned|forbid|forbidden|deny|denied|denylist|blocklist|blacklist|blocked|disallowed|rejected|disabled?|exclude[sd]?|ignored?|skip|unsupported|insecure|weak|deprecated)$/;
const NOTKEY = new RegExp(NOT.source.replace('^(?:', '^(?:pub|public|'));
const CERTISH = /\.(?:pem|crt|cer|der|p7[bc]|pfx|p12|jks|keystore|truststore|bcfks)\b|(?:^|[\/:])certs?\//i;
const KEYFILE = /\.(?:pem|key|p8|der|pfx|p12|jks|keystore|bcfks)\b|id_(?:rsa|ed25519|ecdsa|dsa)\b/i;
const NEEDS = new Map([['C', CERTISH], ['B', CERTISH], ['K', KEYFILE]]);
// a path, or a store or subject, under a certificate or key block (Kestrel's Certificate: { Path, KeyPath, Subject })
const PATHWORD = /^(?:path|file|filepath|filename|location)$/, STOREWORD = /^(?:subject|thumbprint|store|storename|findvalue)$/;
const CERTOWNER = /cert|key|sign|credential|pfx/i;
/** byExt(v, w) → what a file holds by its name: a store holds a key and its certificate, a .key a key, a .pem a key when
 *  its setting says key, else a certificate */
const byExt = (v, w) => (/\.(?:pfx|p12|jks|keystore|bcfks)\b/i.test(v) ? 'B' : /\.(?:key|p8)\b|\.pem\b[^]*\n.*\bkey\b/i.test(v + '\n' + w.join(' ')) ? 'K' : 'C');
// SSH algorithm lists set in settings (Ansible hardening variables, sshd settings in YAML): a key exchange list that
// offers a post-quantum hybrid is one tls-pq-hybrid entry; otherwise each list says what it names
const SSHALG = {
  kex: [[/^curve25519/, 'x25519'], [/^curve448/, 'x448'], [/^ecdh-sha2-nistp(256|384|521)/, 'ecdh p-$1'], [/^diffie-hellman/, 'dh']],
  cipher: [[/^chacha20-poly1305/, 'chacha20-poly1305'], [/^aes(128|192|256)-/, 'aes-$1'], [/^3des/, '3des'], [/^arcfour/, 'rc4']],
  mac: [[/^hmac-sha2-(256|512)/, 'hmac-sha$1'], [/^hmac-sha1/, 'hmac-sha1'], [/^hmac-md5/, 'hmac-md5']],
  hostkey: [[/^(?:sk-)?ssh-ed25519/, 'ssh-ed25519'], [/^(?:rsa-sha2|ssh-rsa)/, 'ssh-rsa'], [/^(?:sk-)?ecdsa-sha2/, 'ssh-ecdsa'], [/^ssh-dss/, 'dsa']],
};
const SSHPQ = { kex: /mlkem|sntrup|kyber/ };
const SSHAXIS = map('kex:confidentiality cipher:confidentiality mac:integrity hostkey:identity');
/** sshKind(w) → which SSH list a setting's words name: kex, cipher, mac or hostkey ('' for none) */
function sshKind(w) {
  const s = w.join(' ');
  return /\bkex\b/.test(s) ? 'kex' : !/\bsshd?\b/.test(s) ? '' : /\bciphers?\b/.test(s) ? 'cipher' : /\bmacs?\b/.test(s) ? 'mac' : /\b(?:host|pubkey|public)\b.*\balgorithms?\b/.test(s) ? 'hostkey' : '';
}
/** sshAlgs(kind, v) → what an SSH list offers */
function sshAlgs(kind, v) {
  const toks = (v.match(/[a-z\d][\w@.+-]*/gi) ?? []).map((x) => x.toLowerCase()), via = 'SSH ' + kind + ' list';
  if (SSHPQ[kind]?.test(toks.join(' '))) return [['tls-pq-hybrid', C, via + ' offers a post-quantum hybrid']];
  return toks.flatMap((x) => SSHALG[kind].flatMap(([re, p]) => { const m = re.exec(x); return m ? p.replace('$1', m[1]).split(' ').map((q) => [q, SSHAXIS.get(kind), via + ' ' + x.slice(0, 40)]) : []; }));
}
/** fileType(w, v, t, i) → a path, store or subject setting under a certificate or key block: the kind of file it names
 *  (a store or subject: a certificate taken from the system's store) */
function fileType(w, v, t, i) {
  const path = PATHWORD.test(w.at(-1)), store = STOREWORD.test(w.at(-1));
  if (!path && !store) return '';
  const owner = opens(t, i).slice(0, 2).join(' ');
  return !CERTOWNER.test(owner) ? '' : store ? 'XS' : PATHISH.test(v) ? byExt(v, w.concat(wordsOf(owner))) : '';
}
/** byName(key, raw, t, i, path) → what a setting says, read by the tail of its name (or as a file under a certificate) */
function byName(key, raw, t, i, path) {
  const w = wordsOf(key), ssh = sshKind(w), kinds = /env-example\.ini$/.test(path) ? TEMPLATED : w.includes('ssh') ? UNSSH : TAILED, tail = w.map((x, n) => w.slice(n).join('_')).find((s) => KEYN.has(nk(s)));
  const v = resolve(raw), type = ssh ? 'SSH' : tail ? (kinds.has(KEYN.get(nk(tail))) ? KEYN.get(nk(tail)) : '') : fileType(w, v, t, i);
  if (!type || w.some((x) => (/^[KB]$/.test(type) ? NOTKEY : NOT).test(x)) || !(NEEDS.get(type) ?? /^/).test(v)) return [];
  const said = say(type, ssh ? ssh : tail ?? 'certificate ' + w.at(-1), v, t, i, w.join(' '));
  return /^[CKB]$/.test(type) && !/\b(?:tls|ssl|https)\b/.test(w.join(' ')) ? said.filter((h) => h[0] !== 'tls-classic') : said;
}

// ── resources by type ───────────────────────────────────────────────────────────────────────────────────────────────
const X509_RESOURCES = new Set('tls_self_signed_cert tls_cert_request tls_locally_signed_cert aws_acm_certificate aws_acmpca_certificate_authority aws_acmpca_certificate aws_iam_server_certificate aws_iam_signing_certificate aws_iot_certificate azurerm_key_vault_certificate azurerm_app_service_certificate google_privateca_certificate_authority google_privateca_certificate google_compute_ssl_certificate google_compute_region_ssl_certificate google_compute_managed_ssl_certificate google_certificate_manager_certificate vault_pki_secret_backend_root_cert vault_pki_secret_backend_intermediate_cert_request vault_pki_secret_backend_root_sign_intermediate vault_pki_secret_backend_cert vault_pki_secret_backend_sign kubernetes_certificate_signing_request kubernetes_certificate_signing_request_v1 acme_certificate cloudflare_origin_ca_certificate digitalocean_certificate AWS::CertificateManager::Certificate AWS::ACMPCA::CertificateAuthority AWS::ACMPCA::Certificate AWS::IAM::ServerCertificate AWS::IoT::Certificate'.split(' '));
// what a resource holds when its block does not say: [block lacks this, primitive, axis, why]
const DEFAULTS = new Map([
  ['aws_kms_key', [/\b(?:customer_master_key_spec|key_spec)\b/, 'aes-256', C, 'KMS key, symmetric default AES-256']],
  ['AWS::KMS::Key', [/\bKeySpec\b/, 'aes-256', C, 'KMS key, symmetric default AES-256']],
  ['google_kms_crypto_key', [/\balgorithm\b|\bpurpose[ \t]*=[ \t]*"(?!ENCRYPT_DECRYPT")/, 'aes-256', C, 'Cloud KMS key, symmetric default AES-256']],
  ['vault_transit_secret_backend_key', [/\btype[ \t]*=/, 'aes-256', C, 'Vault transit key, default aes256-gcm96']],
  ['aws_acm_certificate', [/\bkey_algorithm\b|\bprivate_key\b/, 'rsa', ID, 'ACM certificate, default RSA 2048']],
  ['AWS::CertificateManager::Certificate', [/\bKeyAlgorithm\b/, 'rsa', ID, 'ACM certificate, default RSA 2048']],
  ['vault_pki_secret_backend_root_cert', [/\bkey_type\b/, 'rsa', ID, 'Vault PKI, default RSA 2048']],
  ['vault_pki_secret_backend_intermediate_cert_request', [/\bkey_type\b/, 'rsa', ID, 'Vault PKI, default RSA 2048']],
  ['google_service_account_key', [/\bkey_algorithm\b/, 'rsa', ID, 'service account key, default RSA 2048']],
  ['aws_cloudfront_public_key', [NEVER, 'rsa', ID, 'CloudFront signing key, RSA']],
  ['aws_lb_listener', [/\bssl_policy\b|\bprotocol[ \t]*=[ \t]*"(?!HTTPS"|TLS")/, 'tls-classic', C, 'listener on the default TLS policy']],
  ['aws_alb_listener', [/\bssl_policy\b|\bprotocol[ \t]*=[ \t]*"(?!HTTPS"|TLS")/, 'tls-classic', C, 'listener on the default TLS policy']],
  ['AWS::EC2::KeyPair', [/\bKeyType["']?[ \t]*:[ \t]*["']?ed25519/, 'ssh-rsa', ID, 'EC2 key pair, default RSA']],
]);
/** resource(type, body) → the certificate a resource issues, and what it holds when its block does not say */
function resource(type, body) {
  const d = DEFAULTS.get(type);
  return [...(X509_RESOURCES.has(type) ? [['x509-classic', ID, 'certificate resource ' + type]] : []), ...(d && !d[0].test(body) ? [[d[1], d[2], d[3]]] : [])];
}
// Ansible community.crypto modules: what each makes
const ANSIBLE = map('openssl_privatekey:key openssl_privatekey_pipe:key openssh_keypair:ssh openssl_csr:x509 openssl_csr_pipe:x509 x509_certificate:x509 x509_certificate_pipe:x509 acme_certificate:x509 openssl_pkcs12:x509 x509_crl:x509 ecs_certificate:x509 openssl_dhparam:dh');
function ansible(mod, args) {
  const type = /\btype[ \t]*[:=][ \t]*["']?([\w-]+)/i.exec(args)?.[1], curve = /\bcurve[ \t]*[:=][ \t]*["']?([\w-]+)/i.exec(args)?.[1] ?? '';
  const what = ANSIBLE.get(mod);
  if (what === 'key') return keyHits((type ?? 'RSA') + '_' + curve, '', 'Ansible ' + mod);
  if (what === 'ssh') return [[sshOf(type ?? 'rsa'), ID, 'Ansible ' + mod]];
  return what === 'dh' ? [['dh', C, 'Ansible ' + mod]] : [['x509-classic', ID, 'Ansible ' + mod]];
}
/** pem64(s) → what a base64-wrapped PEM block (a Kubernetes Secret's tls.key, a kubeconfig's client-key-data) holds */
// (the rule hands it 60 or more base64 characters, so the first 60 always decode)
function pem64(s) {
  const pem = atob(s.slice(0, 60)), k = /^-{5}BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP |)PRIVATE KEY/.exec(pem);
  if (k) return [['private-key-file', C, 'a base64 private key block'], ...({ 'RSA ': [['rsa', ID, 'RSA private key']], 'EC ': [['ecdsa', ID, 'EC private key']], 'DSA ': [['dsa', ID, 'DSA private key']], 'PGP ': [['pgp', ID, 'PGP private key']] }[k[1]] ?? [])];
  return /^-{5}BEGIN CERTIFICATE-{5}/.test(pem) ? [['x509-classic', ID, 'a base64 certificate']] : [];
}
/** bytes(s) → how many bytes a base64 text holds */
const bytes = (s) => Math.floor(s.replace(/=+$/, '').length * 6 / 8);
/** encryption(provider, block) → what a Kubernetes EncryptionConfiguration provider encrypts Secrets with */
function encryption(provider, block) {
  if (provider === 'secretbox') return [['xsalsa20-poly1305', C, 'Kubernetes secretbox encryption']];
  const s = /\bsecret[ \t]*:[ \t]*["']?([A-Za-z0-9+\/]+=*)/.exec(block)?.[1] ?? '';
  return [[provider === 'kms' ? 'aes-unknown' : aesOf(String(bytes(s) * 8)), C, 'Kubernetes ' + provider + ' encryption']];
}
/** jwk(kty, o) → what a JSON Web Key holds: its key type and curve, and a private key when it carries "d" */
const JWK_CRV = map('p-256:p-256 p-384:p-384 p-521:p-521 secp256k1:secp256k1 ed25519:ed25519 ed448:ed448 x25519:x25519 x448:x448');
function jwk(kty, o) {
  const crv = /["']crv["'][ \t]*:[ \t]*["']([\w-]+)["']/.exec(o)?.[1] ?? '', forSecrecy = /["']use["'][ \t]*:[ \t]*["']enc["']/.test(o);
  const p = kty === 'RSA' ? (/["']n["'][ \t]*:[ \t]*["'][\w-]{20}/.test(o) ? 'rsa' : '') : /["']x["'][ \t]*:[ \t]*["'][\w-]{20}/.test(o) ? JWK_CRV.get(crv.toLowerCase()) ?? '' : '';
  return p ? [[p, forSecrecy || /^x/.test(p) ? C : ID, 'JSON Web Key ' + kty + (crv ? ' ' + crv : '')], ...(/["']d["'][ \t]*:[ \t]*["'][\w-]{20}/.test(o) ? [['private-key-file', C, 'a private JSON Web Key']] : [])] : [];
}
// key material written out as PEM: what its DER bytes hold. Algorithm identifiers are matched as their encoded bytes (a
// named curve and the EC key type it refines are one key: the reader counts them once), PBKDF2 by the PRF that follows it
// (none named is HMAC-SHA1), and an OpenSSH key by the names it carries
const DER = [
  [/\x2a\x86\x48\xce\x3d\x03\x01\x07/, 'p-256'], [/\x2b\x81\x04\x00\x22/, 'p-384'], [/\x2b\x81\x04\x00\x23/, 'p-521'], [/\x2b\x81\x04\x00\x0a/, 'secp256k1'],
  [/\x2a\x86\x48\xce\x3d\x02\x01/, 'ecdsa'], [/\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a/, 'rsa-pss'], [/\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01/, 'rsa'],
  [/\x06\x03\x2b\x65\x70/, 'ed25519'], [/\x06\x03\x2b\x65\x6e/, 'x25519'], [/\x06\x03\x2b\x65\x71/, 'ed448'], [/\x06\x03\x2b\x65\x6f/, 'x448'], [/\x2a\x86\x48\xce\x38\x04\x01/, 'dsa'],
  [/\x60\x86\x48\x01\x65\x03\x04\x03[\x11-\x13]/, 'ml-dsa'], [/\x60\x86\x48\x01\x65\x03\x04\x03[\x14-\x1f]/, 'slh-dsa'], [/\x60\x86\x48\x01\x65\x03\x04\x04[\x01-\x03]/, 'ml-kem'],
  [/\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0c[^]{0,64}\x2a\x86\x48\x86\xf7\x0d\x02[\x09-\x0b]/, 'pbkdf2-sha256'], [/\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0c(?![^]{0,64}\x2a\x86\x48\x86\xf7\x0d\x02[\x09-\x0b])/, 'pbkdf2-sha1'],
  [/\x60\x86\x48\x01\x65\x03\x04\x01[\x29-\x2f]|aes256-(?:ctr|cbc|gcm)/, 'aes-256'], [/\x60\x86\x48\x01\x65\x03\x04\x01[\x15-\x1b]/, 'aes-192'], [/\x60\x86\x48\x01\x65\x03\x04\x01[\x01-\x07]|aes128-(?:ctr|cbc|gcm)/, 'aes-128'], [/\x2a\x86\x48\x86\xf7\x0d\x03\x07/, '3des'],
  [/ssh-ed25519/, 'ssh-ed25519'], [/ssh-rsa/, 'ssh-rsa'], [/ecdsa-sha2-nistp/, 'ssh-ecdsa'], [/\x06bcrypt/, 'bcrypt'],
];
/** der(body) → the primitives a PEM body's DER bytes name (header lines and JSON's escaped newlines set aside; padding is
 *  optional, and a last character that cannot complete a byte is dropped, so the decode never fails) */
function der(body) {
  const b = body.replace(/\\n/g, '\n').replace(/^[ \t]*[\w-]+:[^\n]*$/gm, '').replace(/[^A-Za-z0-9+\/]/g, ''), bin = atob(b.replace(/^((?:[^]{4})*)[^]$/, '$1'));
  return DER.filter(([re]) => re.test(bin)).map(([, p]) => p);
}
// what a PEM label says when its bytes do not: PKCS#1 RSA, Diffie-Hellman and DSA parameters
const PEMSAYS = map('RSA_PUBLIC_KEY:rsa DH_PARAMETERS:dh X9.42_DH_PARAMETERS:dh DSA_PARAMETERS:dsa');
/** pem(label, body, path) → a certificate request is a classic certificate asked for; the key a block holds by its bytes,
 *  else by its label, else (a public key) by its file name, else a key of a type not shown */
function pem(label, body, path) {
  const l = label.replace(/ /g, '_'), ids = der(body);
  const keys = ids.length ? ids : [].concat(PEMSAYS.get(l) ?? (/PUBLIC/.test(l) ? keyAlg(base(path)) : []));
  return [...(/REQUEST/.test(l) ? [['x509-classic', ID, 'a certificate request']] : []), ...keys.map((p) => [p, axisOf(p), 'key block ' + p])];
}
// GnuPG preferences: the algorithms gpg.conf names
const GPG = map('aes256:aes-256 aes192:aes-192 aes128:aes-128 aes:aes-128 3des:3des tripledes:3des sha512:sha-512 sha384:sha-384 sha256:sha-256 sha1:sha1 md5:md5 rsa:rsa dsa:dsa elg:dh ed25519:ed25519 ed448:ed448 cv25519:x25519 cv448:x448 nistp256:p-256 nistp384:p-384 nistp521:p-521 secp256k1:secp256k1');
const gpgconf = (key, v) => [['pgp', ID, 'gpg.conf ' + key], ...(v.match(/[\w]+/g) ?? []).flatMap((x) => { const p = GPG.get(x.toLowerCase().replace(/^(rsa|dsa|elg)\d+$/, '$1')); return p ? [[p, axisOf(p), 'gpg.conf ' + key + ' ' + x.toLowerCase()]] : []; })];
// Go's GODEBUG switches that change what TLS and X.509 accept
const GODEBUG = map('tlsmlkem=0:tls-classic tlskyber=0:tls-classic tlsmlkem=1:tls-pq-hybrid tlskyber=1:tls-pq-hybrid tls10server=1:tls-classic tlsrsakex=1:rsa tls3des=1:3des x509sha1=1:sha1');

// ── dependency manifests and lockfiles ─────────────────────────────────────────────────────────────────────────────────
// single-purpose crypto libraries, by normalised name (npm, PyPI, crates, Go modules, Maven artifacts, NuGet, gems, Composer,
// Hex, pub)
const DEPS = map([
  'bcrypt:bcrypt bcryptjs:bcrypt bcrypt-nodejs:bcrypt @node-rs/bcrypt:bcrypt bcrypt-ts:bcrypt flask-bcrypt:bcrypt py-bcrypt:bcrypt jbcrypt:bcrypt bcrypt-net-next:bcrypt bcrypt-net:bcrypt bcrypt-pbkdf:bcrypt bcrypt-elixir:bcrypt ircmaxell/password-compat:bcrypt',
  'argon2:argon2 @node-rs/argon2:argon2 argon2-browser:argon2 argon2-wasm:argon2 argon2-cffi:argon2 argon2-cffi-bindings:argon2 argon2pure:argon2 argon2-jvm:argon2 argon2-jvm-nolibs:argon2 konscious-security-cryptography-argon2:argon2 isopoh-cryptography-argon2:argon2 rust-argon2:argon2 argon2-elixir:argon2 dargon2:argon2 github-com/alexedwards/argon2id:argon2 github-com/matthewhartstonge/argon2:argon2',
  'scrypt:scrypt scrypt-js:scrypt scryptsy:scrypt scrypt-async:scrypt pyscrypt:scrypt scrypt-net:scrypt github-com/elithrar/simple-scrypt:scrypt pbkdf2:pbkdf2-sha1 pbkdf2-elixir:pbkdf2-sha256',
  '@noble/ed25519:ed25519 ed25519:ed25519 ed25519-dalek:ed25519 ed25519-compact:ed25519 ed25519-zebra:ed25519 @stablelib/ed25519:ed25519 ed25519-supercop:ed25519 pure25519:ed25519 eddsa:ed25519 ed25519-java:ed25519 ed25519-edwards:ed25519 filippo-io/edwards25519:ed25519 github-com/hdevalence/ed25519consensus:ed25519 ed25519-blake2b:ed25519 ed448-goldilocks:ed448',
  'x25519-dalek:x25519 curve25519-dalek:x25519 @stablelib/x25519:x25519 x25519:x25519 curve25519-donna:x25519 curve25519-java:x25519 x448:x448',
  'secp256k1:secp256k1 tiny-secp256k1:secp256k1 @noble/secp256k1:secp256k1 @bitcoinerlab/secp256k1:secp256k1 k256:secp256k1 libsecp256k1:secp256k1 coincurve:secp256k1 eccrypto:secp256k1 eth-keys:secp256k1 rbsecp256k1:secp256k1 kornrunner/secp256k1:secp256k1 nbitcoin-secp256k1:secp256k1 secp256k1-net:secp256k1 github-com/btcsuite/btcd/btcec:secp256k1 github-com/decred/dcrd/dcrec/secp256k1:secp256k1',
  'p256:p-256 secp256r1:p-256 ecdsa-secp256r1:p-256 p384:p-384 p521:p-521 node-rsa:rsa rsa:rsa ursa:rsa keypair:rsa ecdsa:ecdsa elliptic:ecdsa fastecdsa:ecdsa starkbank-ecdsa:ecdsa simplito/elliptic-php:ecdsa mdanter/ecc:ecdsa dsa:dsa',
  'js-sha3:sha3 sha3:sha3 pysha3:sha3 safe-pysha3:sha3 keccak:sha3 tiny-keccak:sha3 digest-sha3:sha3 blake3:blake3 blake3-wasm:blake3 blake3-rb:blake3 lukechampine-com/blake3:blake3 github-com/zeebo/blake3:blake3 blake2:blake2 blakejs:blake2 blake2b:blake2 blake2b-wasm:blake2 blake2s:blake2 blake2b-simd:blake2 blake2s-simd:blake2 blake2-rfc:blake2 pyblake2:blake2 blake2fast:blake2 konscious-security-cryptography-blake2:blake2 github-com/minio/blake2b-simd:blake2',
  'md5:md5 blueimp-md5:md5 md-5:md5 js-md5:md5 spark-md5:md5 ts-md5:md5 md5-file:md5 md5-js:md5 sha1:sha1 sha1-smol:sha1 js-sha1:sha1 sha-1:sha1 js-sha256:sha-256 fast-sha256:sha-256 github-com/minio/sha256-simd:sha-256 js-sha512:sha-512 hmac-sha1:hmac-sha1 hmac-sha256:hmac-sha256 hmac-sha512:hmac-sha512 des:des pydes:des rc4:rc4',
  'aes-gcm:aes-unknown aes-gcm-siv:aes-unknown aes-siv:aes-unknown aes:aes-unknown aes-js:aes-unknown pyaes:aes-unknown @stablelib/aes:aes-unknown aes256:aes-256 defuse/php-encryption:aes-256 chacha20poly1305:chacha20-poly1305 @stablelib/chacha20poly1305:chacha20-poly1305 @stablelib/xchacha20poly1305:chacha20-poly1305 xsalsa20poly1305:xsalsa20-poly1305 crypto-secretbox:xsalsa20-poly1305 crypto-box:nacl-box hkdf:hkdf-sha256 @stablelib/hkdf:hkdf-sha256 futoin-hkdf:hkdf-sha256',
  'ml-kem:ml-kem mlkem:ml-kem crystals-kyber:ml-kem pqc-kyber:ml-kem pqcrypto-kyber:ml-kem pqcrypto-mlkem:ml-kem kyber-py:ml-kem kyberlib:ml-kem fips203:ml-kem libcrux-ml-kem:ml-kem ml-dsa:ml-dsa pqcrypto-dilithium:ml-dsa pqcrypto-mldsa:ml-dsa dilithium-py:ml-dsa crystals-dilithium:ml-dsa fips204:ml-dsa libcrux-ml-dsa:ml-dsa slh-dsa:slh-dsa pqcrypto-sphincsplus:slh-dsa fips205:slh-dsa',
  'bls12-381:bls12-381 bls12-381-plus:bls12-381 @noble/bls12-381:bls12-381 blst:bls12-381 @chainsafe/bls:bls12-381 @chainsafe/blst:bls12-381 bls-signatures:bls12-381 blspy:bls12-381 milagro-bls-binding:bls12-381 github-com/supranational/blst:bls12-381 github-com/kilic/bls12-381:bls12-381 github-com/herumi/bls-eth-go-binary:bls12-381',
  'openpgp:pgp pgp:pgp rpgp:pgp sequoia-openpgp:pgp python-gnupg:pgp gnupg:pgp pgpy:pgp pretty-bad-protocol:pgp gpgme:pgp bcpg-jdk18on:pgp bcpg-jdk15on:pgp bcpg-jdk15to18:pgp pgpainless-core:pgp bouncy-gpg:pgp pgpcore:pgp github-com/protonmail/gopenpgp:pgp github-com/protonmail/go-crypto:pgp singpolyma/openpgp-php:pgp kbpgp:pgp',
  'otplib:hmac-sha1 speakeasy:hmac-sha1 otpauth:hmac-sha1 pyotp:hmac-sha1 rotp:hmac-sha1 totp-rs:hmac-sha1 totp:hmac-sha1 github-com/pquerna/otp:hmac-sha1 googleauth:hmac-sha1 java-otp:hmac-sha1 otp-net:hmac-sha1 pragmarx/google2fa:hmac-sha1 spomky-labs/otphp:hmac-sha1',
  'simple-peer:dtls-webrtc peerjs:dtls-webrtc wrtc:dtls-webrtc @roamhq/wrtc:dtls-webrtc werift:dtls-webrtc aiortc:dtls-webrtc webrtc:dtls-webrtc github-com/pion/webrtc:dtls-webrtc github-com/pion/dtls:dtls-webrtc webrtc-java:dtls-webrtc',
  'selfsigned:x509-classic @peculiar/x509:x509-classic rcgen:x509-classic devcert:x509-classic',
].join(' '));
const dep = (name, via) => { const p = DEPS.get(norm(name)); return p ? [[p, axisOf(p), via + ' ' + String(name).trim().slice(0, 60)]] : []; };
const deps = (names, via) => names.flatMap((n) => dep(n, via));
const LOCKS = /^(?:package-lock|npm-shrinkwrap)\.json$|\.lock$/;
const DEP_SECTION = /^(?:(?:tool\.poetry\.)?(?:group\.[\w-]+\.)?(?:dev-|build-)?dependencies|packages|dev-packages|workspace\.dependencies|target\..+\.(?:dev-|build-)?dependencies|libraries)$/;
const TOML = /\.toml$|^pipfile$/;
const REQS = /^(?:requirements|constraints)[\w.-]*\.txt$/;
// a manifest rule matches only the names in the table (so ordinary files cost little): - _ and . are one separator
const NAMES = [...DEPS.keys()].sort((a, b) => b.length - a.length).map((n) => n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/-/g, '[-_.]')).join('|');
const lib = (pre, post, flags) => new RegExp(`${pre}(${NAMES})${post}`, flags);
/** pyReq(t, i, path) → a quoted string sits in a Python dependency list (pyproject, setup.py, Pipfile); the [extras] of
 *  a requirement before it do not close the list */
const pyReq = (t, i, path) => /^(?:pyproject\.toml|setup\.py|pipfile)$/.test(base(path)) && (/(?:^|[\s{,])["']?(?:dependencies|dev-dependencies|requires|install_requires|tests_require|setup_requires|requirements)["']?[ \t]*[=:][ \t]*\[[^\]]*$|extras_require[ \t]*=[ \t]*\{[^}]*$/.test(t.slice(Math.max(0, i - 3000), i).replace(/\[[^[\]"'\n]*\]/g, '')) || /optional-dependencies|dependency-groups/.test(section(t, i)));
/** cfgReq(t, i) → a line of setup.cfg sits in a requirements value: install_requires and the like, or an extra */
const cfgReq = (t, i) => /^options\.extras_require$/.test(section(t, i)) || /^(?:install_requires|tests_require|setup_requires)$/.test([...t.slice(Math.max(0, i - 3000), i).matchAll(/^([\w.-]+)[ \t]*=/gm)].pop()?.[1]);
const HASH_PIN = map('256:sha-256 384:sha-384 512:sha-512');
// password hashes written into configuration, in their crypt(3), LDAP, Django and Spring forms ($ may be doubled, as
// docker compose writes it)
const CRYPT = map('2:bcrypt 2a:bcrypt 2b:bcrypt 2x:bcrypt 2y:bcrypt 1:md5 apr1:md5 5:sha-256 6:sha-512');
const LDAP = map('ssha:sha1 sha:sha1 ssha256:sha-256 sha256:sha-256 ssha512:sha-512 sha512:sha-512 md5:md5 smd5:md5');
const DJANGO = map('pbkdf2_sha256:pbkdf2-sha256 pbkdf2_sha1:pbkdf2-sha1 sha1:sha1 md5:md5');
// Spring Security's DelegatingPasswordEncoder ids ({pbkdf2} alone is HMAC-SHA1 before Spring 5.8 and SHA-256 after: both)
const SPRING = map('bcrypt:bcrypt argon2:argon2 scrypt:scrypt pbkdf2:pbkdf2-sha1:pbkdf2-sha256 sha256:sha-256 sha-256:sha-256 sha-1:sha1 md5:md5 ldap:sha1');

// ── lockfiles and checksum files ─────────────────────────────────────────────────────────────────────────────────────
// A rule that ends in [^]* matches once per file, at the first pin: one trust-point for a file of a thousand pins.
const PINLEN = map('32:md5 40:sha1 64:sha-256 96:sha-384 128:sha-512');
const SUMS = /^(?:(?:sha\d+|md5|b2)?sums?|checksums?)(?:\.txt)?$|\.(?:sha\d+|md5)$/;
const LOCKISH = /\.lock$|lock\.json$|lock\.ya?ml$/;
/** sums(hex, path) → the digest a checksum file pins with: by the length of its hex (BLAKE2 by the file's name) */
const sums = (hex, path) => { const p = /^b2/.test(base(path)) ? 'blake2' : PINLEN.get(String(hex.length)); return p ? [[p, I, 'checksum file']] : []; };

// ── .NET and Java settings ───────────────────────────────────────────────────────────────────────────────────────────
// web.config and machine.config <machineKey>: validation SHA1 is HMAC-SHA1 (and MD5 HMAC-MD5); decryption AES takes its
// size from decryptionKey (32, 48 or 64 hex digits); left out, they are HMACSHA256 and AES (.NET 4.5)
const MKVAL = map('sha1:hmac-sha1 md5:hmac-md5 hmacsha256:hmac-sha256 hmacsha384:hmac-sha384 hmacsha512:hmac-sha512 3des:3des tripledes:3des des:des');
const attr = (a, n) => new RegExp(`\\b${n}[ \\t]*=[ \\t]*["']([^"']*)["']`, 'i').exec(a)?.[1] ?? '';
function machineKey(a) {
  const val = attr(a, 'validation').toLowerCase() || 'hmacsha256', dec = attr(a, 'decryption').toLowerCase() || 'aes', key = attr(a, 'decryptionKey');
  const aes = aesOf(/^[\da-f]+$/i.test(key) ? String(key.length * 4) : ''), via = 'machineKey';
  return [MKVAL.has(val) ? [MKVAL.get(val), axisOf(MKVAL.get(val)), via + ' validation ' + val] : [aes, C, via + ' validation ' + val], MKVAL.has(dec) ? [MKVAL.get(dec), C, via + ' decryption ' + dec] : [aes, C, via + ' decryption ' + dec]];
}
// WCF security algorithm suites: Basic256Sha256 is AES-256 with HMAC-SHA256 and RSA-OAEP key wrap; Rsa15 wraps with PKCS#1
function suite(s) {
  const b = /^Basic(128|192|256)/.exec(s)?.[1], via = 'WCF algorithm suite ' + s.slice(0, 30), cipher = b ? aesOf(b) : /^TripleDes/.test(s) ? '3des' : '';
  return cipher ? [[cipher, C, via], [/Sha256/.test(s) ? 'hmac-sha256' : 'hmac-sha1', I, via], [/Rsa15/.test(s) ? 'rsa-pkcs1' : 'rsa-oaep', C, via]] : [];
}
// Keycloak key providers: what each generates (an HMAC key signs HS256 tokens; an AES key takes its secretSize in bytes)
const KC = map('rsa-generated:rsa rsa:rsa java-keystore:rsa rsa-enc-generated:rsa-oaep rsa-enc:rsa-oaep ecdsa-generated:ecdsa ecdsa:ecdsa eddsa-generated:eddsa ecdh-generated:ecdh hmac-generated:jwt-hs hmac:jwt-hs aes-generated:aes aes:aes');
/** keycloak(id, cfg) → what a Keycloak key provider generates, with the curve or size its config names */
function keycloak(id, cfg) {
  const p = KC.get(id), via = 'Keycloak key provider ' + id, crv = /EllipticCurveKey["']?[ \t]*:[ \t]*\[?[ \t]*["']([\w-]+)/i.exec(cfg)?.[1] ?? '';
  const size = /["']secretSize["'][ \t]*:[ \t]*\[?[ \t]*["']?(\d+)/.exec(cfg)?.[1] ?? '16', curve = crv ? known(keyAlg(crv).map((x) => [x, ID, via + ' ' + crv])) : [];
  if (p === 'aes') return [[aesOf(String(size * 8)), C, via]];
  return p === 'eddsa' ? (curve.length ? curve : [['ed25519', ID, via]]) : p ? [[p, axisOf(p), via], ...curve] : [];
}

// ── XML: the elements a match sits in, and settings written as elements or as name and value ────────────────────────
/** xmlOpen(t, i) → the local names of the XML elements open at i (from the 4000 characters before it), outermost first */
function xmlOpen(t, i) {
  const out = [];
  for (const m of t.slice(Math.max(0, i - 4000), i).matchAll(/<(\/?)([\w.:-]+)[^<>]*?(\/?)>/g)) {
    // a closing tag closes the nearest open element of its name (none open: nothing; >>> 0 makes -1 past the end)
    if (m[1]) out.splice(out.lastIndexOf(m[2]) >>> 0); else if (!m[3]) out.push(m[2]);
  }
  return out.map((n) => n.split(':').pop());
}
const xmlLabel = (t, i) => xmlOpen(t, i).some((n) => LABELS.test(n));

// ── key material written into settings ───────────────────────────────────────────────────────────────────────────────
// a certificate (python3-saml's x509cert, a JWK's x5c, Keycloak's certificate) or a private key (privateKey) written as
// base64 into a setting: the value is long, and not hex alone
const CERTWORD = /\b(?:x509\w*|x5c|certs?|certificate|crt)\b/, PRIVWORD = /\bprivate\b|\bprivatekey\b/;
function material(key, t, i) {
  const w = wordsOf(key), s = w.join(' ');
  if (w.some((x) => NOT.test(x)) || owners(t, i).some((o) => LABELS.test(o))) return [];
  return CERTWORD.test(s) ? [['x509-classic', ID, 'certificate written into a setting']] : PRIVWORD.test(s) ? [['private-key-file', C, 'private key written into a setting']] : [];
}

// ── a signed token written out (a fixture, a cached or example token in settings) ───────────────────────────────────
/** jwt(header) → what a JWT's header says it is signed with (base64url JSON); nothing for alg none or a header that does
 *  not decode */
function jwt(h) {
  let alg = '';
  try { alg = String(JSON.parse(atob(h.replace(/-/g, '+').replace(/_/g, '/'))).alg); } catch { alg = ''; }
  return jose(alg).filter((x) => /^jwt/.test(x[0])).map(([p]) => [p, ID, 'signed token ' + alg]);
}

/** uriUse(m, t, i) → an XML Signature or Encryption URI where it sets an algorithm: an Algorithm attribute, the text of an
 *  algorithm or method element, or a setting's value (not a link, not a label, not under a label) */
const LINKKEY = /^(?:href|src|url|uri|link|ref|see|xmlns\w*|namespace|schemalocation)$/i;
function uriUse(m, t, i) {
  const pre = t.slice(Math.max(0, i - 300), i + m[1].length).split('\n').pop();
  const ctx = /<[\w.:-]+[^<>]*$/.test(pre) ? /\bAlgorithm[ \t]*=[ \t]*["']?$/i : />[ \t]*$/.test(pre) ? /(?:algorithm|method)[^<>]*>[ \t]*$/i : /^/;
  const key = /["']?([\w.-]+)["']?[ \t]*(?:[:=]|=>)[ \t]*["']?$/.exec(pre)?.[1] ?? '';
  return ctx.test(pre) && !LABELS.test(key) && !LINKKEY.test(key) && !xmlLabel(t, i) && !owners(t, i).some((o) => LABELS.test(o)) ? w3c(m[2]) : [];
}
/** unlessLabel(said, t, i) → what an XML setting says, unless an element it sits in is written for people */
/** labelled(t, i) → a match sits under a block written for people (ui, help, examples, notes, a ban list) */
const labelled = (t, i) => owners(t, i).some((o) => LABELS.test(o));
// the key a token is the value of ("exampleToken": "Bearer eyJ...")
const TOKENKEY = /["']?([\w.-]+)["']?[ \t]*[:=][ \t]*["']?(?:Bearer[ \t]+)?$/i;
const unlessLabel = (said, t, i) => (said.length ? (xmlLabel(t, i) ? [] : said) : said);
const BASE64 = /^[ \t]*(?=[A-Za-z0-9+\/]*[g-zG-Z+\/])[A-Za-z0-9+\/]{60,}={0,2}[ \t]*$/;

// ── nginx and Apache directives that name a checksum, cipher or key ──────────────────────────────────────────────────
/** nginx(d, v, all) → an nginx statement: a link signed with MD5 (secure_link and secure_link_md5, or the older
 *  secure_link_secret: the stock module checks no other digest) or with the HMAC secure_link_hmac's algorithm names;
 *  digest authentication (MD5) unless off; the mail proxy's CRAM-MD5 (HMAC-MD5) and APOP (MD5) logins; a certificate
 *  the ACME module asks for, with the key its key= names */
function nginx(d, v, all) {
  const key = /\bkey=([\w:]+)/.exec(all)?.[1];
  if (/^acme/.test(d)) return [['x509-classic', ID, 'nginx acme_certificate'], ...(key ? known(keyHits(key.replace(':', '_'), '', 'nginx ACME key ' + key)) : [])];
  if (/hmac/.test(d)) return [[HMAC.get(v.toLowerCase()), I, 'nginx secure_link_hmac ' + v.toLowerCase()]];
  if (/_auth$/.test(d)) return MAILAUTH.filter(([re]) => re.test(all)).map(([, p, w]) => [p, C, 'nginx mail ' + d + ' ' + w]);
  return /^off$/i.test(v) ? [] : [['md5', /^auth/.test(d) ? C : I, 'nginx ' + d + ', MD5']];
}
const MAILAUTH = [[/[\s"']cram-md5(?![\w-])/i, 'hmac-md5', 'cram-md5'], [/[\s"']apop(?![\w-])/i, 'md5', 'apop']];
// Apache modules that name a JWS or JWE algorithm (mod_auth_openidc) or an XML signature method (mod_auth_mellon) are read
// as algorithm settings; the key and certificate files they and mod_auth_mellon load are no TLS endpoint's
const SAMLFILE = map('mellonspprivatekeyfile:key oidcprivatekeyfiles:key mellonspcertfile:cert');
/** samlFile(d, v) → a SAML or OIDC signing certificate, or a private key file kept in the repository */
const samlFile = (d, v) => (/cert/.test(SAMLFILE.get(d.toLowerCase())) ? [['x509-classic', ID, 'Apache ' + d]] : inRepo(v, d));
/** once(t, key, f) → f(t), worked out once per text and question: a file of a thousand directives is read whole once,
 *  not once for each (the answer for the text before is dropped when the text changes) */
const ONCE = { t: null, m: new Map() };
function once(t, key, f) {
  if (ONCE.t !== t) { ONCE.t = t; ONCE.m = new Map(); }
  if (!ONCE.m.has(key)) ONCE.m.set(key, f(t));
  return ONCE.m.get(key);
}
// what a whole file says beside a directive: a cipher or sessions switched on (mod_session_crypto), the keys mod_md is
// given, the algorithm lighttpd's secure downloads use, the algorithms HAProxy ACLs pin token variables to
const SESSION_CIPHER = /^[ \t]*SessionCryptoCipher[ \t]/im, SESSION_ON = /^[ \t]*Session[ \t]+On\b/im, MD_KEYS = /^[ \t]*MDPrivateKeys[ \t]/im, SECDL_ALG = /^[ \t]*secdownload\.algorithm[ \t]*=/m;
const ACL = /\bvar\(([\w.]+)\)[ \t]+-m[ \t]+str[ \t]+["']?([\w-]+)/g;
const has = (t, re) => once(t, re, (x) => re.test(x));
/** sessionCrypto(cipher, t) → the cipher Apache's mod_session_crypto encrypts sessions with: the one SessionCryptoCipher
 *  names, else (a passphrase set, sessions on) aes256 */
function sessionCrypto(cipher, t) {
  if (cipher) return known([[cipherOf(cipher), C, 'Apache session encryption ' + cipher.toLowerCase()]]);
  return has(t, SESSION_CIPHER) || !has(t, SESSION_ON) ? [] : [['aes-256', C, 'Apache session encryption, default aes256']];
}
/** mdomain(keys, t) → the keys Apache's mod_md has certified (MDPrivateKeys), or a managed domain's certificate and its
 *  default key, RSA 2048, when the file names no MDPrivateKeys */
function mdomain(keys, t) {
  if (keys) return (keys.match(/[\w-]+/g) ?? []).flatMap((x) => known(keyHits(x, '', 'Apache MDPrivateKeys ' + x)));
  return [['x509-classic', ID, 'Apache mod_md certificate'], ...(has(t, MD_KEYS) ? [] : [['rsa', ID, 'mod_md default key, RSA 2048']])];
}
/** jwtVerify(arg, t) → the algorithm HAProxy's jwt_verify checks a token with: written there, or the one each ACL that
 *  tests the variable it reads pins it to */
function jwtVerify(arg, t) {
  const own = jose(arg);
  return own.length ? own : once(t, ACL, (x) => [...x.matchAll(ACL)]).filter((x) => x[1] === arg).flatMap((x) => jose(x[2]));
}

export const RULES = [
  // TLS, certificates, keys, client auth, password hashing and key algorithms set by name and value
  [ALL_KEYS, kv],
  // the same read by the tail of a key's name, at the start of a line (settings templates, YAML, JSON, INI, properties);
  // a Kubernetes env entry (- name: X, value: Y); an XML setting written as name and value, or as an element
  [/^([ \t]*(?:export[ \t]+|-[ \t]+)?["']?)([A-Za-z][\w.\[\]-]{0,120})["']?(?=[ \t]*[:=])/gm, (m, t, i, path) => byName(m[2], valueAt(t, i + m[0].length, false), t, i + m[1].length, path)],
  [/^([ \t]*-[ \t]+)name:[ \t]*["']?([A-Za-z][\w.-]{0,120})["']?[ \t]*\n[ \t]+value:/gm, (m, t, i, path) => byName(m[2], valueAt(t, i + m[0].length, false), t, i + m[1].length, path)],
  [/<(?:\w+:)?(?:add|property|param|parameter|entry|env|setting|Set|variable|constant)\b[^<>]*?\b(?:key|name)[ \t]*=[ \t]*"([^"\n]{1,120})"([^<>]*)>([^<\n]{0,300})/g, (m, t, i, path) => unlessLabel(byName(m[1], /\bvalue[ \t]*=[ \t]*"([^"\n]*)"/.exec(m[2])?.[1] ?? m[3], t, i, path), t, i)],
  [/<(?:\w+:)?([A-Za-z][\w.-]{0,80})>([^<\n]{1,300})<\/(?:\w+:)?\1>/g, (m, t, i, path) => unlessLabel([...byName(m[1], m[2], t, i, path), ...(BASE64.test(m[2]) ? material(m[1], t, i) : [])], t, i)],
  // certificates and private keys written into settings as base64 (python3-saml, JWK x5c, Keycloak realms)
  [/(?<![^\s{,])["']?([A-Za-z][\w.-]{0,40})["']?[ \t]*[:=][ \t]*\[?[ \t]*["']?(?=[A-Za-z0-9+\/]*[g-zG-Z+\/])[A-Za-z0-9+\/]{60,}/g, (m, t, i) => (KEYPOS.test(before(t, i + m[0].indexOf(m[1]))) ? material(m[1], t, i) : [])],
  // XML Signature and Encryption: algorithm URIs, certificates and key values in SAML metadata and signed documents
  [new RegExp(`(\\bAlgorithm[ \\t]*=[ \\t]*["']?|>[ \\t]*|[:=,[][ \\t]*["']?|^[ \\t]*-[ \\t]+["']?)${W3C.source}`, 'gim'), uriUse],
  [/<(?:\w+:)?X509Certificate>[ \t\r\n]*[A-Za-z0-9+\/]{20}/g, (m, t, i) => unlessLabel([['x509-classic', ID, 'XML Signature certificate']], t, i)],
  [/<(?:\w+:)?(RSA|EC|DSA)KeyValue\b/g, (m, t, i) => unlessLabel([[{ RSA: 'rsa', EC: 'ecdsa', DSA: 'dsa' }[m[1]], ID, 'XML Signature ' + m[1] + ' key']], t, i)],
  [/\b(want(?:Assertions|Messages|AuthnRequests|Response|LogoutRequest|LogoutResponse)Signed|(?:authnRequests|logoutRequest|logoutResponse)Signed|signMetadata|sign[-_]?request)["']?[ \t]*[:=][ \t]*["']?(?:true|1)\b/gi, (m, t, i) => (!KEYPOS.test(before(t, i)) || labelled(t, i) ? [] : unlessLabel([['x509-classic', ID, 'SAML signatures ' + m[1]]], t, i))],
  // .NET: machineKey, WCF algorithm suites, certificates from the store, IIS client certificates, Identity's hasher
  [/<machineKey\b([^<>]{0,3000})>/gi, (m) => machineKey(m[1])],
  [/\balgorithmSuite[ \t]*=[ \t]*["'](\w+)["']/g, (m) => suite(m[1].replace(/^Default$/, 'Basic256'))],
  [/<(?:\w+:)?(?:serviceCertificate|clientCertificate|certificate|certificateReference|signingCertificate)\b[^<>]*?\b(?:findValue|x509FindType|thumbprint|storeName|fingerprint)[ \t]*=[ \t]*"[^"\s]/g, () => [['x509-classic', ID, 'certificate from the store']]],
  [/\bsslFlags[ \t]*=[ \t]*"[^"\n]*\bSsl(?:Require|Negotiate)Cert\b/gi, () => [['x509-classic', ID, 'IIS client certificates']]],
  [/<AssemblyOriginatorKeyFile>[ \t]*([^<\n]*?)[ \t]*<\/AssemblyOriginatorKeyFile>|<SignAssembly>[ \t]*true\b/gi, (m) => [['rsa', ID, 'strong-name signing key'], ...(/^(?![\/~$%\\]|[a-z]:)[^]/i.test((m[1] ?? '').replace(/^\$\((?:MSBuildThisFileDirectory|MSBuildProjectDirectory|SolutionDir|ProjectDir)\)[\\\/]?/i, '')) ? [['private-key-file', C, 'strong-name key pair in the repository']] : [])]],
  [/"type"[ \t]*:[ \t]*"service_account"/g, (m, t) => (/"private_key"[ \t]*:[ \t]*"-----BEGIN/.test(t) ? [['rsa', ID, 'Google service account key, RSA']] : [])],
  [/\bCompatibilityMode["']?[ \t]*[:=][ \t]*["']?Identity(V[23])\b/g, (m) => [[m[1] === 'V2' ? 'pbkdf2-sha1' : 'pbkdf2-sha256', C, 'ASP.NET Identity password hasher ' + m[1]]]],
  // Keycloak key providers; Spring Security password encoder ids; Django password hashers
  [/["']providerId["'][ \t]*:[ \t]*["']([\w-]+)["']/g, (m, t, i) => keycloak(m[1], t.slice(i + m[0].length, i + 1500).split(/["']providerId["']/)[0])],
  [/(?<![\w$])\{(bcrypt|argon2|scrypt|pbkdf2|sha256|SHA-256|SHA-1|MD5|ldap)(@SpringSecurity_v5_8)?\}(?:\{[^{}\s"']{1,64}\})?[$\w.\/+=-]{8,}/gi, (m) => { const p = [SPRING.get(m[1].toLowerCase())].flat(); return (m[2] ? p.slice(-1) : p).map((x) => [x, C, 'Spring password encoder ' + m[1].toLowerCase()]); }],
  [/\bdjango\.contrib\.auth\.hashers\.\w+PasswordHasher\b/g, (m) => hasher(m[0].toLowerCase())],
  // a password hash's cost set by name (BCRYPT_ROUNDS=12, argon2_memory_cost: 65536, SCRYPT_N=16384)
  [/^[ \t]*(?:export[ \t]+|-[ \t]+)?["']?(?:[A-Za-z\d]+[_.-])*(bcrypt|argon2?|scrypt)[_.-]?(?:salt[_-]?)?(?:rounds|cost|work[_-]?factor|log[_-]?rounds|memory(?:[_-]?cost)?|time(?:[_-]?cost)?|parallelism|threads|iterations|n|r|p)["']?[ \t]*[:=][ \t]*["']?\d/gim, (m) => [[{ bcrypt: 'bcrypt', scrypt: 'scrypt' }[m[1].toLowerCase()] ?? 'argon2', C, 'password hash cost ' + m[1].toLowerCase()]]],
  // a Content-Security-Policy hash source a server or site sets ('sha256-…'): the inline script it allows is pinned
  [/'(sha256|sha384|sha512)-[A-Za-z0-9+\/]{43,86}={0,2}'/g, (m, t, i) => (labelled(t, i) ? [] : [['sri-' + m[1], I, 'CSP hash source ' + m[1]], [HASH_PIN.get(m[1].slice(3)), I, 'CSP hash source ' + m[1]]])],
  // Android network security config: a pinned certificate key, a certificate the app trusts; iOS App Transport Security
  [/<pin\b[^<>]*\bdigest[ \t]*=[ \t]*["'](SHA-256|SHA-1)["'][^<>]*>[ \t\r\n]*[A-Za-z0-9+\/]{20,}/gi, (m) => [[DIGEST.get(m[1].toLowerCase()), I, 'certificate pin ' + m[1]], ['x509-classic', ID, 'certificate pin']]],
  [/<certificates\b[^<>]*\bsrc[ \t]*=[ \t]*["']@raw\/[\w.-]+["']/g, () => [['x509-classic', ID, 'certificate the app trusts']]],
  [/<key>(NSExceptionMinimumTLSVersion|NSTLSMinimumVersion|NSMinimumTLSVersion)<\/key>[ \t\r\n]*<string>[ \t]*TLSv1\.[0-3][ \t]*<\/string>/g, (m, t) => marker(t, 'App Transport Security ' + m[1])],
  [/<key>SPKI-SHA256-BASE64<\/key>[ \t\r\n]*<string>[ \t]*[A-Za-z0-9+\/]{20,}/g, () => [['sha-256', I, 'pinned public key SPKI-SHA256'], ['x509-classic', ID, 'pinned certificate key']]],
  // a browser extension's manifest key: the RSA public key its id is made from
  [/"key"[ \t]*:[ \t]*"[A-Za-z0-9+\/]{100,}={0,2}"/g, (m, t, i, path) => (/^manifest\.json$/.test(base(path)) && /"manifest_version"/.test(t) ? [['rsa', ID, 'browser extension key']] : [])],
  // a signed token written out: its header names the algorithm
  [/\beyJ[A-Za-z0-9_-]{8,}(?=\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{16,})/g, (m, t, i) => (labelled(t, i) || wordsOf(TOKENKEY.exec(before(t, i))?.[1]).some((x) => NOT.test(x)) ? [] : jwt(m[0]))],
  // signing artifacts: Maven GnuPG and jarsigner, Gradle signing, Android signing keystores, SOPS PGP recipients
  [/<artifactId>[ \t]*(maven-gpg-plugin|sign-maven-plugin|maven-jarsigner-plugin)[ \t]*<\/artifactId>/g, (m) => [[/jarsigner/.test(m[1]) ? 'x509-classic' : 'pgp', ID, 'Maven ' + m[1]]]],
  [/<gpg\.(?:keyname|keyName|passphrase|executable|homedir)>/g, () => [['pgp', ID, 'Maven GnuPG settings']]],
  [/\buse(?:GpgCmd|InMemoryPgpKeys)\(/g, (m, t, i, path) => (/\.gradle(?:\.kts)?$/.test(base(path)) ? [['pgp', ID, 'Gradle signing with PGP']] : [])],
  [/^[ \t]*signing\.(keyId|password|secretKeyRingFile)[ \t]*[=:][ \t]*(\S+)/gm, (m) => [['pgp', ID, 'Gradle signing ' + m[1]], ...(m[1] === 'secretKeyRingFile' && /^(?![\/~$%\\]|[a-z]:)/i.test(m[2]) ? [['private-key-file', C, 'PGP secret key ring in the repository']] : [])]],
  [/\bstoreFile[ \t]*(?:=[ \t]*)?(?:(?:rootProject\.)?file\(\s*)?["']?([\w.\/\\${}~-]+\.(?:jks|keystore|p12|pfx))\b/g, (m) => [['x509-classic', ID, 'Android signing keystore'], ...inRepo(resolve(m[1]), 'storeFile')]],
  [/\bpgp["']?[ \t]*:[ \t]*(?:\n[ \t]*-[ \t]*)?["']?(?:[0-9A-Fa-f]{40}|[0-9A-Fa-f]{16})\b/g, () => [['pgp', C, 'SOPS PGP recipient']]],
  // a key file that holds a bare key (a Rails master.key, a raw base64 or hex key): the whole file is one token
  [/^\s*[A-Za-z0-9+\/_-]{16,}={0,2}\s*$/g, (m, t, i, path) => (/\.key$/i.test(path) ? [['private-key-file', C, 'a key file']] : [])],
  // lockfiles and checksum files: once per file for the formats that pin every package
  [/\bh1:[A-Za-z0-9+\/]{43}=[^]*/g, (m, t, i, path) => (/^go\.sum$/.test(base(path)) ? [['sha-256', I, 'go.sum module hash']] : [])],
  // Nix: a fetcher's hash (SRI, Nix base32 or hex) and a flake input's narHash
  [/["']?\b(narHash|sha256|hash|outputHash)["']?[ \t]*[:=][ \t]*["'](?:sha256-([A-Za-z0-9+\/]{43}=)|[0-9a-df-np-sv-z]{52}|[0-9a-f]{64})["']/g, (m) => [['sha-256', I, 'content pinned by ' + m[1]], ...(m[2] ? [['sri-sha256', I, 'content pinned by ' + m[1] + ' (SRI)']] : [])]],
  [/(?<![^\s{,:])["']?(?:revision|resolved_reference|reference|ref|rev|commit)["']?[ \t]*[:=][ \t]*["']?[0-9a-f]{40}(?![0-9a-z])/g, (m, t, i, path) => (LOCKISH.test(base(path)) ? [['git-sha1', I, 'lockfile dependency pinned by git commit']] : [])],
  [/^(?:SPEC CHECKSUMS:[ \t]*\n[ \t]+["']?[^\s:"']+["']?:[ \t]*[0-9a-f]{40}\b|PODFILE CHECKSUM:[ \t]*[0-9a-f]{40}\b)/gm, () => [['sha1', I, 'CocoaPods checksum']]],
  [/\{:hex,[ \t]*:\w+,[ \t]*"[^"\n]*",[ \t]*"[0-9a-f]{64}"[^]*/g, () => [['sha-256', I, 'Hex package checksum']]],
  [/\{:git,[ \t]*"[^"\n]*",[ \t]*"[0-9a-f]{40}"/g, () => [['git-sha1', I, 'Hex dependency pinned by git commit']]],
  [/(?<![\w-])["']?(sha1|sha256|sha384|sha512|md5)["']?[ \t]*[:=][ \t]*["']?([0-9a-f]{32,128})(?![0-9a-z])/gi, (m) => (PINLEN.get(String(m[2].length)) === DIGEST.get(m[1].toLowerCase()) ? [[DIGEST.get(m[1].toLowerCase()), I, 'pinned by ' + m[1].toLowerCase()]] : [])],
  [/"(?:https?:\/\/[^"\s]{1,300}|integrity)"[ \t]*:[ \t]*"[0-9a-f]{64}"[^]*/g, (m, t, i, path) => (LOCKISH.test(base(path)) ? [['sha-256', I, 'lockfile hash']] : [])],
  [/"(?:contentHash|sha512)"[ \t]*:[ \t]*"[A-Za-z0-9+\/]{86}=="[^]*/g, () => [['sha-512', I, 'NuGet package hash']]],
  [/<(sha1|sha256|sha384|sha512|md5)[ \t]+value[ \t]*=[ \t]*"[0-9a-f]{32,128}"/g, (m) => [[DIGEST.get(m[1]), I, 'Gradle dependency verification ' + m[1]]]],
  [/<(?:pgp|trusted-key)\b[^<>]*?\b(?:value|id)[ \t]*=[ \t]*"[0-9A-Fa-f]{16,40}"|<verify-signatures>[ \t]*true\b/g, () => [['pgp', ID, 'Gradle dependency signature verification']]],
  [/^[ \t]+resolved[ \t]+"[^"#\n]+#[0-9a-f]{40}"/gm, (m, t, i, path) => (/^yarn\.lock$/.test(base(path)) ? [['sha1', I, 'yarn.lock tarball sha1']] : [])],
  [/(?<![^\n])[ \t]*([0-9a-f]{32,128})(?![0-9a-z])[^]*/gi, (m, t, i, path) => (SUMS.test(base(path)) ? sums(m[1], path) : [])],
  [/^(SHA1|SHA256|SHA384|SHA512|MD5)[ \t]*\([^)\n]+\)[ \t]*=[ \t]*[0-9a-f]{32,128}[^]*/gim, (m) => [[DIGEST.get(m[1].toLowerCase()), I, 'checksum file']]],
  [/^[ \t]*listen[ \t]+[^;\n]*?[ \t](?:ssl|quic)\b/gm, (m, t) => marker(t, 'nginx listen with TLS')],
  // nginx statements (at a line's start, after { or ;, or opening an ingress snippet; ended by ;): secure links, digest
  // authentication, ACME certificates
  [/(?<=(?:^|[;{]|-snippet["']?[ \t]*:[ \t]*["'])[ \t]*)(secure_link(?:_md5|_secret|_hmac_algorithm)?|auth_digest|(?:smtp|pop3|imap)_auth|acme_certificate)[ \t]+["']?([^\s;"']+)[^;\n]*;/gm, (m, t, i) => (labelled(t, i) ? [] : nginx(m[1], m[2], m[0]))],
  // Apache directives, each on a line of its own: digest authentication (mod_auth_digest has MD5 alone), session
  // encryption, the domains mod_md manages and the keys it has certified
  [/(?<=^[ \t]*)(?:AuthType[ \t]+["']?Digest|AuthDigestAlgorithm[ \t]+["']?MD5(?:-sess)?)["']?[ \t]*$/gim, (m, t, i) => (labelled(t, i) ? [] : [['md5', C, 'Apache digest authentication, MD5']])],
  [/(?<=^[ \t]*)SessionCrypto(?:Cipher[ \t]+["']?([\w-]+)["']?|Passphrase(?:File)?[ \t]+\S[^\n]*)[ \t]*$/gim, (m, t, i) => (labelled(t, i) ? [] : sessionCrypto(m[1], t))],
  [/(?<=^[ \t]*)<?(?:MDomain(?:Set)?[ \t]+[\w*-]+(?:\.[\w*-]+)+|MDPrivateKeys[ \t]+([^\n>]+))/gim, (m, t, i) => (labelled(t, i) ? [] : mdomain(m[1], t))],
  [/(?<=^[ \t]*)(MellonSPPrivateKeyFile|MellonSPCertFile|OIDCPrivateKeyFiles)[ \t]+["']?([^\s"']+)/gim, (m, t, i) => (PATHISH.test(m[2]) && !labelled(t, i) ? samlFile(m[1], m[2]) : [])],
  // HAProxy's jwt_verify converter: the algorithm written there, or the one an ACL pins the variable it reads to
  // (var(txn.alg) -m str RS256)
  [/\bjwt_verify\([ \t]*["']?([\w.]+)/g, (m, t) => jwtVerify(m[1], t)],
  // lighttpd's secure downloads (the analog of nginx's secure_link): MD5 unless secdownload.algorithm names another,
  // which the algorithm settings read
  [/^[ \t]*secdownload\.secret[ \t]*=[ \t]*["'][^"'\n]/gm, (m, t) => (has(t, SECDL_ALG) ? [] : [['md5', I, 'lighttpd secdownload, default MD5']])],
  [/^[ \t]*tls[ \t]+(?:internal|\{|[^\s{]+@[^\s{]+|[^\s{]+\.(?:pem|crt|cer))/gm, (m, t, i, path) => (/^caddyfile$/.test(base(path)) ? [['x509-classic', ID, 'Caddy tls certificate'], ...marker(t, 'Caddy tls')] : [])],
  [/\bssl[-_]?mode["']?[ \t]*[:=][ \t]*["']?(require[d]?|verify[-_](?:ca|full|identity))\b/gi, (m, t) => [...marker(t, 'database TLS mode ' + m[1]), ...(/verify/i.test(m[1]) ? [['x509-classic', ID, 'database TLS verifies the certificate']] : [])]],
  [/(?:[?&]|(?<=\w);)(?:use|require)?(?:ssl|tls|encrypt)=(?:true|yes|required?|strict|mandatory)\b/gi, (m, t) => marker(t, 'connection string TLS')],
  [/\bsecurity\.protocol[ \t]*[:=][ \t]*["']?(?:SASL_)?SSL\b|\b(?:advertised\.)?listeners[ \t]*=[^\n]*\bSSL:\/\//g, (m, t) => marker(t, 'Kafka TLS listener')],
  [/^[ \t]*(?:[\w-]+\.)*ssl(?:_options)?\.(versions|ciphers)\.\d+[ \t]*=[ \t]*([^\n]+)/gm, (m, t) => KV.P(m[2].trim(), t, 'rabbitmq ' + m[1])],
  [/--tls-(?:min|max)-v1\.[0-3]\b/g, (m, t) => marker(t, 'node TLS version flag')],
  [/\bGODEBUG["']?[ \t]*[:=][ \t]*["']?([\w=,.-]+)/g, (m) => m[1].toLowerCase().split(',').flatMap((x) => { const p = GODEBUG.get(x); return p ? [[p, axisOf(p), 'GODEBUG ' + x]] : []; })],
  [/^[ \t]*(local|host|hostssl|hostnossl|hostgssenc|hostnogssenc)[ \t][^\n]*/gm, (m, t, i, path) => (/^pg_hba\.conf$/.test(base(path)) ? [
    ...(/[ \t]md5(?:[ \t]|$)/.test(m[0]) ? [['md5', C, 'pg_hba md5 passwords']] : []),
    ...(/[ \t]scram-sha-256(?:[ \t]|$)/.test(m[0]) ? [['pbkdf2-sha256', C, 'pg_hba scram-sha-256']] : []),
    ...(/[ \t](?:cert|clientcert=verify-(?:ca|full))(?:[ \t]|$)/.test(m[0]) ? [['x509-classic', ID, 'pg_hba client certificates']] : []),
  ] : [])],
  [/\bgenerate_ssh_key[ \t]*[:=][ \t]*["']?(?:true|yes)\b/gi, (m, t, i) => [[sshOf(/\bssh_key_type[ \t]*[:=][ \t]*["']?(\w+)/.exec(siblings(t, i))?.[1] ?? 'rsa'), ID, 'Ansible user SSH key']]],
  [/^[ \t]*(personal-cipher-preferences|personal-digest-preferences|default-preference-list|cipher-algo|digest-algo|cert-digest-algo|s2k-cipher-algo|s2k-digest-algo|default-new-key-algo)[ \t]+([^\n]+)/gm, (m, t, i, path) => (/^gpg\.conf$/.test(base(path)) ? gpgconf(m[1], m[2]) : [])],
  [/^[ \t]*["']?encrypt["']?[ \t]*[:=][ \t]*["']([A-Za-z0-9+\/]{22,44}={0,2})["']/gm, (m) => [[aesOf(String(bytes(m[1]) * 8)), C, 'gossip encryption key']]],
  [/\bhashAlgorithm\(\s*([\w-]+)\s*\)/g, (m) => word(m[1], false)],
  // password hashes and JSON Web Keys written into the configuration
  [/(?<![\w$])\$\$?(2[abxy]?|1|apr1|5|6)\$\$?(?:rounds=\d+\$\$?)?([.\/A-Za-z0-9]{1,22})(?:\$\$?([.\/A-Za-z0-9]{22,86}))?(?![.\/A-Za-z0-9$])/g, (m) => (/^2/.test(m[1]) ? /^\d\d$/.test(m[2]) && m[3]?.length === 53 : m[3]?.length >= 22) ? [[CRYPT.get(m[1]), C, 'password hash ' + m[1]]] : []],
  [/(?<![\w$])\$\$?argon2(?:id|i|d)\$\$?(?:v=\d+\$\$?)?m=\d+,t=\d+,p=\d+\$/g, () => [['argon2', C, 'password hash argon2']]],
  [/\{(SSHA|SHA|SSHA256|SHA256|SSHA512|SHA512|MD5|SMD5)\}[A-Za-z0-9+\/]{20,}/gi, (m) => [[LDAP.get(m[1].toLowerCase()), C, 'password hash ' + m[1].toLowerCase()]]],
  [/\b(pbkdf2_sha256|pbkdf2_sha1)\$\d+\$[\w.\/+]+\$[A-Za-z0-9+\/]{20,}|\b(sha1|md5)\$[\w]*\$[0-9a-f]{32,40}\b/g, (m) => [[DJANGO.get(m[1] ?? m[2]), C, 'password hash ' + (m[1] ?? m[2])]]],
  [/-----BEGIN ((?:RSA |EC |DSA |ENCRYPTED |OPENSSH )?PRIVATE KEY|(?:RSA )?PUBLIC KEY|(?:NEW )?CERTIFICATE REQUEST|(?:X9\.42 )?DH PARAMETERS|EC PARAMETERS|DSA PARAMETERS)-----/g, (m, t, i, path) => pem(m[1], t.slice(i + m[0].length, i + m[0].length + 6000).split('-----END')[0], path)],
  [/^DEK-Info:[ \t]*([\w-]+)/gm, (m) => known([[cipherOf(m[1]), C, 'encrypted key ' + m[1].toLowerCase()]])],
  // encrypted files and values: Ansible Vault, SOPS, Bitnami Sealed Secrets
  [/\$ANSIBLE_VAULT;1\.[12];AES256\b/g, () => [['aes-256', C, 'Ansible Vault'], ['hmac-sha256', I, 'Ansible Vault'], ['pbkdf2-sha256', C, 'Ansible Vault']]],
  [/\bENC\[AES256_GCM,data:/g, () => [['aes-256', C, 'SOPS encrypted value']]],
  [/^kind:[ \t]*["']?(SealedSecret|CertificateSigningRequest)["']?[ \t]*$/gm, (m, t, i) => { const d = doc(t, i); return m[1] === 'SealedSecret' ? (/bitnami\.com/.test(d) ? [['rsa-oaep', C, 'Sealed Secret'], ['aes-256', C, 'Sealed Secret']] : []) : /certificates\.k8s\.io/.test(d) ? [['x509-classic', ID, 'Kubernetes certificate signing request']] : []; }],
  [/["']kty["'][ \t]*:[ \t]*["'](RSA|EC|OKP)["']/g, (m, t, i) => jwk(m[1], t.slice(Math.max(0, i - 4000), i).split(/[{}]/).pop() + t.slice(i, i + 4000).split(/[{}]/)[0])],
  // Kubernetes: cert-manager, TLS Secrets, encryption at rest; a base64 PEM block anywhere
  [/^kind:[ \t]*["']?(Certificate|CertificateRequest|Issuer|ClusterIssuer)["']?[ \t]*$/gm, (m, t, i) => { const d = doc(t, i); return /cert-manager\.io/.test(d) ? [['x509-classic', ID, 'cert-manager ' + m[1]], ...(m[1] === 'Certificate' && !/^[ \t]+algorithm:/m.test(d) ? [['rsa', ID, 'cert-manager default key, RSA 2048']] : [])] : []; }],
  [/\btype["']?[ \t]*[:=][ \t]*["']?kubernetes\.io\/tls\b/g, () => [['x509-classic', ID, 'Kubernetes TLS Secret']]],
  [/^[ \t]*-[ \t]*(aescbc|aesgcm|secretbox|kms)[ \t]*:/gm, (m, t, i) => (/EncryptionConfiguration/.test(t.slice(Math.max(0, i - 4000), i)) ? encryption(m[1], t.slice(i, i + 600).split(/\n[ \t]*-[ \t]*(?:aescbc|aesgcm|secretbox|kms|identity)[ \t]*:/)[0]) : [])],
  [/LS0tLS1CRUdJTi[A-Za-z0-9+\/]{46,}/g, (m) => pem64(m[0])],
  // Terraform and CloudFormation resources
  [/\bresource[ \t]+"([\w-]+)"[ \t]+"[^"\n]*"[ \t]*\{/g, (m, t, i) => resource(m[1], t.slice(i + m[0].length, i + 6000).split(/\n\}/)[0])],
  [/\bType["']?[ \t]*:[ \t]*["']?(AWS::[\w:]+)/g, (m, t, i) => resource(m[1], t.slice(i + m[0].length, i + 3000).split(/\bType["']?[ \t]*:[ \t]*["']?AWS::/)[0])],
  [/\b(type|key_type)[ \t]*=[ \t]*"([\w-]+)"/g, (m, t, i) => (/^vault_(?:transit|pki)/.test(hclType(t, i)) ? known(keyHits(m[2] + sizes(siblings(t, i)), m[2], 'Vault key type ' + m[2])) : [])],
  [/<Certificate\b[^>]*?\btype="(RSA|EC|DSA)"/g, (m) => keyHits(m[1], '', 'Tomcat certificate key ' + m[1])],
  [/\bpublic_key[ \t]*=[ \t]*file\(\s*"([^"\n]*)"/g, (m) => { const f = SSH_FILE.exec(m[1]); return f ? [[sshOf(f[1]), ID, 'SSH public key file']] : []; }],
  [/\b(?:sse_algorithm|SSEAlgorithm|server_side_encryption|ServerSideEncryption)["']?[ \t]*[:=][ \t]*["']?(?:AES256|aws:kms)\b/g, () => [['aes-256', C, 'storage encryption AES-256']]],
  [/\b(storage_encrypted|encrypted|at_rest_encryption_enabled|transit_encryption_enabled)[ \t]*=[ \t]*true\b/g, (m, t, i) => (/^aws_/.test(hclType(t, i)) ? /^transit/.test(m[1]) ? marker(t, 'AWS encryption in transit') : [['aes-256', C, 'AWS storage encryption AES-256']] : [])],
  [/\b(?:StorageEncrypted|Encrypted)["']?[ \t]*:[ \t]*["']?true\b/g, (m, t, i) => (/AWS::/.test(doc(t, i)) ? [['aes-256', C, 'AWS storage encryption AES-256']] : [])],
  // Ansible community.crypto
  [/^[ \t]*(?:-[ \t]+)?(?:community\.crypto\.)?(openssl_privatekey(?:_pipe)?|openssh_keypair|openssl_csr(?:_pipe)?|x509_certificate(?:_pipe)?|acme_certificate|openssl_pkcs12|x509_crl|ecs_certificate|openssl_dhparam)[ \t]*:/gm, (m, t, i) => ansible(m[1], children(t, i, ind(m[0])))],
  // manifests: npm and Composer sections, requirements files, TOML dependency tables, quoted Python requirements, setup.cfg,
  // conda and pub, go.mod, Maven, Gradle, NuGet, Gemfile, mix.exs
  [lib('"', '"[ \\t]*:', 'gi'), (m, t, i, path) => (!LOCKS.test(base(path)) && /"(?:(?:dev|peer|optional)?[dD]ependencies|require(?:-dev)?|imports)"\s*:\s*\{[^{}]*$/.test(t.slice(Math.max(0, i - 4000), i)) ? dep(m[1], 'dependency') : [])],
  [lib('^[ \\t]*', '[ \\t]*(?:\\[[^\\]\\n]*\\])?(?=[ \\t]*(?:[<>=!~;@,]|$))', 'gim'), (m, t, i, path) => (REQS.test(base(path)) || /^setup\.cfg$/.test(base(path)) && cfgReq(t, i) ? dep(m[1], 'requirement') : [])],
  [/^[ \t]*[A-Za-z0-9][\w.-]*[ \t]*\[([^\]\n]*)\]/gm, (m, t, i, path) => (REQS.test(base(path)) ? deps(m[1].split(','), 'requirement extra') : [])],
  [lib('^[ \\t]*["\']?', '["\']?[ \\t]*(?:\\.workspace)?[ \\t]*=', 'gim'), (m, t, i, path) => (TOML.test(base(path)) && DEP_SECTION.test(section(t, i)) ? dep(m[1], 'dependency') : [])],
  [/^[ \t]*\[(?:[^\]\n]*\.)?(?:dev-|build-)?dependencies\.([\w-]+)\][ \t]*$/gm, (m, t, i, path) => (TOML.test(base(path)) ? dep(m[1], 'crate') : [])],
  [/\bpackage[ \t]*=[ \t]*"([\w-]+)"/g, (m, t, i, path) => (TOML.test(base(path)) && DEP_SECTION.test(section(t, i)) ? dep(m[1], 'crate') : [])],
  [lib('["\']', '[ \\t]*(?:\\[[^\\]"\'\\n]*\\])?[ \\t]*(?:(?:[<>=!~]=?|===)[^"\'\\n]*|;[^"\'\\n]*|@[^"\'\\n]*)?["\']', 'gi'), (m, t, i, path) => (pyReq(t, i, path) ? dep(m[1], 'requirement') : [])],
  [/["'][A-Za-z0-9][\w.-]*[ \t]*\[([^\]"'\n]*)\][^"'\n]*["']/g, (m, t, i, path) => (pyReq(t, i, path) ? deps(m[1].split(','), 'requirement extra') : [])],
  [lib('^[ \\t]*-[ \\t]+', '(?:[ \\t]*[=<>!~][^\\n]*)?[ \\t]*$', 'gim'), (m, t, i) => (/^(?:dependencies|pip)$/.test(parents(t, i + m[0].indexOf(m[1]))[0]) ? dep(m[1], 'conda dependency') : [])],
  [lib('^[ \\t]+', '[ \\t]*:', 'gim'), (m, t, i, path) => (/^pubspec\.ya?ml$/.test(base(path)) && /^(?:dev_)?dependencies$/.test(parents(t, i + m[0].indexOf(m[1]))[0]) ? dep(m[1], 'pub package') : [])],
  [lib('^[ \\t]*(?:require[ \\t]+)?', '(?:\\/v\\d+)?[ \\t]+v\\d', 'gim'), (m, t, i, path) => (/^go\.mod$/.test(base(path)) ? dep(m[1], 'Go module') : [])],
  [lib('<artifactId>[ \\t]*', '[ \\t]*<\\/artifactId>', 'gi'), (m, t, i) => (/<dependency>(?:(?!<\/dependency>)[^])*$/.test(t.slice(Math.max(0, i - 1500), i)) ? dep(m[1], 'Maven artifact') : [])],
  [lib('["\'][\\w.-]+:', '(?::[^"\'\\s]*)?["\']', 'gi'), (m, t, i, path) => (/\.gradle(?:\.kts)?$|\.versions\.toml$/.test(base(path)) ? dep(m[1], 'Gradle artifact') : [])],
  [lib('\\bgroup[ \\t]*[:=][ \\t]*["\'][\\w.-]+["\'][ \\t]*,[ \\t]*name[ \\t]*[:=][ \\t]*["\']', '["\']', 'gi'), (m, t, i, path) => (/\.gradle(?:\.kts)?$|\.versions\.toml$/.test(base(path)) ? dep(m[1], 'Gradle artifact') : [])],
  [lib('<(?:PackageReference|PackageVersion|package)\\b[^>]*?\\b(?:Include|id)[ \\t]*=[ \\t]*"', '"', 'gi'), (m) => dep(m[1], 'NuGet package')],
  [lib('^[ \\t]*gem[ \\t]+["\']', '["\']', 'gim'), (m) => dep(m[1], 'gem')],
  [/\{[ \t]*:(\w+)[ \t]*,/g, (m, t, i, path) => (/^mix\.exs$/.test(base(path)) ? dep(m[1], 'Hex package') : [])],
  // content pinned by hash: lockfiles, pip --hash, image digests, Terraform provider locks; dependencies pinned by git commit
  [/\bintegrity:?[ \t]+["']?(sha512|sha384|sha256|sha1)-[A-Za-z0-9+\/]/g, (m) => [[m[1] === 'sha1' ? 'sha1' : 'sri-' + m[1], I, 'lockfile integrity ' + m[1]]]],
  [/(?<![\w-])sha(256|384|512)[:=][0-9a-f]{64,128}\b/g, (m) => [[HASH_PIN.get(m[1]), I, 'pinned by sha' + m[1]]]],
  [/^checksum[ \t]*=[ \t]*"[0-9a-f]{64}"|^[ \t]+checksum:[ \t]*(?:\w+\/)?[0-9a-f]{128}\b/gm, (m) => [[/"/.test(m[0]) ? 'sha-256' : 'sha-512', I, 'lockfile checksum']]],
  [/"(?:h1:[A-Za-z0-9+\/]{43}=|zh:[0-9a-f]{64})"/g, () => [['sha-256', I, 'provider lock hash']]],
  [/"shasum"[ \t]*:[ \t]*"[0-9a-f]{40}"/g, () => [['sha1', I, 'Composer lock shasum']]],
  [/\b(?:rev|commit)[ \t]*=[ \t]*"[0-9a-f]{40}"|[?&]ref=[0-9a-f]{40}\b|(?:git\+[\w+.:\/@-]*|github:[\w.\/-]+|\.git)[#@][0-9a-f]{40}\b/g, () => [['git-sha1', I, 'dependency pinned by git commit']]],
];

export default Object.freeze({ NAME, applies, RULES });
