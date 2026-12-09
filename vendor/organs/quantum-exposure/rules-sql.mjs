// rules-sql.mjs — SQL files in every dialect: PostgreSQL (pgcrypto, pgsodium, pgjwt, server settings, role passwords,
// subscriptions and foreign servers), MySQL and MariaDB, SQL Server (T-SQL), Oracle (DBMS_CRYPTO, the obfuscation
// toolkit, TDE), SQLite and SQLCipher, and the warehouses and engines (Snowflake, BigQuery, Redshift, Spark and
// Databricks, Trino and Presto, ClickHouse, DuckDB).
//   { NAME, applies(kind, path), RULES: [[regex (global), fn(match, text, index, path) → [[primitive, axis, via], ...]], ...] }
// A function counts only as a call: its name followed by "(" in code. Code is everything outside a string, a quoted
// identifier and a comment (the reader has blanked -- and /* */; MySQL # lines, SQL*Plus REM and PROMPT lines, psql
// backslash commands and Jinja {# #} are words here too). A PL/pgSQL body in dollar quotes is code, and so is the SQL
// handed to EXECUTE, EXECUTE IMMEDIATE, sp_executesql or PREPARE, or written as a quoted routine body. A name being
// defined, granted or dropped as a routine, or a table written before its column list, is not a call, and a column,
// table or index named for a hash is not a use. An algorithm named in a string counts only as the argument of one of
// these calls or the value of one of these statements; a statement that reads or writes rows (INSERT, SELECT,
// UPDATE … SET) holds data, not settings. An argument is read as a literal, or through the variable or constant it
// names (every value the file assigns to it). Pure and total: every table is words split when the module loads.
import { table, aesOf, cipherOf, JWT } from './lexicon.mjs';

export const NAME = 'sql';

/** applies(kind, path) → SQL files: read with -- comments, named .sql, .psql, .pgsql or .plsql */
export function applies(kind, path) { return /^dash [^]*\.(?:sql|psql|pgsql|plsql)$/i.test(String(kind) + ' ' + String(path)); }

const I = 'integrity', C = 'confidentiality', D = 'identity';
const AX = { I, C, D };
const get = (tb, k) => (Object.hasOwn(tb, k) ? tb[k] : undefined);
const words = (tb) => Object.keys(tb).join('|');
/** tag(v) → " v" when v reads as an algorithm name, else nothing: a via never carries a key, a password or a line */
const tag = (v) => (/^[\w.:/+-]{1,40}$/.test(v) ? ' ' + v : '');
/** axisOf(p) → identity for an RSA key, integrity for a MAC, else confidentiality */
const axisOf = (p) => (/^rsa$/.test(p) ? D : /^hmac/.test(p) ? I : C);

// ── names ───────────────────────────────────────────────────────────────────────────────────────────────────────────
const HASH = table('md5:md5 sha:sha1 sha1:sha1 sh1:sha1 sha224:sha-256 sha2224:sha-256 sha256:sha-256 sha2256:sha-256 sh256:sha-256 sha384:sha-384 sha2384:sha-384 sh384:sha-384 sha512:sha-512 sha2512:sha-512 sh512:sha-512 sha512224:sha-512 sha512256:sha-512 sha3:sha3 sha3224:sha3 sha3256:sha3 sha3384:sha3 sha3512:sha3 blake2b:blake2 blake2s:blake2 blake3:blake3');
/** hashOf(name) → the hash a name stands for in any dialect's spelling (sha256, SHA2_256, HASH_SH256's SH256), else unknown */
const hashOf = (v) => get(HASH, v.toLowerCase().replace(/[\W_]+/g, '')) ?? 'unknown';
const HMAC = table('sha1:hmac-sha1 md5:hmac-md5 sha-256:hmac-sha256 sha-384:hmac-sha384 sha-512:hmac-sha512');
const hmacOf = (v) => get(HMAC, hashOf(v)) ?? 'unknown';
// hash functions called by name (PostgreSQL, MySQL, BigQuery, Snowflake, Redshift, Spark, Trino, SQLite, ClickHouse, DuckDB)
const FN = table('md5:md5 md4:unknown halfmd5:md5 md5_hex:md5 md5_binary:md5 md5_number_lower64:md5 md5_number_upper64:md5 sha:sha1 sha1:sha1 func_sha1:sha1 sha1_hex:sha1 sha1_binary:sha1 sha1_query:sha1 sha224:sha-256 sha256:sha-256 sha384:sha-384 sha512:sha-512 sha512_256:sha-512 sha3:sha3 sha3_query:sha3 sha3_agg:sha3 blake3:blake3 crypto_md5:md5 crypto_sha1:sha1 crypto_sha256:sha-256 crypto_sha384:sha-384 crypto_sha512:sha-512 crypto_blake3:blake3 hash_md5:md5 hash_sha1:sha1 hash_sha256:sha-256 hash_sha512:sha-512');
// Db2 and Informix encryption functions
const DB2ENC = table('encrypt_tdes:3des encrypt_rc2:unknown encrypt_aes:aes-unknown encrypt_aes256:aes-256');
const BITS = table('0:sha-256 224:sha-256 256:sha-256 384:sha-384 512:sha-512');
// pgcrypto gen_salt types, and a crypt() salt by its prefix
const SALT = table('bf:bcrypt md5:md5 des:des xdes:des sha256crypt:sha-256 sha512crypt:sha-512');
const SALTS = [[/^\$2[abxy]?\$/, 'bcrypt'], [/^\$1\$/, 'md5'], [/^\$5\$/, 'sha-256'], [/^\$6\$/, 'sha-512'], [/^[./\w]{2}/, 'des']];
const saltOf = (v) => (SALTS.find(([re]) => re.test(v)) ?? [, 'unknown'])[1];
const SALTLIKE = /^(?:\$[1256][abxy]?\$|[./\w]{2}$)/;
const PGPC = table('aes:aes-128 aes128:aes-128 aes192:aes-192 aes256:aes-256 3des:3des bf:unknown cast5:unknown');
// an OpenSSL-style mode name given first (ClickHouse encrypt, decrypt, aes_encrypt_mysql)
const MODE = /^(?:aes|des|chacha20|rc4|sm4|bf)-[\w-]+$/i;
const TALG = table('aes_128:aes-128 aes_192:aes-192 aes_256:aes-256 triple_des:3des triple_des_3key:3des des:des desx:des rc2:unknown rc4:rc4 rc4_128:rc4 rsa_512:rsa rsa_1024:rsa rsa_2048:rsa rsa_3072:rsa rsa_4096:rsa');
const AEALG = table('rsa_oaep:rsa-oaep aead_aes_256_cbc_hmac_sha_256:aes-256:hmac-sha256');
const ORAC = table('aes256:aes-256 aes192:aes-192 aes128:aes-128 3des168:3des 3des:3des des:des');
const oraCipher = (v) => get(ORAC, v.toLowerCase().replace(/[^a-z0-9]/g, '')) ?? 'unknown';
const OBF = table('md5:md5 des3encrypt:3des des3decrypt:3des des3getkey:3des desencrypt:des desdecrypt:des desgetkey:des');
const PLUGIN = table('mysql_native_password:sha1:C caching_sha2_password:sha-256:C sha256_password:sha-256:C sha256_hash:sha-256:C double_sha1_password:sha1:C double_sha1_hash:sha1:C bcrypt_password:bcrypt:C bcrypt_hash:bcrypt:C scram_sha256_password:pbkdf2-sha256:C ed25519:ed25519:D auth_ed25519:ed25519:D parsec:ed25519:D ssl_certificate:x509-classic:D mysql_old_password:unknown:C');
const SSHT = table('ssh-rsa:ssh-rsa ssh-ed25519:ssh-ed25519 ssh-dss:dsa sk-ssh-ed25519@openssh.com:ssh-ed25519');
const SODIUM = table('aead_xchacha20poly1305_ietf:chacha20-poly1305:C aead_det:chacha20-poly1305:C aead_ietf:chacha20-poly1305:C secretstream:chacha20-poly1305:C stream_xchacha20:chacha20-poly1305:C secretbox:xsalsa20-poly1305:C signcrypt:ed25519:D sign:nacl-sign:D box:nacl-box:C auth_hmacsha256:hmac-sha256:I auth_hmacsha512:hmac-sha512:I auth:hmac-sha512:I generichash:blake2:I kdf:blake2:C pwhash:argon2:C hash_sha256:sha-256:I hash_sha512:sha-512:I kx:x25519:C');
const PWENC = table('md5:md5 on:md5 true:md5 scram-sha-256:pbkdf2-sha256 crdb-bcrypt:bcrypt');
const PWHASH = table('md5:md5 scr:pbkdf2-sha256 sha:sha-256');
const VERIFIER = [[/(?:^|;)S:/i, 'sha1'], [/(?:^|;)T:/i, 'sha-512'], [/(?:^|;)H:/i, 'md5'], [/^[0-9a-f]{16}$/i, 'des']];
const COMPAT = table('1:hmac-sha1:pbkdf2-sha1 2:hmac-sha1:pbkdf2-sha1 3:hmac-sha1:pbkdf2-sha1 4:hmac-sha512:pbkdf2-sha256');
const ASYM = table('rsa:rsa dsa:dsa dh:dh'), MSHASH = table('1:sha1 2:sha-512');
const CRYPT = table('2:bcrypt 2a:bcrypt 2b:bcrypt 2x:bcrypt 2y:bcrypt 1:md5 5:sha-256 6:sha-512');
const LDAP = table('ssha:sha1 sha:sha1 ssha256:sha-256 sha256:sha-256 ssha512:sha-512 sha512:sha-512 md5:md5 smd5:md5');
const PAIR = table('[:] {:} (:) <:>');
const ON = /^(?:on|true|yes|1|force|required?)$/i;
const ABS = /^(?:[/\\~$%{]|[a-z]:)/i;

// ── where the code is ───────────────────────────────────────────────────────────────────────────────────────────────
// one cache, for the text being scanned: its strings, its assignments, and what the whole file declares
let memoText = null, memo = new Map();
function once(t, key, make) {
  if (memoText !== t) { memoText = t; memo = new Map(); }
  if (!memo.has(key)) memo.set(key, make());
  return memo.get(key);
}
// what is not code: dollar quotes (a routine body after AS, DO or EXECUTE is code), Oracle q'[…]' quotes, MySQL # comments,
// psql backslash commands, SQL*Plus REM and PROMPT lines, Jinja {# #} comments, and '…', "…" and `…` quotes
const TOK = /(?<d>(?<![\w$])\$(?:[A-Za-z_]\w*)?\$)|(?<qq>(?<![\w'])[nN]?[qQ]'(?<qc>\S))|(?<line>(?<=(?:^|;)[ \t]*)(?:\\(?=[a-z])|(?:REM(?:ARK)?|PROMPT)\b)|(?<=^|[\s;])#+(?=[ \t]|$))|(?<j>\{#)|['"`]/gim;
const CODEBODY = /\b(?:AS|DO|EXECUTE|LANGUAGE[ \t]+\w+)\s*$/i;
const MYSQLISH = /`[\w$]+`|\bENGINE[ \t]*=|\bAUTO_INCREMENT\b|\bDELIMITER\b|\bLOCK[ \t]+TABLES\b/i;
const ODD = /(?:^|[^\\])(?:\\\\)*\\$/;
/** upto(t, close, k) → the index just past the first close at or after k, or the end of the text */
const upto = (t, close, k) => { const z = t.indexOf(close, k); return ~z ? z + close.length : t.length; };
/** quoted(t, a, esc) → the index just past the string opened at a: a doubled quote is one quote, and with esc a
 *  backslash escapes the quote after it */
function quoted(t, a, esc) {
  const q = t[a];
  for (let k = a + 1; ;) {
    const z = t.indexOf(q, k);
    if (!~z) return t.length;
    if (esc && ODD.test(t.slice(Math.max(0, z - 40), z))) k = z + 1;
    else if (t[z + 1] === q) k = z + 2;
    else return z + 1;
  }
}
/** spanned(t) → { own, list }: own[i] numbers the span position i lies in (0: code), list[n] is that span [open, end] */
function spanned(t) {
  return once(t, 'spans', () => {
    const own = new Int32Array(t.length), list = [null], body = [], esc = MYSQLISH.test(t), dollar = !/\bDELIMITER\b/i.test(t);
    const tok = new RegExp(TOK.source, TOK.flags);
    for (let m = tok.exec(t); m; m = tok.exec(t)) {
      const a = m.index, g = m.groups;
      let end;
      if (g.d) {
        if (!dollar) continue;
        if (body.at(-1) === g.d) { body.pop(); continue; }
        if (CODEBODY.test(t.slice(Math.max(0, a - 60), a))) { body.push(g.d); continue; }
        end = upto(t, g.d, a + g.d.length);
      } else if (g.qq) end = upto(t, (get(PAIR, g.qc) ?? g.qc) + "'", a + g.qq.length);
      else if (g.line) end = upto(t, '\n', a);
      else if (g.j) end = upto(t, '#}', a + 2);
      else end = quoted(t, a, esc || /(?<!\w)[eE]$/.test(t.slice(Math.max(0, a - 2), a)));
      own.fill(list.length, a, end);
      list.push([a, end]);
      tok.lastIndex = end;
    }
    return { own, list };
  });
}
/** spanAt(t, i) → the [open, end] of the string, quoted name or comment line position i lies in, or null in code */
export const spanAt = (t, i) => { const s = spanned(t); return s.list[s.own[i]] ?? null; };
// what a whole file is written for: MySQL (backquoted names, ENGINE=, DELIMITER), Spark (USING DELTA, TBLPROPERTIES,
// base64 around aes_encrypt), pgjwt
const HINTS = { mysql: MYSQLISH, spark: /\bUSING[ \t]+(?:DELTA|PARQUET|ICEBERG|ORC|AVRO)\b|\bTBLPROPERTIES\b|\b(?:un)?base64[ \t]*\(|\bsecret[ \t]*\([ \t]*'|\bZORDER[ \t]+BY\b/i, pgjwt: /\bpgjwt\b/i };
const has = (t, k) => once(t, k, () => HINTS[k].test(t));
/** codeAll(t, re) → every match of re (global) that starts in code */
const codeAll = (t, re) => [...t.matchAll(re)].filter((m) => !spanAt(t, m.index));

// SQL that runs: a string handed to EXECUTE, EXECUTE IMMEDIATE, EXECUTE format, EXEC, sp_executesql or PREPARE, or a
// quoted routine body after AS in CREATE FUNCTION or CREATE PROCEDURE
const RUN = /(?:\bEXEC(?:UTE)?(?:[ \t]+IMMEDIATE)?(?:[ \t]*\(|[ \t]+format[ \t]*\()?|\bsp_executesql(?:[ \t]+@stmt[ \t]*=)?|\bPREPARE[ \t]+\w+[ \t]+FROM)[ \t]*[NnEe]?$/i;
const ROUTINE = /^\s*CREATE[ \t]+(?:OR[ \t]+REPLACE[ \t]+)?(?:FUNCTION|PROCEDURE)\b/i;
/** stmt(s, i) → the statement before i: back to the last ";" (at most 3000 characters) */
export const stmt = (s, i) => { const w = s.slice(Math.max(0, i - 3000), i); return w.slice(w.lastIndexOf(';') + 1); };
/** ran(t, a) → the string opened at a is SQL that runs */
const ran = (t, a) => { const pre = t.slice(Math.max(0, a - 80), a); return /^['"]$/.test(t[a]) && (RUN.test(pre) || (/\bAS[ \t]*[NnEe]?$/i.test(pre) && ROUTINE.test(stmt(t, a)))); };
const VERB = /\b(?:CREATE|ALTER|BACKUP|RESTORE|OPEN|GRANT|UPDATE|INSERT|SELECT|DELETE|MERGE|SET)\b/gi;
const verbs = (s, i) => stmt(s, i).replace(/'(?:[^']|'')*'/g, "''").match(VERB) ?? [];
/** data(s, i) → the statement around i reads or writes rows (INSERT, SELECT, DELETE, UPDATE … SET): its values are data */
export const data = (s, i) => { const v = verbs(s, i); return /^(?:INSERT|SELECT|DELETE|UPDATE|MERGE)$/i.test(v.at(-1) ?? '') || /^UPDATE$/i.test(v.at(-2) ?? ''); };
/** tail(s, i) → the statement from i on: to the next ";" or a GO line (at most 800 characters) */
const tail = (s, i) => s.slice(i, i + 800).split(/;|\n[ \t]*GO\b/i)[0];

/** R(re, fn) → a rule that speaks in code, and in SQL that runs (read with its doubled quotes made single) */
function R(re, fn) {
  return [re, (m, t, i) => {
    const sp = spanAt(t, i);
    if (!sp) return fn(m, t, i, t);
    if (!ran(t, sp[0])) return [];
    const q = t[sp[0]];
    return fn(m, t.slice(sp[0] + 1, sp[1]).replaceAll(q + q, q), t.slice(sp[0] + 1, i).replaceAll(q + q, q).length, t);
  }];
}
// a routine being defined, granted, commented or dropped; a package's own function (read by its own rule)
const SKIP = /(?:\b(?:FUNCTION|PROCEDURE|ROUTINE|AGGREGATE|OPERATOR)[ \t]+(?:IF[ \t]+(?:NOT[ \t]+)?EXISTS[ \t]+)?(?:[\w"]+[ \t]*\.[ \t]*)*|\b(?:DBMS_CRYPTO|DBMS_OBFUSCATION_TOOLKIT|DBMS_SQLHASH|AEAD|KEYS)[ \t]*\.[ \t]*)$/i;
// a table named before its column list (INSERT INTO md5 (…), CREATE TABLE sha1 (…)): a space before the "("
const TABLED = /\b(?:INTO|TABLE|EXISTS|REFERENCES|UPDATE|ONLY|VIEW|INDEX|TYPE|ON|JOIN|FROM|CONSTRAINT|DOMAIN|SEQUENCE)[ \t]+(?:[\w"]+\.)*$/i;
/** CALL(re, fn) → a rule for a call: re ends at its "("; fn(args, match, text, index, whole text) */
// a statement that grants, revokes, drops, alters or comments on routines lists their signatures, not calls
const LISTED = /^\s*(?:GRANT|REVOKE|DROP|ALTER|COMMENT)\b[^;]*?\b(?:FUNCTIONS?|PROCEDURES?|ROUTINES?|AGGREGATES?)\b/i;
// the routines a file defines: a call to one of them is a call to the file's own routine (its body is read on its own)
const defined = (t) => once(t, 'defined', () => new Set(codeAll(t, /\bCREATE[ \t]+(?:OR[ \t]+REPLACE[ \t]+)?(?:DEFINER[ \t]*=[ \t]*\S+[ \t]+)?(?:FUNCTION|PROCEDURE)[ \t]+(?:IF[ \t]+NOT[ \t]+EXISTS[ \t]+)?(?:"?\w+"?[ \t]*\.[ \t]*)*"?(\w+)"?[ \t]*\(/gi).map((x) => x[1].toLowerCase())));
const COLTYPE = /(?:\b(?:VARCHAR2|NVARCHAR2|N?CHAR|NUMBER|DATE|TIMESTAMP|RAW|BINARY_FLOAT|BINARY_DOUBLE|INTEGER|INT|FLOAT|N?CLOB|BLOB|VARCHAR|DECIMAL)(?:[ \t]*\([^)\n]*\))?(?:[ \t]+WITH(?:[ \t]+LOCAL)?[ \t]+TIME[ \t]+ZONE)?|\bMODIFY[ \t]*\(?[ \t]*"?\w+"?)[ \t]+$/i;
const CALL = (re, fn) => R(re, (m, s, i, all) => {
  const pre = s.slice(Math.max(0, i - 80), i);
  return SKIP.test(pre) || LISTED.test(stmt(s, i)) || defined(all).has(/^\w+/.exec(m[0])[0].toLowerCase()) || (/\s\($/.test(m[0]) && TABLED.test(pre)) ? [] : fn(callArgs(s, i + m[0].length), m, s, i, all);
});

// ── arguments and the values they hold ────────────────────────────────────────────────────────────────────────────
/** callArgs(s, k) → the arguments of the call whose "(" ends just before k, each trimmed (read within 4000 characters) */
export function callArgs(s, k) {
  const out = [];
  let depth = 0, q = '', cur = '';
  for (const c of s.slice(k, k + 4000)) {
    if (q) { cur += c; if (c === q) q = ''; continue; }
    if (/['"`]/.test(c)) q = c;
    else if (/[([]/.test(c)) depth++;
    else if (/[)\]]/.test(c)) { if (!depth) return [...out, cur.trim()]; depth--; }
    else if (c === ',' && !depth) { out.push(cur.trim()); cur = ''; continue; }
    cur += c;
  }
  return [...out, cur.trim()];
}
/** arg(args, k, names) → the argument named one of names (name => v, name := v), else the k-th */
const arg = (args, k, names) => { const re = new RegExp(`^(?:${names})[ \\t]*(?:=>|:=)[ \\t]*`, 'i'), hit = args.find((a) => re.test(a)); return hit ? hit.replace(re, '') : args[k] ?? ''; };
// an assignment or declaration: v_alg text := 'sha256', DECLARE @alg NVARCHAR(10) = N'SHA2_256', p_alg text DEFAULT
// 'md5', l_mode PLS_INTEGER := DBMS_CRYPTO.ENCRYPT_AES256 + …, SET @mode = '…'
const DECL = /(?<![\w@$#.])(?!(?:SET|DECLARE|SELECT|WHERE|AND|OR|ON|WHEN|IF|ELSIF)\b)([@:]?[A-Za-z_][\w$#]*)(?:[ \t]+(?:CONSTANT[ \t]+|AS[ \t]+)?[A-Za-z_][\w.%]*(?:[ \t]*\([^)\n]{0,40}\))?)?[ \t]*(?::=|=|\bDEFAULT\b)[ \t]*/gi;
/** exprAt(s, k) → the expression from k: to ";" or the end of a line no operator continues (at most 300 characters) */
const exprAt = (s, k) => s.slice(k, k + 300).split(/;|(?<![+|,(][ \t]*)\n(?![ \t]*[+|])/)[0];
/** decls(t) → every name the file assigns in code, with each expression assigned to it */
const decls = (t) => once(t, 'decls', () => {
  const map = new Map();
  for (const m of t.matchAll(DECL)) {
    if (spanAt(t, m.index)) continue;
    const k = m[1].toLowerCase(), l = map.get(k) ?? [];
    l.push(exprAt(t, m.index + m[0].length));
    map.set(k, l);
  }
  return map;
});
const IDENT = /^(?:[A-Za-z_][\w$#]*[ \t]*\.[ \t]*)*([@:]?[A-Za-z_][\w$#]*)$/;
/** exprs(a, all) → the argument, and when it names a variable or constant, every expression the file assigns to it */
const exprs = (a, all) => { const id = IDENT.exec(a); return id ? [a, ...(decls(all).get(id[1].toLowerCase()) ?? [])] : [a]; };
const LIT = /^(?:[NnEe]|_\w+[ \t]*)?(?:'((?:[^']|'')*)'|"((?:[^"]|"")*)")/;
/** vals(a, all) → the literal values an argument holds: a string or a number, itself or through what it names */
export const vals = (a, all) => exprs(a, all).flatMap((e) => { const x = e.trim(), l = LIT.exec(x); return l ? [(l[1] ?? l[2]).replace(/''|""/g, (d) => d[0])] : /^\d+$/.test(x) ? [x] : []; });
/** alg(values, of, axis, via) → one hit per value, read by of; one hit of('') (unknown) when no value is shown */
const alg = (vs, of, ax, via) => (vs.length ? vs : ['']).map((v) => [of(v), ax, via + tag(v)]);
const VALUE = /^(?:N?'((?:[^']|'')*)'|"([^"]*)"|([\w.:/+-]+))/;
/** valueAt(s, k) → the value a setting is given at k: quoted, or a bare word */
const valueAt = (s, k) => { const x = VALUE.exec(s.slice(k, k + 300)); return x ? x[1] ?? x[2] ?? x[3] : ''; };

// a key's size, from how the key is written: hex or base64 decoded, random bytes, a digest, or a literal of n characters
const KEYLEN = table('16:128 24:192 32:256');
const DIG = table('md5:16 sha1:20 sha224:28 sha256:32 sha384:48 sha512:64');
const hex = (h) => h.length / 2, b64 = (b) => Math.floor(b.replace(/=+$/, '').length * 3 / 4);
const KEYFORM = [
  [/^(?:\w+\.)?(?:decode|to_binary)[ \t]*\([ \t]*'([0-9a-f]*)'[ \t]*,[ \t]*'hex'/i, hex],
  [/^(?:\w+\.)?(?:decode|to_binary)[ \t]*\([ \t]*'([\w+/=]*)'[ \t]*,[ \t]*'base64'/i, b64],
  [/^(?:\w+\.)?(?:unhex|from_hex|hextoraw|hex_decode_binary)[ \t]*\([ \t]*'([0-9a-f]*)'/i, hex],
  [/^(?:\w+\.)?(?:unbase64|from_base64|base64_decode_binary)[ \t]*\([ \t]*'([\w+/=]*)'/i, b64],
  [/^(?:X'|0x|E?'\\\\?x)([0-9a-f]*)/i, hex],
  [/^(?:\w+\.)?(?:gen_random_bytes|random_bytes|crypt_gen_random|randombytes)[ \t]*\([ \t]*(\d+)/i, Number],
  [/^(?:\w+\.)?digest[ \t]*\([^]*,[ \t]*'(\w+)'[ \t]*\)$/i, (h) => get(DIG, h.toLowerCase())],
  [/^unhex[ \t]*\([ \t]*sha2[ \t]*\([^]*,[ \t]*(\d+)[ \t]*\)[ \t]*\)$/i, (n) => n / 8],
  [/^(?:(?:\w+\.)?(?:convert_to|cast_to_raw|string_to_raw|to_binary|binary)[ \t]*\([ \t]*)?(?:[NnEe]|_\w+[ \t]*)?'((?:[^']|'')*)'/i, (v) => v.replace(/''/g, "'").length],
];
/** keyBits(e) → '128', '192' or '256' when the expression shows a key of 16, 24 or 32 bytes, else '' */
const keyBits = (e) => { const x = e.trim(), f = KEYFORM.find(([re]) => re.test(x)); return f ? get(KEYLEN, String(f[1](f[0].exec(x)[1]))) ?? '' : ''; };
/** sized(key, all) → the key sizes an argument shows (itself or through what it names), or [''] when none */
const sized = (key, all) => { const b = exprs(key, all).map(keyBits).filter(Boolean); return b.length ? b : ['']; };
/** sizeAes(hits, key, all) → each AES of unknown size given the size its key shows */
const sizeAes = (hits, key, all) => hits.flatMap((h) => (h[0] === 'aes-unknown' ? sized(key, all).map((b) => [aesOf(b), h[1], h[2] + (b ? ', ' + b + '-bit key' : '')]) : [h]));
/** inRepo(v, n) → private-key-file when a key is loaded from a path inside the repository (not an absolute path) */
const inRepo = (v, n) => (v && !ABS.test(v) ? [['private-key-file', C, 'private key file in the repository, ' + n]] : []);
const WEAK = [[/(?:^|[:,\s])(?![!-])[^:,\s]*RC4/i, 'rc4'], [/(?:^|[:,\s])(?![!-])[^:,\s]*(?:3DES|DES-CBC3|DES-EDE3)/i, '3des']];
const weak = (v) => WEAK.filter(([re]) => re.test(v)).map(([, p]) => [p, C, 'TLS cipher list offers ' + p]);

// ── what the whole file declares ─────────────────────────────────────────────────────────────────────────────────
const fileSalts = (t) => once(t, 'salts', () => codeAll(t, /\bgen_salt[ \t]*\([ \t]*'(\w+)'/gi).map((x) => get(SALT, x[1].toLowerCase()) ?? 'unknown'));
const blockModes = (t) => once(t, 'modes', () => codeAll(t, /\bblock_encryption_mode[ \t]*:?=[ \t]*'([\w-]+)'/gi).map((x) => x[1]));
const PGPOPT = /cipher-algo[ \t]*=[ \t]*(\w+)/gi, S2K = /s2k-digest-algo[ \t]*=[ \t]*(\w+)/gi;
const pgpAlgos = (t) => once(t, 'pgp', () => [...t.matchAll(PGPOPT)].map((x) => x[1]));
const symKeys = (t) => once(t, 'symkeys', () => codeAll(t, /\bCREATE[ \t]+SYMMETRIC[ \t]+KEY[ \t]+\[?(#{0,2}\w+)\]?[^;]{0,400}?\bALGORITHM[ \t]*=[ \t]*(\w+)/gi).map((x) => [x[1].toLowerCase(), get(TALG, x[2].toLowerCase()) ?? 'unknown']));
/** symAlgs(t, name) → the cipher of the symmetric key named (lower case), else of every key the file creates, else unknown */
const symAlgs = (t, name) => { const keys = symKeys(t); return [keys.filter(([k]) => k === name), keys, [[, 'unknown']]].find((l) => l.length).map(([, p]) => [p, C, 'SQL Server symmetric key']); };
// Oracle DBMS_CRYPTO: the constants each function takes, and their numbers (a cipher suite's low byte names its cipher)
const ORAENC = table('encrypt_des:des encrypt_3des_2key:3des encrypt_3des:3des encrypt_aes:aes-unknown encrypt_aes128:aes-128 encrypt_aes192:aes-192 encrypt_aes256:aes-256 encrypt_rc4:rc4 encrypt_pbe_md5des:des:md5 des_cbc_pkcs5:des des3_cbc_pkcs5:3des');
const ENC = [/\b(ENCRYPT_(?:AES256|AES192|AES128|AES|3DES_2KEY|3DES|DES|RC4|PBE_MD5DES)|DES3?_CBC_PKCS5)\b/gi, (x) => get(ORAENC, x.toLowerCase()), table('1:des 2:3des 3:3des 4:aes-unknown 5:des 6:aes-128 7:aes-192 8:aes-256 129:rc4'), C];
const ORA = {
  hash: [/\bHASH_(MD4|MD5|SH1|SH256|SH384|SH512)\b/gi, hashOf, table('1:unknown 2:md5 3:sha1 4:sha-256 5:sha-384 6:sha-512'), I],
  mac: [/\bHMAC_(MD5|SH1|SH256|SH384|SH512)\b/gi, hmacOf, table('1:hmac-md5 2:hmac-sha1 3:hmac-sha256 4:hmac-sha384 5:hmac-sha512'), I],
  encrypt: ENC, decrypt: ENC,
};
/** oracle(f, typ, key, all, via) → what a DBMS_CRYPTO call's typ shows: its constants (itself, or through the variable it
 *  names), its number, else the constants of that kind the file uses, else unknown; AES sized by its key */
function oracle(f, typ, key, all, via) {
  const [re, of, num, ax] = ORA[f], ex = exprs(typ, all);
  const own = ex.flatMap((e) => [...e.matchAll(re)].flatMap((x) => [].concat(of(x[1]))));
  const n = ex.flatMap((e) => (/^\d+$/.test(e.trim()) ? [].concat(get(num, String(e.trim() % 256)) ?? []) : []));
  const ids = [own, n, once(all, 'ora ' + f, () => codeAll(all, re).flatMap((x) => [].concat(of(x[1])))), ['unknown']].find((l) => l.length);
  return sizeAes(ids.map((p) => [p, ax, via]), key, all);
}
/** plugin(w) → what an authentication plugin hashes or signs with */
const plugin = (w) => { const p = get(PLUGIN, w.toLowerCase()); return p ? [[p[0], AX[p[1]], 'auth plugin ' + w.toLowerCase()]] : []; };
/** sshKey(s) → the key type a ClickHouse ssh_key login names */
const sshKey = (s) => { const t = /\bTYPE[ \t]+'(ssh-rsa|ssh-ed25519|ssh-dss|ecdsa-sha2-nistp\d+|sk-[\w@.-]+)'/i.exec(s); return [[t ? get(SSHT, t[1].toLowerCase()) ?? 'ssh-ecdsa' : 'unknown', D, 'ClickHouse ssh_key' + (t ? tag(t[1]) : '')]]; };

// server settings set from SQL (ALTER SYSTEM SET, SET GLOBAL, SET PERSIST, ALTER ROLE … SET, set_config), by kind
const SETTING = table('password_encryption:P ssl:T require_secure_transport:T ssl_ciphers:L ssl_cipher:L tls_ciphersuites:L tls_version:L admin_ssl_cipher:L admin_tls_version:L admin_tls_ciphersuites:L ssl_min_protocol_version:L ssl_max_protocol_version:L ssl_ecdh_curve:G ssl_groups:G ssl_cert_file:X ssl_ca_file:X ssl_crl_file:X ssl_dh_params_file:H ssl_cert:X ssl_ca:X ssl_capath:X admin_ssl_cert:X admin_ssl_ca:X ssl_key_file:K ssl_key:K admin_ssl_key:K block_encryption_mode:B default_authentication_plugin:A authentication_policy:A innodb_redo_log_encrypt:E innodb_undo_log_encrypt:E binlog_encryption:E default_table_encryption:E innodb_encrypt_tables:M innodb_encrypt_log:M encrypt_binlog:M encrypt_tmp_files:M aria_encrypt_tables:M caching_sha2_password_private_key_path:R sha256_password_private_key_path:R tablespace_encryption_default_algorithm:O');
const SETS = {
  P: (v) => [].concat(get(PWENC, v.toLowerCase()) ?? []).map((p) => [p, C, 'password_encryption' + tag(v)]),
  T: (v, n) => (ON.test(v) ? [['tls-classic', C, n + ' on']] : []),
  L: (v, n) => (v ? [['tls-classic', C, 'TLS setting ' + n], ...weak(v)] : []),
  G: (v, n) => (v ? [[/mlkem|kyber/i.test(v) ? 'tls-pq-hybrid' : 'tls-classic', C, 'TLS groups ' + n]] : []),
  X: (v, n) => (v ? [['x509-classic', D, 'certificate file ' + n]] : []),
  K: (v, n) => inRepo(v, n),
  S: (v, n) => (/^(?:require|verify-ca|verify-full)$/i.test(v) ? [['tls-classic', C, n + tag(v)]] : []),
  B: (v) => [[cipherOf(v), C, 'block_encryption_mode' + tag(v)]],
  A: (v) => (v.match(/\w+/g) ?? []).flatMap(plugin),
  E: (v, n) => (ON.test(v) ? [['aes-256', C, n + ', AES-256']] : []),
  M: (v, n) => (ON.test(v) ? [['aes-unknown', C, n]] : []),
  R: (v, n) => [['rsa', C, n], ...inRepo(v, n)],
  O: (v) => [[oraCipher(v), C, 'tablespace encryption default' + tag(v)]],
  H: (v, n) => (v ? [['dh', C, 'Diffie-Hellman parameters ' + n]] : []),
};
/** setting(n, v, kinds) → what setting n (of kinds, by default the server settings) given v configures */
const setting = (n, v, kinds = SETTING) => { const h = get(SETS, get(kinds, n.toLowerCase()) ?? ''); return h ? h(v, n.toLowerCase()) : []; };
const SET_RE = new RegExp(`(?<![\\w.@])(?:@@(?:(?:global|session|persist|persist_only)\\.)?)?"?(${words(SETTING)})"?[ \\t]*(?:=|:=|TO\\b)[ \\t]*`, 'gi');
const SETBEFORE = /(?:\bSET|,)\s+(?:(?:GLOBAL|SESSION|LOCAL|PERSIST|PERSIST_ONLY)\s+)?$/i;
const CONNOPT = table('sslmode:S sslcert:X sslrootcert:X sslcrl:X sslkey:K');
const REPL = table('ssl:T ssl_ca:X ssl_capath:X ssl_cert:X ssl_crl:X ssl_crlpath:X ssl_key:K ssl_cipher:L tls_version:L tls_ciphersuites:L');
const CIPHERP = [
  [/key$/, () => [['aes-256', C, 'SQLCipher key, AES-256 by default']]],
  [/^cipher$/, (v) => [[cipherOf(v), C, 'SQLCipher cipher' + tag(v)]]],
  [/hmac/, (v) => [[hmacOf(v.replace(/^hmac_/i, '')), I, 'SQLCipher HMAC' + tag(v)]]],
  [/kdf/, (v) => [[/sha1$/i.test(v) ? 'pbkdf2-sha1' : 'pbkdf2-sha256', C, 'SQLCipher KDF' + tag(v)]]],
  [/compat/, (v) => [].concat(get(COMPAT, v) ?? []).map((p) => [p, axisOf(p), 'SQLCipher compatibility ' + v])],
];

// ── the rules ────────────────────────────────────────────────────────────────────────────────────────────────────
export const RULES = [
  // hash functions, every dialect
  CALL(new RegExp(`\\b(${words(FN)})[ \\t]*\\(`, 'gi'), (a, m) => [[get(FN, m[1].toLowerCase()), I, 'SQL ' + m[1].toLowerCase()]]),
  CALL(/\b(sha2|sha2_hex|sha2_binary)[ \t]*\(/gi, (a, m, s, i, all) => alg(vals(a[1] ?? '', all), (v) => get(BITS, v) ?? 'sha-256', I, 'SQL ' + m[1].toLowerCase())),
  // PostgreSQL pgcrypto
  CALL(/\bdigest[ \t]*\(/gi, (a, m, s, i, all) => alg(vals(arg(a, 1, 'type'), all), hashOf, I, 'pgcrypto digest')),
  CALL(/\bhmac[ \t]*\(/gi, (a, m, s, i, all) => alg(vals(arg(a, 2, 'type'), all), hmacOf, I, 'pgcrypto hmac')),
  CALL(/\bgen_salt[ \t]*\(/gi, (a, m, s, i, all) => alg(vals(a[0], all), (v) => get(SALT, v.toLowerCase()) ?? 'unknown', C, 'pgcrypto gen_salt')),
  CALL(/\bcrypt[ \t]*\(/gi, (a, m, s, i, all) => {
    const salt = arg(a, 1, 'salt'), g = /^(?:\w+\.)?gen_salt[ \t]*\(/i.exec(salt);
    if (g) return alg(vals(callArgs(salt, g[0].length)[0], all), (v) => get(SALT, v.toLowerCase()) ?? 'unknown', C, 'pgcrypto crypt, gen_salt');
    const lits = vals(salt, all), kinds = lits.length ? lits.map(saltOf) : fileSalts(all);
    return (kinds.length ? kinds : ['unknown']).map((p) => [p, C, 'pgcrypto crypt']);
  }),
  // encrypt and decrypt: pgcrypto (data, key, type), ClickHouse (mode, …), Snowflake (value, passphrase[, aad, method]),
  // MySQL ENCRYPT (str[, salt]): Unix crypt
  CALL(/\b(encrypt|decrypt|try_decrypt|trydecrypt)[ \t]*\(/gi, (a, m, s, i, all) => {
    const f = m[1].toLowerCase(), mode = vals(a[0], all).filter((v) => MODE.test(v)), snow = [['aes-256', C, 'Snowflake ' + f + ', AES-256-GCM']];
    const fb = /\bUSING[ \t]+(\w+)[^]*?(?:\bKEY[ \t]+(\S+)|$)/i.exec(a[0].replace(/\((?:[^()]|\([^()]*\))*\)/g, '()'));
    if (fb) return sizeAes([[cipherOf(fb[1]), C, 'Firebird ' + f + tag(fb[1])]], fb[2] ?? '', all);
    if (mode.length) return mode.map((v) => [cipherOf(v), C, 'ClickHouse ' + f + tag(v)]);
    switch (a.length) {
      case 1: return /^e/.test(f) ? [['des', C, 'MySQL ENCRYPT, Unix crypt']] : [];
      case 2: {
        const salt = /^e/.test(f) ? vals(a[1], all).filter((v) => SALTLIKE.test(v)) : [];
        if (salt.length) return salt.map((v) => [saltOf(v), C, 'MySQL ENCRYPT, Unix crypt']);
        return /^e/.test(f) && has(all, 'mysql') ? [['des', C, 'MySQL ENCRYPT, Unix crypt']] : snow;
      }
      case 3: return sizeAes(alg(vals(arg(a, 2, 'type'), all), cipherOf, C, 'pgcrypto ' + f), arg(a, 1, 'key'), all);
      default: return snow;
    }
  }),
  CALL(/\b(encrypt_iv|decrypt_iv)[ \t]*\(/gi, (a, m, s, i, all) => sizeAes(alg(vals(arg(a, 3, 'type'), all), cipherOf, C, 'pgcrypto ' + m[1].toLowerCase()), arg(a, 1, 'key'), all)),
  CALL(/\bpgp_(sym|pub)_(encrypt|decrypt)(?:_bytea)?[ \t]*\(/gi, (a, m, s, i, all) => {
    const opts = [...vals(a[2] ?? '', all), ...vals(a[3] ?? '', all)].join(','), own = [...opts.matchAll(PGPOPT)].map((x) => x[1]);
    const use = own.length ? own : /^d/i.test(m[2]) ? pgpAlgos(all) : [];
    return [['pgp', C, 'pgcrypto pgp_' + m[1].toLowerCase() + '_' + m[2].toLowerCase()],
      ...(use.length ? use : ['aes128']).map((v) => [get(PGPC, v.toLowerCase()) ?? 'unknown', C, 'pgcrypto cipher-algo' + tag(v)]),
      ...[...opts.matchAll(S2K)].map((x) => [hashOf(x[1]), C, 'pgcrypto s2k-digest-algo' + tag(x[1])])];
  }),
  CALL(/\bpgp_key_id[ \t]*\(/gi, () => [['pgp', D, 'pgcrypto pgp_key_id']]),
  // Db2 and Informix; Firebird 4 hashes and RSA (OAEP and PSS unless PKCS_1_5 is asked for)
  CALL(/\b(encrypt_tdes|encrypt_rc2|encrypt_aes256|encrypt_aes)[ \t]*\(/gi, (a, m) => [[get(DB2ENC, m[1].toLowerCase()), C, 'Db2 ' + m[1].toLowerCase()]]),
  CALL(/\bCRYPT_HASH[ \t]*\(/gi, (a) => { const u = /\bUSING[ \t]+(\w+)/i.exec(a[0]); return [[u ? hashOf(u[1]) : 'unknown', I, 'Firebird CRYPT_HASH' + (u ? tag(u[1]) : '')]]; }),
  CALL(/\bRSA_(ENCRYPT|DECRYPT|SIGN_HASH|VERIFY_HASH|PRIVATE|PUBLIC)[ \t]*\(/gi, (a, m) => {
    const f = m[1].toUpperCase(), h = /\bHASH[ \t]+(\w+)/i.exec(a[0]), pk = /\bPKCS_1_5\b/i.test(a[0]), via = 'Firebird RSA_' + f;
    if (/^P/.test(f)) return [['rsa', D, via]];
    return [[pk ? 'rsa-pkcs1' : /CRYPT/.test(f) ? 'rsa-oaep' : 'rsa-pss', /CRYPT/.test(f) ? C : D, via], ...(h ? [[hashOf(h[1]), I, via + tag(h[1])]] : [])];
  }),
  // Oracle TLS through a wallet
  CALL(/\b(?:UTL_HTTP[ \t]*\.[ \t]*SET_WALLET|UTL_SMTP[ \t]*\.[ \t]*STARTTLS|UTL_TCP[ \t]*\.[ \t]*SECURE_CONNECTION)[ \t]*\(/gi, () => [['tls-classic', C, 'Oracle TLS through a wallet']]),
  // CockroachDB's password hashing
  R(/\bSET[ \t]+CLUSTER[ \t]+SETTING[ \t]+server\.user_login\.password_encryption[ \t]*(?:=|TO\b)[ \t]*'([\w-]+)'/gi, (m) => SETS.P(m[1])),
  // pgsodium
  CALL(new RegExp(`\\bcrypto_(${words(SODIUM)})(?:_\\w+)?[ \\t]*\\(`, 'gi'), (a, m) => { const p = get(SODIUM, m[1].toLowerCase()); return [[p[0], AX[p[1]], 'pgsodium ' + m[1].toLowerCase()]]; }),
  // pgjwt sign (payload, secret[, algorithm]) and verify (token, secret[, algorithm]); a one-argument sign is arithmetic
  CALL(/\b(sign|verify)[ \t]*\(/gi, (a, m, s, i, all) => {
    if (!(1 in a)) return [];
    const algs = vals(a[2] ?? '', all).filter((v) => /^(?:RS|ES|PS|HS)(?:256|384|512)$/i.test(v)), f = m[1].toLowerCase();
    if (algs.length) return algs.map((v) => [get(JWT, v.slice(0, 2).toLowerCase()), D, 'pgjwt ' + f + tag(v)]);
    return /\b(?:jwt|pgjwt|extensions)[ \t]*\.[ \t]*$/i.test(s.slice(Math.max(0, i - 20), i)) || has(all, 'pgjwt') ? [['jwt-hs', D, 'pgjwt ' + f + ', HS256 by default']] : [];
  }),
  // Trino and Presto HMAC
  CALL(/\bhmac_(md5|sha1|sha256|sha512)[ \t]*\(/gi, (a, m) => [[hmacOf(m[1]), I, 'Trino hmac_' + m[1].toLowerCase()]]),
  // MySQL and MariaDB, and Spark's aes_encrypt (input, key[, mode]): MySQL's key size is block_encryption_mode's
  // (aes-128-ecb unless the file sets it), Spark's is its key's
  CALL(/\b(aes_encrypt|aes_decrypt|try_aes_decrypt)[ \t]*\(/gi, (a, m, s, i, all) => {
    const f = m[1].toLowerCase(), modes = blockModes(all);
    if (modes.length) return modes.map((v) => [cipherOf(v), C, 'MySQL ' + f + ', block_encryption_mode' + tag(v)]);
    const spark = sized(a[1] ?? '', all).map((b) => [aesOf(b), C, 'Spark ' + f + (b ? ', ' + b + '-bit key' : '')]), mysql = [['aes-128', C, 'MySQL ' + f + ', aes-128-ecb by default']];
    if (vals(a[2] ?? '', all).some((v) => /^(?:gcm|ecb|cbc)$/i.test(v)) || /^t/.test(f) || has(all, 'spark')) return spark;
    return has(all, 'mysql') ? mysql : [...mysql, ...spark.filter((h) => h[0] !== 'aes-unknown')];
  }),
  CALL(/\b(aes_encrypt_mysql|aes_decrypt_mysql)[ \t]*\(/gi, (a, m, s, i, all) => alg(vals(a[0], all), cipherOf, C, 'ClickHouse ' + m[1].toLowerCase())),
  CALL(/\bdes_(?:en|de)crypt[ \t]*\(/gi, () => [['des', C, 'MySQL DES_ENCRYPT'], ['3des', C, 'MySQL DES_ENCRYPT, Triple-DES inside']]),
  CALL(/\b(old_)?password[ \t]*\(/gi, (a, m, s, i) => (m[1] ? [['unknown', C, 'MySQL OLD_PASSWORD']] : /\bVIA[ \t]+(?:ed25519|parsec)[ \t]+USING[ \t]*$/i.test(s.slice(Math.max(0, i - 60), i)) ? [['ed25519', D, 'MariaDB ed25519 password']] : [['sha1', C, 'MySQL PASSWORD, double SHA-1']])),
  CALL(/\b(create_asymmetric_priv_key|create_asymmetric_pub_key|asymmetric_encrypt|asymmetric_decrypt|asymmetric_sign|asymmetric_verify|create_dh_parameters|asymmetric_derive|create_digest)[ \t]*\(/gi, (a, m, s, i, all) => {
    const f = m[1].toLowerCase(), via = 'MySQL ' + f;
    if (/digest/.test(f)) return alg(vals(a[0], all), hashOf, I, via);
    if (/dh_|derive/.test(f)) return [['dh', C, via]];
    return [...alg(vals(a[0], all), (v) => get(ASYM, v.toLowerCase()) ?? 'unknown', /crypt/.test(f) ? C : D, via),
      ...(/sign|verify/.test(f) ? a.slice(3).flatMap((x) => vals(x, all)).filter((v) => /^(?:sha|md5)/i.test(v)).map((v) => [hashOf(v), I, via + tag(v)]) : [])];
  }),
  R(/\bIDENTIFIED[ \t]+(?:WITH|VIA)[ \t]+['"]?(\w+)/gi, (m, s, i) => { const st = s.slice(i, i + 600).split(';')[0]; return [m[1], ...[...st.matchAll(/\bOR[ \t]+['"]?(\w+)/gi)].map((x) => x[1])].flatMap((w) => (/^ssh_key$/i.test(w) ? sshKey(st) : plugin(w))); }),
  R(/\bIDENTIFIED[ \t]+BY[ \t]+PASSWORD[ \t]+'\*[0-9a-f]{40}'/gi, () => [['sha1', C, 'MySQL native password hash']]),
  R(/\bREQUIRE[ \t]+(?:SSL|X509|ISSUER|SUBJECT|CIPHER)\b/gi, (m, s, i) => [['tls-classic', C, 'MySQL REQUIRE TLS'], ...(/\b(?:X509|ISSUER|SUBJECT)\b/i.test(s.slice(i, i + 600).split(';')[0].replace(/'(?:[^']|'')*'/g, "''")) ? [['x509-classic', D, 'MySQL REQUIRE a client certificate']] : [])]),
  R(/\b(ENCRYPTION[ \t]*=?[ \t]*'y'|ENCRYPTED[ \t]*=[ \t]*'?YES\b)/gi, (m, s, i) => (/^(?:CREATE|ALTER)$/i.test(verbs(s, i).at(-1) ?? '') ? [/^ENCRYPTI/i.test(m[1]) ? ['aes-256', C, 'InnoDB encryption, AES-256'] : ['aes-unknown', C, 'MariaDB table encryption']] : [])),
  R(/\bALTER[ \t]+INSTANCE[ \t]+(?:ROTATE[ \t]+(INNODB|BINLOG)[ \t]+MASTER[ \t]+KEY|RELOAD[ \t]+TLS)\b/gi, (m) => [m[1] ? ['aes-256', C, 'MySQL ' + m[1].toUpperCase() + ' master key, AES-256'] : ['tls-classic', C, 'MySQL ALTER INSTANCE RELOAD TLS']]),
  R(/\b(?:MASTER|SOURCE)_(SSL|SSL_CA|SSL_CAPATH|SSL_CERT|SSL_CRL|SSL_CRLPATH|SSL_KEY|SSL_CIPHER|TLS_VERSION|TLS_CIPHERSUITES)[ \t]*=[ \t]*/gi, (m, s, i) => setting(m[1], valueAt(s, i + m[0].length), REPL)),
  // server settings and role passwords (PostgreSQL, MySQL, MariaDB, Oracle, Redshift)
  R(SET_RE, (m, s, i) => (!SETBEFORE.test(s.slice(Math.max(0, i - 60), i)) || data(s, i) ? [] : setting(m[1], valueAt(s, i + m[0].length)))),
  CALL(/\bset_config[ \t]*\(/gi, (a, m, s, i, all) => setting(vals(a[0], all)[0] ?? '', vals(a[1] ?? '', all)[0] ?? '')),
  R(/\bPASSWORD[ \t]+'(md5[0-9a-f]{32}'|SCRAM-SHA-256\$|sha256\|)/gi, (m, s, i) => (/^\s*(?:CREATE|ALTER)[ \t]+(?:ROLE|USER|GROUP)\b/i.test(stmt(s, i)) ? [[get(PWHASH, m[1].slice(0, 3).toLowerCase()), C, 'role password hash']] : [])),
  // password hashes written into SQL (seed rows, fixtures), in their crypt(3), Argon2, LDAP and Django forms, whole
  [/(?<![\w$])\$(2[abxy]?)\$\d\d\$[./A-Za-z0-9]{53}(?![./A-Za-z0-9$])|(?<![\w$])\$([156])\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{22,86}(?![./A-Za-z0-9$])/g, (m) => [[get(CRYPT, m[1] ?? m[2]), C, 'password hash ' + (m[1] ?? m[2])]]],
  [/(?<![\w$])\$argon2(?:id|i|d)\$(?:v=\d+\$)?m=\d+,t=\d+,p=\d+\$[\w+/]{8,}\$[\w+/]{16,}/g, () => [['argon2', C, 'password hash argon2']]],
  [/\{(SSHA|SHA|SSHA256|SHA256|SSHA512|SHA512|MD5|SMD5)\}[A-Za-z0-9+/]{20,}/gi, (m) => [[get(LDAP, m[1].toLowerCase()), C, 'password hash ' + m[1].toLowerCase()]]],
  [/\bpbkdf2_(sha256|sha1)\$\d+\$[\w./+]+\$[A-Za-z0-9+/]{20,}/g, (m) => [['pbkdf2-' + m[1], C, 'password hash pbkdf2_' + m[1]]]],
  // PostgreSQL connections a statement opens: subscriptions, foreign servers, user mappings, dblink
  [/\b(sslmode|sslcert|sslkey|sslrootcert|sslcrl)\b(?:[ \t]*=[ \t]*|[ \t]+')([^\s'&;]+)/gi, (m, t, i) => (/^\s*(?:CREATE|ALTER)[ \t]+(?:SUBSCRIPTION|SERVER|USER[ \t]+MAPPING|FOREIGN[ \t]+TABLE)\b|\bdblink\w*[ \t]*\(/i.test(stmt(t, i)) ? setting(m[1], m[2], CONNOPT) : [])],
  // SQL Server (T-SQL)
  CALL(/\bhashbytes[ \t]*\(/gi, (a, m, s, i, all) => alg(vals(a[0], all), hashOf, I, 'T-SQL HASHBYTES')),
  CALL(/\b(encryptbycert|decryptbycert|encryptbyasymkey|decryptbyasymkey|decryptbykeyautocert|decryptbykeyautoasymkey|signbycert|signbyasymkey|verifysignedbycert|verifysignedbyasymkey|is_objectsigned)[ \t]*\(/gi, (a, m, s, i, all) => {
    const f = m[1].toLowerCase();
    return /sign/.test(f) ? [['rsa', D, 'T-SQL ' + f]] : [['rsa', C, 'T-SQL ' + f], ...(/auto/.test(f) ? symAlgs(all, '') : [])];
  }),
  CALL(/\b(?:encryptbykey|decryptbykey)[ \t]*\(/gi, (a, m, s, i, all) => { const g = /KEY_GUID[ \t]*\([ \t]*N?'([^']+)'/i.exec(a[0]); return symAlgs(all, g ? g[1].toLowerCase() : ''); }),
  CALL(/\b(?:encryptbypassphrase|decryptbypassphrase)[ \t]*\(/gi, () => [['aes-256', C, 'T-SQL EncryptByPassPhrase, AES-256 on SQL Server 2017 and later']]),
  CALL(/\b(?:pwdencrypt|pwdcompare)[ \t]*\(/gi, () => [['sha-512', C, 'T-SQL PWDENCRYPT, SHA-512 password hash']]),
  R(/\bALGORITHM[ \t]*=[ \t]*(?:N?'([\w-]+)'|(\w+))/gi, (m, s, i) => {
    if (data(s, i)) return [];
    const v = (m[1] ?? m[2]).toLowerCase();
    return [].concat((m[1] ? get(AEALG, v) : get(TALG, v)) ?? []).map((p) => [p, axisOf(p), 'SQL Server algorithm ' + v.toUpperCase()]);
  }),
  R(/\b(CREATE|ALTER|BACKUP)[ \t]+CERTIFICATE\b/gi, (m, s, i) => [['x509-classic', D, 'SQL Server ' + m[1].toUpperCase() + ' CERTIFICATE'], ...(/^b/i.test(m[1]) ? [] : keyFile(tail(s, i)))]),
  R(/\bCREATE[ \t]+ASYMMETRIC[ \t]+KEY\b/gi, (m, s, i) => { const st = tail(s, i), f = /\bFROM[ \t]+(?:EXECUTABLE[ \t]+)?FILE[ \t]*=[ \t]*N?'([^']+\.(?:snk|pvk|key))'/i.exec(st); return [['rsa', D, 'SQL Server asymmetric key'], ...keyFile(st), ...(f ? inRepo(f[1], 'asymmetric key file') : [])]; }),
  R(/\b(?:(?:EN|DE)CRYPTION[ \t]+BY[ \t]+(?:SERVER[ \t]+)?|SERVER[ \t]+)(?:CERTIFICATE|ASYMMETRIC[ \t]+KEY)\b/gi, () => [['rsa', C, 'SQL Server key protected by a certificate or asymmetric key']]),
  R(/\b(?:CREATE|ALTER)[ \t]+(?:SERVICE[ \t]+)?MASTER[ \t]+KEY\b/gi, () => [['aes-256', C, 'SQL Server master key, AES-256 since 2012']]),
  R(/\bCREATE[ \t]+COLUMN[ \t]+MASTER[ \t]+KEY\b/gi, (m, s, i) => [['rsa', C, 'Always Encrypted column master key, RSA'], ...(/MSSQL_CERTIFICATE_STORE/i.test(tail(s, i)) ? [['x509-classic', D, 'column master key in a certificate store']] : [])]),
  R(/\bADD[ \t]+(?:COUNTER[ \t]+)?SIGNATURE[ \t]+TO\b/gi, () => [['rsa', D, 'SQL Server module signing']]),
  R(/\bENCRYPTION[ \t]*=[ \t]*(?:REQUIRED|SUPPORTED)[ \t]+ALGORITHM[ \t]+(AES|RC4)(?:[ \t]+(AES|RC4))?/gi, (m) => [m[1], m[2]].filter(Boolean).map((x) => [/rc4/i.test(x) ? 'rc4' : 'aes-unknown', C, 'SQL Server endpoint encryption ' + x.toUpperCase()])),
  R(/\bAUTHENTICATION[ \t]*=[ \t]*(?:WINDOWS(?:[ \t]+\w+)?[ \t]+)?CERTIFICATE\b/gi, () => [['x509-classic', D, 'SQL Server endpoint certificate authentication']]),
  R(/\bPASSWORD[ \t]*=[ \t]*0x0([12])00[0-9a-f]{8,}[ \t]+HASHED\b/gi, (m) => [[get(MSHASH, m[1]), C, 'SQL Server password hash']]),
  // Oracle
  CALL(/\bDBMS_CRYPTO[ \t]*\.[ \t]*(HASH|MAC|ENCRYPT|DECRYPT)[ \t]*\(/gi, (a, m, s, i, all) => oracle(m[1].toLowerCase(), arg(a, 1, 'typ'), arg(a, 2, 'key'), all, 'Oracle DBMS_CRYPTO.' + m[1].toUpperCase())),
  CALL(/\bDBMS_SQLHASH[ \t]*\.[ \t]*GETHASH[ \t]*\(/gi, (a, m, s, i, all) => oracle('hash', arg(a, 1, 'digest_type'), '', all, 'Oracle DBMS_SQLHASH.GETHASH')),
  CALL(/\bSTANDARD_HASH[ \t]*\(/gi, (a, m, s, i, all) => alg(1 in a ? vals(a[1], all) : ['SHA1'], hashOf, I, 'Oracle STANDARD_HASH')),
  CALL(/\bDBMS_OBFUSCATION_TOOLKIT[ \t]*\.[ \t]*(MD5|DES3?(?:ENCRYPT|DECRYPT|GETKEY))[ \t]*\(/gi, (a, m) => { const p = get(OBF, m[1].toLowerCase()); return [[p, /md5/.test(p) ? I : C, 'Oracle DBMS_OBFUSCATION_TOOLKIT ' + m[1].toUpperCase()]]; }),
  R(/\b(?:ENCRYPTION[ \t]+(?:(?:ONLINE|OFFLINE)[ \t]+)?(?:ENCRYPT[ \t]+)?USING|USING[ \t]+ALGORITHM)[ \t]+'([\w-]+)'/gi, (m) => [[oraCipher(m[1]), C, 'Oracle TDE' + tag(m[1])]]),
  // a column encrypted: ENCRYPT right after the column's datatype, or after MODIFY (column (a column named encrypt is not)
  R(/\bENCRYPT\b(?![ \t]*\()(?:[ \t]+IDENTIFIED[ \t]+BY[ \t]+"?\w+"?)?(?:[ \t]+USING[ \t]+'([\w-]+)'(?:[ \t]+'([\w-]+)')?)?/gi, (m, s, i) => (COLTYPE.test(s.slice(Math.max(0, i - 80), i))
    ? [[m[1] ? oraCipher(m[1]) : 'aes-192', C, 'Oracle column encryption' + (m[1] ? tag(m[1]) : ', AES192 by default')], ...(/nomac/i.test(m[2] ?? '') ? [] : [['sha1', I, 'Oracle column encryption, SHA-1 integrity']])] : [])),
  R(/\b(?:ENCRYPTION[ \t]+(?:(?:ONLINE|OFFLINE)[ \t]+)?ENCRYPT|DEFAULT[ \t]+STORAGE[ \t]*\([ \t]*ENCRYPT[ \t]*\))/gi, (m, s, i) => (/\bUSING[ \t]+'/i.test(stmt(s, i) + s.slice(i, i + 3000).split(';')[0]) ? [] : [['aes-128', C, 'Oracle tablespace encryption, AES128 by default']])),
  R(/\bIDENTIFIED[ \t]+BY[ \t]+VALUES[ \t]+'([^']*)'/gi, (m) => VERIFIER.filter(([re]) => re.test(m[1])).map(([, p]) => [p, C, 'Oracle password verifier'])),
  // SQLite and SQLCipher
  R(/\bPRAGMA[ \t]+(?:\w+\.)?(key|rekey|hexkey|hexrekey|textkey|cipher|cipher_hmac_algorithm|cipher_kdf_algorithm|cipher_default_hmac_algorithm|cipher_default_kdf_algorithm|cipher_compatibility|cipher_default_compatibility)[ \t]*[=(][ \t]*/gi, (m, s, i) => { const n = m[1].toLowerCase(); return CIPHERP.find(([re]) => re.test(n))[1](valueAt(s, i + m[0].length)); }),
  R(/\bATTACH[ \t]+(?:DATABASE[ \t]+)?'[^'\n]*'[ \t]+AS[ \t]+\w+[ \t]+KEY\b/gi, () => [['aes-256', C, 'SQLCipher ATTACH with a key, AES-256 by default']]),
  // Snowflake, BigQuery, Redshift
  CALL(/\b(encrypt_raw|decrypt_raw|try_decrypt_raw)[ \t]*\(/gi, (a, m, s, i, all) => sizeAes([['aes-unknown', C, 'Snowflake ' + m[1].toLowerCase()]], a[1] ?? '', all)),
  R(/\b\w*(RSA_PUBLIC_KEY|X509_CERT)(?:_2)?[ \t]*=[ \t]*'/gi, (m, s, i) => (data(s, i) ? [] : [[/RSA/i.test(m[1]) ? 'rsa' : 'x509-classic', D, 'Snowflake ' + m[1].toUpperCase()]])),
  R(/\bENCRYPTION[ \t]*=[ \t]*\([ \t]*TYPE[ \t]*=[ \t]*'(\w+)'/gi, (m, s, i) => { const k = /\bMASTER_KEY[ \t]*=[ \t]*'([\w+/=]+)'/i.exec(s.slice(i, i + 400).split(')')[0]); return /^NONE$/i.test(m[1]) ? [] : [[aesOf(k ? get(KEYLEN, String(b64(k[1]))) : '256'), C, 'Snowflake stage encryption ' + m[1].toUpperCase()]]; }),
  CALL(/\b(?:AEAD[ \t]*\.[ \t]*(?:ENCRYPT|DECRYPT_STRING|DECRYPT_BYTES)|DETERMINISTIC_(?:ENCRYPT|DECRYPT_STRING|DECRYPT_BYTES))[ \t]*\(/gi, () => [['aes-256', C, 'BigQuery AEAD, AES-256']]),
  CALL(/\bKEYS[ \t]*\.[ \t]*(NEW_KEYSET|ADD_KEY_TO_KEYSET|ROTATE_KEYSET|NEW_WRAPPED_KEYSET|ROTATE_WRAPPED_KEYSET|REWRAP_KEYSET|KEYSET_CHAIN)[ \t]*\(/gi, (a, m) => [['aes-256', C, 'BigQuery KEYS.' + m[1].toUpperCase() + ', AES-256 keyset']]),
  R(/\bMASTER_SYMMETRIC_KEY\b/gi, () => [['aes-256', C, 'Redshift client-side encryption, AES-256']]),
  R(/\bENCRYPTED\b(?![ \t]*[,)])/gi, (m, s, i) => (/^\s*(?:UNLOAD|COPY)\b[^]*?\b(?:TO|FROM)[ \t]+'s3:\/\//i.test(stmt(s, i)) ? [['aes-256', C, 'Redshift UNLOAD or COPY ENCRYPTED, AES-256']] : [])),
];
/** keyFile(s) → private-key-file when a statement loads a private key from a file in the repository */
function keyFile(s) { const k = /\bPRIVATE[ \t]+KEY[ \t]*\([ \t]*FILE[ \t]*=[ \t]*N?'([^']+)'/i.exec(s); return k ? inRepo(k[1], 'private key file') : []; }

export default Object.freeze({ NAME, applies, RULES });
