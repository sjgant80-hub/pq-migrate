// Minimal DER TLV writer plus base64/PEM helpers. Browser-safe: no Buffer, no node: imports.
export const EMPTY = new Uint8Array(0);

export function concat(...parts) {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export function u8(x) { return x instanceof Uint8Array ? x : Uint8Array.from(x); }

function lenBytes(n) {
  if (n < 0x80) return [n];
  const b = [];
  while (n > 0) { b.unshift(n & 0xff); n = Math.floor(n / 256); }
  return [0x80 | b.length, ...b];
}

export function tlv(tag, content) {
  const c = u8(content);
  return concat(Uint8Array.from([tag, ...lenBytes(c.length)]), c);
}

export const seq = (...p) => tlv(0x30, concat(...p));
export const set = (...p) => tlv(0x31, concat(...p));
export const ctx = (n, content) => tlv(0xa0 | n, content);
export const octet = (b) => tlv(0x04, b);
export const bitstr = (b, unused = 0) => tlv(0x03, concat(Uint8Array.of(unused), u8(b)));
export const NULL = Uint8Array.of(0x05, 0x00);
export const TRUE = Uint8Array.of(0x01, 0x01, 0xff);

// Unsigned big-endian bytes -> DER INTEGER (leading zero if high bit set).
export function int(bytes) {
  let b = u8(bytes);
  let i = 0;
  while (i < b.length - 1 && b[i] === 0) i++;
  b = b.slice(i);
  if (b.length === 0) b = Uint8Array.of(0);
  if (b[0] & 0x80) b = concat(Uint8Array.of(0), b);
  return tlv(0x02, b);
}

export function oid(dotted) {
  const a = dotted.split('.').map(Number);
  const out = [40 * a[0] + a[1]];
  for (const x of a.slice(2)) {
    const s = [x & 0x7f];
    let v = Math.floor(x / 128);
    while (v > 0) { s.unshift((v & 0x7f) | 0x80); v = Math.floor(v / 128); }
    out.push(...s);
  }
  return tlv(0x06, out);
}

export function ascii(s) { return Uint8Array.from(String(s), (c) => c.charCodeAt(0) & 0xff); }
export const utf8str = (s) => tlv(0x0c, ascii(s));
export const printable = (s) => tlv(0x13, ascii(s));
export const utctime = (s) => tlv(0x17, ascii(s));

export function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

export function b64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

// Returns PEM as an array of lines (64-column body).
export function pemLines(label, der) {
  const b = b64(der);
  const lines = [`-----BEGIN ${label}-----`];
  for (let i = 0; i < b.length; i += 64) lines.push(b.slice(i, i + 64));
  lines.push(`-----END ${label}-----`);
  return lines;
}

// Standard base64 of a UTF-8-safe ASCII string (used for k8s data fields).
export function b64text(s) { return btoa(s); }
