// Seeded PRNG (mulberry32) and small pure helpers. No node imports.
export function mulberry32(seed) {
  let a = seed >>> 0;
  return function next() {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function makeRng(seed) {
  const f = mulberry32(seed);
  return {
    f,
    int(n) { return Math.floor(f() * n); },
    range(a, b) { return a + Math.floor(f() * (b - a + 1)); },
    pick(arr) { return arr[Math.floor(f() * arr.length)]; },
    chance(p) { return f() < p; },
    shuffle(arr) {
      const a = arr.slice();
      for (let i = a.length - 1; i > 0; i--) {
        const j = Math.floor(f() * (i + 1));
        const t = a[i]; a[i] = a[j]; a[j] = t;
      }
      return a;
    },
    bytes(n) {
      const out = new Uint8Array(n);
      for (let i = 0; i < n; i++) out[i] = Math.floor(f() * 256);
      return out;
    },
    hexstr(n) {
      const h = '0123456789abcdef';
      let s = '';
      for (let i = 0; i < n; i++) s += h[Math.floor(f() * 16)];
      return s;
    },
    word(list) { return list[Math.floor(f() * list.length)]; },
  };
}
