// A text file under construction. Tracks 1-based line numbers of planted uses and decoys.
export class Doc {
  constructor(path) {
    this.path = path;
    this.lines = [];
    this.exp = [];
    this.dec = [];
  }
  add(x) {
    const arr = Array.isArray(x) ? x : String(x).split('\n');
    for (const l of arr) this.lines.push(l);
    return this;
  }
  // Planted use: the first line of x is the line a reviewer points at.
  plant(family, x) {
    const line = this.lines.length + 1;
    this.add(x);
    this.exp.push({ family, line });
    return this;
  }
  decoy(why, x) {
    const line = this.lines.length + 1;
    this.add(x);
    this.dec.push({ line, why });
    return this;
  }
  fill(lines) { return this.add(lines); }
  text() { return this.lines.join('\n') + '\n'; }
}

export function docs(...list) { return list; }
