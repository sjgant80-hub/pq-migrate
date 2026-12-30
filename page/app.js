// app.js — the page. The kernels above it are this build's gated code, inlined byte for byte; the house kit draws.
// Every verdict it writes is worked out here from the recorded runs (data/run-*.json) by src/claims.mjs, and the two
// buttons that scan and re-make run the same kernels the sealed runs used. With no run on file, a claim says "sealing now".
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const getJSON = async (p) => { try { const r = await fetch(p, { cache: 'no-cache' }); return r.ok ? await r.json() : null; } catch { return null; } };
const SEALING = '<span class="tag gd">sealing now</span>';
const WAITING = '<span class="tag gd">claim sealed · run waits for Simon\'s go-ahead</span>';
const PARTS = ['p1', 'v1', 'm1'];
const LABELS = { p1: 'planted uses found on the blind corpus: the audit as it stands, then cert-scan', v1: 'subtly wrong migrations (made-up repositories), then those the verifier refused' };
const S = { run: { p1: null, v1: null, m1: null }, gates: null, live: null, rehearsal: null, commit: null, crystal: null };
const bind = (key, text) => { for (const e of document.querySelectorAll(`[data-bind="${key}"]`)) e.textContent = text; };
const tick = (ok) => (ok ? '<span class="tick">✓</span>' : '<span class="cross">✗</span>');
const FAMILY = { 'p256-ca-cert': 'P-256 certificate authority', 'p256-leaf-cert': 'P-256 site certificate', 'rsa-cert': 'RSA certificate', 'ecc-cert': 'other elliptic-curve certificate', p256: 'P-256 use', rsa: 'RSA use', ecc: 'elliptic-curve use', legacy: 'legacy cryptography' };

function render() {
  const v = CLAIMS.verdicts(S.run), rc = CLAIMS.receipts(S.run), present = PARTS.filter((p) => S.run[p] && rcOf(p));
  const waiting = S.run.m1 ? '' : `<div class="stat reveal"><div class="n" style="font-size:clamp(18px,5.2cqi,38px)"><span class="wait">waiting</span></div><div class="lab">M1, the tested pull request on real repositories: the claim, its bar and its control are sealed and pushed. The run waits for its owner. ${WAITING}</div><a class="src" href="https://github.com/sjgant80-hub/pq-migrate/blob/main/CLAIMS.md">the sealed claim ↗</a></div>`;
  $('receipts').innerHTML = rc.length
    ? rc.map((r, i) => `<div class="stat reveal"><div class="n" style="font-size:clamp(18px,5.2cqi,38px)"><span class="was">${esc(r.was)}</span><span class="arrow">→</span><span class="now">${esc(r.now)}</span>${failed(present[i]) ? '<span class="tag rd" style="font-size:12px;margin-left:12px">claim failed · kept</span>' : ''}</div><div class="lab">${esc((LABELS[present[i]] || r.label) + '')}</div><a class="src" href="data/run-${present[i]}.json">receipt: the recorded ${present[i].toUpperCase()} run ↗</a></div>`).join('') + waiting
    : `<div class="stat reveal"><div class="n"><span class="wait">—</span></div><div class="lab">The first sealed run. ${SEALING}</div></div>${waiting}`;
  $('claimStack').innerHTML = v.map((x) => `<div class="srow ${x.pass === false ? 'red' : x.pass === null ? 'gold' : ''}"><div class="d">${x.id}</div><div class="nm"><b>${esc(x.name)}</b><span>${esc(x.result)}</span><span>Bar: ${esc(x.bar)}</span>${x.pass === true ? '<span class="tag cy">pass</span>' : x.pass === false ? '<span class="tag rd">fail · kept</span>' : WAITING}</div></div>`).join('');
  const n = (p) => v.filter((x) => x.pass === p).length;
  const ids = (p) => v.filter((x) => x.pass === p).map((x) => x.id).join(', ');
  $('facet').innerHTML = 'Each lit face is a tested claim · point at one';
  if (S.crystal) S.crystal.setFaces(Array.from({ length: 32 }, (_, i) => (v[i] ? (v[i].pass === true ? 1 : v[i].pass === false ? 3 : 2) : 0)));
  const g = S.gates;
  bind('gateKilled', g ? String(g.killed) : '0'); bind('gateTotal', g ? String(g.total) : '0'); bind('gateFiles', g ? String(Object.keys(g.files).length) : '0');
  trace();
}
// did the claim for this part of the run fail? (a failed claim is never dressed as a win)
const failed = (p) => CLAIMS.verdicts(S.run).some((x) => x.id === CLAIMS.CLAIMS.find((c) => c.part === p).id && x.pass === false);
// a receipt is shown only for a run that is on file
const rcOf = (p) => CLAIMS.receipts({ [p]: S.run[p] }).length > 0;

// ── the traces: what was recorded, as it was recorded ────────────────────────────────────────────────
const CHECKS = ['no-old-primitive', 'layer-loads', 'kem-roundtrip', 'kem-needs-pq', 'kem-needs-classical', 'kem-fails-closed', 'tls-hybrid', 'tls-no-fallback', 'repo-tests'];
const MISS = { 'proxy-go-service/internal/tlsconf/conf.go:7': 'a Go curve named only as tls.CurveP384', 'openssl-tool-c/src/legacy.c:3': 'a C call named EVP_des_ede3_cbc()', 'openssl-tool-c/src/legacy.c:5': 'a C call named EVP_rc4()', 'openssl-scripts/openssl.cnf:4': 'an openssl.cnf default of 2048 bits, with no word naming RSA', 'mesh-envoy/envoy.yaml:7': 'an Envoy minimum protocol written TLSv1_0' };
function p1trace() {
  const p = S.run.p1;
  if (!p) { $('p1trace').textContent = 'P1 has no recorded run yet. It is sealed and pending.'; return; }
  const fams = Object.keys(p.certScan.byFamily).filter((f) => p.certScan.byFamily[f].total > 0);
  const miss = p.certScan.missed.map((m) => `<li><code>${esc(m.file)}</code> line ${esc(m.line)} (${esc(m.family)}): ${esc(MISS[m.file + ':' + m.line] || 'not named by any rule')}</li>`).join('');
  const fp = p.certScan.extras.map((x) => `<li><code>${esc(x.file)}</code> line ${esc(x.line)}: cert-scan called it ${esc(x.family)}. The corpus marked it safe before any scan (its labels' hash was committed first): a sentence about a removed primitive inside a string, not a use.</li>`).join('');
  $('p1trace').innerHTML = `<p><b>Found, by family, on the committed corpus</b> (${esc(p.corpus.files)} files, ${esc(p.corpus.expected)} planted uses, ${esc(p.corpus.decoys)} lines marked safe). The table counts by the claim's rule. The audit cannot name a certificate's key, so it scores nothing on the four certificate rows. Counting any finding within two lines of the planted use, of any kind, the audit has ${esc(p.audit.locationOnly)} of ${esc(p.corpus.expected)} and cert-scan ${esc(p.certScan.locationOnly)}.</p><table><tr><th>Family</th><th>audit</th><th>cert-scan</th></tr>${fams.map((f) => `<tr><td>${esc(f)}</td><td>${esc(p.audit.byFamily[f].found)} of ${esc(p.audit.byFamily[f].total)}</td><td>${esc(p.certScan.byFamily[f].found)} of ${esc(p.certScan.byFamily[f].total)}</td></tr>`).join('')}</table>`
    + `<p><b>What cert-scan missed</b> (${esc(p.certScan.missed.length)}):</p><ul>${miss || '<li>nothing</li>'}</ul><p><b>The control</b> (a safe line must not be flagged): ${esc(p.certScan.falsePositives)} flagged.</p><ul>${fp || '<li>none</li>'}</ul>`
    + `<p>The bar was no safe line flagged, so P1 stands as <b>failed</b>, with the rest of its bar met: more than the audit finds, at least 85%, and every certificate given the right verdict. The bar was not moved and the scanner was not changed after the run. The corpus is now spent as a blind test: it can be made again to check this result, but a fix to the scanner needs a fresh blind corpus and a new sealed claim.</p>`;
}
function trace() {
  p1trace();
  const v = S.run.v1, out = [];
  if (v) {
    const all = [...v.correct.map((x) => ({ ...x, role: 'right' })), ...v.wrong.map((x) => ({ ...x, role: 'wrong' })), ...v.original.map((x) => ({ ...x, role: 'original' }))];
    const failedOf = (x) => x.failed.length === 0 ? 'none' : x.failed.join(', ');
    const measured = (x) => (x.checks || []).filter((c) => !c.skipped).length;
    const named = (x) => (x.catches === undefined ? '–' : tick(x.failed.includes(x.catches)) + ' ' + esc(x.catches));
    out.push(`<p><b>V1, as recorded.</b> All eight repositories the claim counts: 3 right, 4 subtly wrong, 1 unmigrated. A wrong migration should fail the check named for it, and a right one fail none. Checks that could not be measured (a repository with no TLS server has no handshake to test) are not counted.</p><table><tr><th>Repository</th><th>Kind</th><th>Verdict</th><th>Checks that failed</th><th>Check named in advance</th><th>Checks measured</th></tr>${all.map((x) => `<tr><td><code>${esc(x.id)}</code></td><td>${esc(x.role === 'original' ? 'unmigrated' : x.role)}</td><td>${x.verified ? 'verified' : 'refused'}</td><td>${esc(failedOf(x))}</td><td>${named(x)}</td><td>${measured(x)} of ${CHECKS.length}</td></tr>`).join('')}</table>`);
    const hidden = all.find((x) => x.id === 'groups-keep-p256-hidden');
    if (hidden) out.push(`<p><b>The hidden one.</b> <code>groups-keep-p256-hidden</code> builds the old group's name from two pieces, so no text search can find it. Its text-search check ${tick(!hidden.failed.includes('no-old-primitive'))} passed, and only the handshake check (<code>tls-no-fallback</code>) ${tick(!hidden.failed.includes('tls-no-fallback'))} caught it: a client offering only the old group got in.</p>`);
  } else out.push('<p>V1 has no recorded run yet. It is sealed and pending.</p>');
  $('trace').innerHTML = out.join('');
  const l = S.live;
  $('liveTrace').innerHTML = l ? `<p><b>Read on ${esc(l.readOn)}.</b> ${esc(l.read)} of ${esc(l.hosts)} well-known sites answered, and <b>${esc(l.deadline)}</b> of them send a certificate authority with a P-256 key in the chain. Chrome's rule is about the chain Chrome builds to a root it trusts, which can differ from the one a server sends, so this is where to look and not a verdict. ${esc(l.note)}.</p><table><tr><th>Site</th><th>Site key</th><th>Authorities in the chain sent</th><th>P-256 authority sent</th></tr>${l.rows.filter((r) => r.certs).map((r) => `<tr><td>${esc(r.host)}</td><td>${esc(r.certs[0].key)}</td><td>${esc(r.certs.slice(1).map((c) => c.key).join(', ') || 'none sent')}</td><td>${r.deadline ? '<span class="cross">yes</span>' : 'no'}</td></tr>`).join('')}</table><p>The root is not sent by a server, so a P-256 root is not seen here. This under-counts. It is an observation on one day, not a claim.</p>` : 'The reading of live sites is not on file.';
  const m = S.rehearsal;
  $('rehearsal').innerHTML = m ? `<p><b>${esc(m.note)}.</b> "Opened" here means a pull-request file written in a temporary folder: nothing was sent to GitHub.</p><table><tr><th>Made-up repository</th><th>Should</th><th>Did</th><th>As expected</th><th>Tests before</th><th>Tests after</th><th>Changed</th><th>Left for a person</th><th>Tree put back</th></tr>${m.rows.map((r) => `<tr><td>${esc(r.id)}</td><td>${esc(r.expect)}</td><td>${esc(r.status)}</td><td>${tick(r.matches)}</td><td>${r.testsBefore === null ? 'not run' : r.testsBefore ? 'pass' : 'fail'}</td><td>${r.testsAfter === null ? 'not run' : r.testsAfter ? 'pass' : 'fail'}</td><td>${esc(r.edits.map((e) => `${e.path} ×${e.count}`).join(', ') || 'nothing')}</td><td>${esc(r.manual)}</td><td>${r.treeRestored === null ? 'n/a (a branch)' : tick(r.treeRestored)}</td></tr>`).join('')}</table>` : 'The rehearsal is not on file.';
}

// ── the buttons ──────────────────────────────────────────────────────────────────────────────────────
function scan() {
  const out = $('scanOut'), text = $('box').value;
  const found = CERTSCAN.scanText('pasted', text), ch = CERTSCAN.chains(found);
  if (found.length === 0) { out.innerHTML = 'Nothing found in what is in the box. That means no rule matched: safe primitives, comments and prose are not flagged.'; return; }
  const d = CERTSCAN.DEADLINE;
  out.innerHTML = found.map((f) => `line ${esc(f.line)} · <b>${esc(FAMILY[f.family] || f.family)}</b> · ${esc(f.via)}${f.deadline ? ' <span class="cross">Chrome\'s rule (' + esc(d.date) + ')</span>' : ''}`).join('<br>')
    + (ch.length ? `<br><br>${ch.map((c) => `Chain: ${esc(c.certs)} certificates, ${esc(c.p256Ca)} certificate ${c.p256Ca === 1 ? 'authority' : 'authorities'} with a P-256 key. ${c.deadline ? '<b>Chrome\'s rule reaches this chain.</b> Only the authority can fix it: ask for a certificate from a chain with no P-256 authority.' : 'Chrome\'s rule does not reach this chain.'}`).join('<br>')}` : '');
}
function rejudge() {
  const again = CLAIMS.verdicts(S.run);
  $('rejudgeOut').innerHTML = `<b>Judged again here.</b><br>${again.map((v) => `${v.id} ${v.pass === true ? 'pass ' + tick(true) : v.pass === false ? 'FAIL ' + tick(false) : 'sealed, waiting'} · ${esc(v.result)}`).join('<br>')}`;
}
const hex = async (text) => [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)))].map((b) => b.toString(16).padStart(2, '0')).join('');
async function rerun() {
  const out = $('rejudgeOut'), kept = S.run.p1;
  if (!kept || !S.commit) { out.textContent = 'There is no recorded P1 run to compare with, so there is nothing to make again.'; return; }
  out.textContent = 'Making the corpus from its seed and checking it against the hashes committed before any scan…';
  try {
    const { generate } = await import('./blind/gen/gen.mjs'), RUNMOD = await import('./src/run.mjs');
    const corpus = generate(RUNMOD.SEEDS.blind), names = Object.keys(corpus.files).sort();
    let tree = '';
    for (const p of names) tree += `${p}\0${await hex(corpus.files[p])}\n`;
    const checks = [['the corpus tree', await hex(tree) === S.commit.treeSha256], ['its labels', await hex(JSON.stringify({ expected: corpus.expected, decoys: corpus.decoys })) === S.commit.labelsSha256], ['the seed', await hex(String(RUNMOD.SEEDS.blind)) === S.commit.seedSha256]];
    out.innerHTML = `${checks.map(([k, ok]) => `${k} matches the hashes committed first ${tick(ok)}`).join('<br>')}<br>Scanning with both scanners…`;
    const made = RUNMOD.runP1(corpus, checks.every(([, ok]) => ok)), recorded = { ...kept };
    delete recorded.seal; delete recorded.sealCommit;
    const same = JSON.stringify(made) === JSON.stringify(recorded);
    out.innerHTML = `${checks.map(([k, ok]) => `${k} matches the hashes committed first ${tick(ok)}`).join('<br>')}<br><b>Made again in this tab.</b> cert-scan ${made.certScan.found} of ${made.corpus.expected}, the audit ${made.audit.found} of ${made.corpus.expected}: ${same ? 'identical to the recorded run, byte for byte' : 'DIFFERS from the recorded run'} ${tick(same)}<br>V1 needs Node 25 and openssl: the build makes it again on every change.`;
  } catch (e) { out.textContent = 'This browser could not load the modules: ' + String(e && e.message ? e.message : e).slice(0, 160); }
}

const ready = (async () => {
  const published = await getJSON('data/published.json');
  for (const p of PARTS) S.run[p] = published && Array.isArray(published.parts) && published.parts.includes(p) ? await getJSON(`data/run-${p}.json`) : null;   // asked for only when it is on file
  S.gates = await getJSON('data/gates.json');
  S.live = await getJSON('data/live-chains.json');
  S.rehearsal = await getJSON('data/rehearsal-m1.json');
  S.commit = await getJSON('data/blind-commit.json');
  const sample = await getJSON('data/sample.json');
  $('box').value = sample && typeof sample.text === 'string' ? sample.text : '';
  render();
  $('saveResult').addEventListener('click', saveResult);
  $('scan').addEventListener('click', scan);
  $('rejudge').addEventListener('click', rejudge);
  $('rerun').addEventListener('click', rerun);
  S.crystal = CRYSTAL.mount($('crystal'), { energy: 0.9 });
  if (S.crystal) { render(); S.crystal.onHover((i) => { const v = CLAIMS.verdicts(S.run)[i]; if (v) $('facet').innerHTML = `<b>${v.id} ${esc(v.name)}</b> · ${v.pass === true ? 'pass' : v.pass === false ? 'FAIL, kept in red' : 'sealed, waiting'}`; }); }
  HOUSE.reveal(document); HOUSE.light(document);
})();
window.__build = { ready, S, render, rejudge, scan, rerun };

// save what is on the glass, as it stands: every answer, and what the visitor typed
function saveResult() {
  const lines = [document.title, location.href.split('#')[0], new Date().toISOString(), ''];
  for (const g of document.querySelectorAll('.glass')) {
    lines.push(g.innerText.trim());
    for (const el of g.querySelectorAll('input:not([type=checkbox]):not([type=radio]):not([type=file]):not([type=password]),select,textarea')) if (el.value) lines.push((el.getAttribute('aria-label') || (el.labels && el.labels[0] && el.labels[0].innerText.split('\n')[0].trim()) || el.id) + ': ' + el.value);
    lines.push('', '---', '');
  }
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([lines.join('\n')], { type: 'text/plain' }));
  a.download = 'pq-migrate-result.txt'; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
