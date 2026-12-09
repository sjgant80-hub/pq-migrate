// detect.mjs — find every place a file's trust rests on cryptography, and every outside host its code talks to.
//
//   kindOf(path)            → 'js' | 'hash' | 'hcl' | 'html' | 'xml' | 'json' | 'key' | 'skip'   how the file is read
//   strip(text, kind)       → the text with comments blanked out, every newline kept, so line numbers stay true
//   scan(path, text)        → [{ path, line, primitive, axis, via }]   one hit per use, never the raw line
//   endpoints(path, text)   → [{ host, via, sri }]   hosts the code calls (fetch, sockets, scripts, SDKs), never links
//
// It reads API usage, not words: "we moved off RSA" in a comment or a sentence is not a use, and a hit names the
// call or the algorithm string (via) and nothing else of the line, so a scan cannot republish a secret or a path.
// The rules live in rule modules, one per kind of code; src/reader.mjs reads the file and runs them.
import { MAX, kindOf as readKind, strip as readStrip, scanWith } from './reader.mjs';
import { imp } from './lexicon.mjs';
import BASE from './rules-base.mjs';
import WEB from './rules-web.mjs';
import PY from './rules-python.mjs';
import NATIVE from './rules-native.mjs';
import OPS from './rules-ops.mjs';
import CONFIG from './rules-config.mjs';
import MORE from './rules-more.mjs';
import SQL from './rules-sql.mjs';

/** kindOf and strip are the reader's own, given again here so a caller needs only this module */
export const kindOf = readKind;
export const strip = readStrip;
/** the rule modules, in the order they run */
export const MODULES = Object.freeze([BASE, WEB, PY, NATIVE, OPS, CONFIG, MORE, SQL]);

/** scan(path, text) → every crypto use the file shows, one hit per (line, primitive, axis). */
export function scan(path, text) { return scanWith(MODULES, path, text); }

// the hosts an SDK talks to, when the code imports it
export const SDK_HOSTS = Object.freeze({ '@anthropic-ai/sdk': 'api.anthropic.com', openai: 'api.openai.com', stripe: 'api.stripe.com', 'groq-sdk': 'api.groq.com', '@google/generative-ai': 'generativelanguage.googleapis.com', '@google/genai': 'generativelanguage.googleapis.com', '@huggingface/inference': 'api-inference.huggingface.co', '@huggingface/hub': 'huggingface.co', '@mlc-ai/web-llm': 'huggingface.co', '@octokit/rest': 'api.github.com', octokit: 'api.github.com', '@mistralai/mistralai': 'api.mistral.ai', 'cohere-ai': 'api.cohere.com' });
const CALLS = /(?:fetch\(|axios(?:\.\w+)?\(|\.open\(\s*['"`]\w+['"`]\s*,|new\s+(?:WebSocket|EventSource|URL)\(|import\(|baseURL\s*[:=]|\b(?:url|endpoint|apiBase|base_url|host)\s*[:=])\s*[^\n]{0,80}$/i;
// a tag that loads what it names: a script, or a link that loads a stylesheet or a module
const LOADS = (tag) => /^<script\b/i.test(tag) || (/^<link\b/i.test(tag) && /\brel\s*=\s*["']?(?:stylesheet|modulepreload|preload)\b/i.test(tag));
const HOST = /\b(?:https|wss|http|ws):\/\/((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?::\d+)?/gi;

/** endpoints(path, text) → the outside hosts the code calls, each once, with how (via) and whether a loaded script
 *  carries an integrity hash (sri). A link a person might click is not a call, and is left out. */
export function endpoints(path, text) {
  try {
    const kind = kindOf(path);
    if (kind === 'skip' || kind === 'key' || typeof text !== 'string') return [];
    if (text.length > MAX) return [];
    const t = strip(text, kind), out = new Map();
    let m;
    HOST.lastIndex = 0;
    while ((m = HOST.exec(t)) !== null) {   // HOST never matches nothing, so this always moves on
      const before = t.slice(Math.max(0, m.index - 120), m.index), host = m[1].toLowerCase();
      // a tag only when the address sits inside the tag itself (an attribute), not in the script a tag opens
      const open = t.slice(0, m.index).search(/<[^<>]*$/), tag = open === -1 ? '' : t.slice(open, t.indexOf('>', m.index) + 1);
      const called = tag ? LOADS(tag) : CALLS.test(before);
      if (!called || host === 'localhost' || /\.(?:test|example|invalid|localhost)$/.test(host) || /^(?:example\.(?:com|org|net))$/.test(host)) continue;
      const sri = tag ? /\bintegrity\s*=/.test(tag) : null;
      const via = /^<script\b/i.test(tag) ? 'script' : tag ? 'stylesheet' : /^wss?:/i.test(m[0]) || /WebSocket\(\s*['"`]$/.test(before) ? 'socket' : 'call';
      const prev = out.get(host);
      if (!prev) out.set(host, { host, via, sri });
      else if (prev.sri === true && sri === false) prev.sri = false;
    }
    for (const [pkg, host] of Object.entries(SDK_HOSTS)) {
      const re = imp(pkg.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&'));
      if (re.test(t) && !out.has(host)) out.set(host, { host, via: 'sdk ' + pkg, sri: null });
    }
    return [...out.keys()].sort().map((h) => out.get(h));
  } catch { return []; }
}

export default Object.freeze({ kindOf, strip, scan, endpoints, SDK_HOSTS, MODULES });
