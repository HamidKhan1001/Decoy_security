// False-alarm check: scans well-known honest sites and counts how many get WARN or BLOCK.
//   node test/benign.mjs            (the app must be running; takes a few minutes)
// This is a small sample, not an accuracy claim.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const APP = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const BASE = process.env.BASE || 'http://127.0.0.1:4177';
const TOKEN = fs.readFileSync(path.join(process.env.DECOY_DATA || path.join(APP, 'data'), 'keys', 'extension-token'), 'utf8').trim();
const SITES = ['wikipedia.org', 'github.com', 'mozilla.org', 'bbc.com', 'nytimes.com', 'apple.com', 'microsoft.com', 'python.org', 'nodejs.org', 'stackoverflow.com',
  'reddit.com', 'amazon.com', 'paypal.com', 'stripe.com', 'cloudflare.com', 'supabase.com', 'openai.com', 'npmjs.com', 'archive.org', 'who.int',
  'gov.uk', 'nasa.gov', 'ebay.com', 'linkedin.com', 'dropbox.com', 'zoom.us', 'notion.so', 'figma.com', 'medium.com', 'imdb.com',
  'theguardian.com', 'spotify.com', 'netflix.com', 'facebook.com', 'instagram.com', 'google.com', 'bing.com', 'duckduckgo.com', 'vercel.com', 'docker.com'];
const api = (p, o = {}) => fetch(BASE + p, { ...o, headers: { 'X-Decoy-Token': TOKEN, 'Content-Type': 'application/json' } });
async function scan(site) {
  try {
    const r = await api('/api/scan', { method: 'POST', body: JSON.stringify({ url: 'https://' + site + '/', authorized: true, cloak: false }) });
    const { id } = await r.json();
    for (let i = 0; i < 150; i++) { const s = await (await api('/api/status/' + id)).json(); if (s.status === 'done') return { site, decision: s.decision, reason: s.reason || '', findings: (s.findings || []).filter(f => f.severity !== 'info').map(f => f.rule) }; if (s.status === 'failed') return { site, decision: 'ERROR', reason: s.error || '', findings: [] }; await new Promise(r => setTimeout(r, 1500)); }
    return { site, decision: 'ERROR', reason: 'timed out', findings: [] };
  } catch (e) { return { site, decision: 'ERROR', reason: String(e.message), findings: [] }; }
}
const out = []; let next = 0;
await Promise.all([0, 1].map(async () => { while (next < SITES.length) { const s = SITES[next++]; const r = await scan(s); out.push(r); console.log(r.decision.padEnd(12), s, r.findings.join(',')); } }));
const by = d => out.filter(r => r.decision === d).length;
console.log(`\nALLOW ${by('ALLOW')} · WARN ${by('WARN')} · BLOCK ${by('BLOCK')} · INCONCLUSIVE ${by('INCONCLUSIVE')} · ERROR ${by('ERROR')}  (of ${out.length})`);
fs.writeFileSync(process.env.OUT || path.join(APP, 'benign-result.json'), JSON.stringify(out, null, 2));
