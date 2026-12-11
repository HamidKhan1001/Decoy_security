// End-to-end: starts the real app, scans every built-in lab page in a real browser and checks the verdict.
//   npm run test:e2e        (needs Chrome or `npx playwright install chromium`)
// Cloud saving and AI are switched OFF here so the test needs no keys and never touches Supabase or OpenAI.
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const APP = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const PORT = process.env.E2E_PORT || '4199';
const BASE = `http://127.0.0.1:${PORT}`;
const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'decoy-e2e-'));
let server, TOKEN;
const rows = [];

// What each lab page must produce. "BLOCK" pages must be proven by observed bait; controls must stay ALLOW.
const CASES = [
  ['phish-bank', ['BLOCK']], ['clipboard-hijack', ['BLOCK']], ['skimmer', ['BLOCK']], ['storage-stealer', ['BLOCK']],
  ['drive-by', ['BLOCK']], ['clickfix', ['BLOCK']], ['hidden-autofill', ['WARN', 'BLOCK']], ['scareware', ['WARN', 'BLOCK']],
  ['cloak', ['WARN', 'BLOCK']], ['clean', ['ALLOW']], ['login-ok', ['ALLOW']],
];

const api = (p, o = {}) => fetch(BASE + p, { ...o, headers: { 'X-Decoy-Token': TOKEN, 'Content-Type': 'application/json', ...(o.headers || {}) } });

before(async () => {
  server = spawn('node', ['server.js'], { cwd: APP, stdio: 'ignore', detached: true, env: { ...process.env, PORT, DECOY_DATA: DATA, SUPABASE_URL: '', SUPABASE_SERVICE_KEY: '', SUPABASE_ANON_KEY: '', OPENAI_API_KEY: '' } });
  for (let i = 0; i < 60; i++) { if (await fetch(BASE + '/api/ping').then(r => r.ok).catch(() => false)) break; await new Promise(r => setTimeout(r, 500)); }
  const tf = path.join(DATA, 'keys', 'extension-token');
  for (let i = 0; i < 20 && !fs.existsSync(tf); i++) await new Promise(r => setTimeout(r, 250));
  TOKEN = fs.readFileSync(tf, 'utf8').trim();
});
after(() => {
  if (server?.pid) { try { process.kill(-server.pid, 'SIGKILL'); } catch { server.kill('SIGKILL'); } } // kill the app and the browser it started
  if (process.env.E2E_REPORT) {
    const md = ['| Lab page | Expected | Got | Seconds |', '|---|---|---|---|', ...rows.map(r => `| ${r.id} | ${r.expect.join(' or ')} | ${r.got} | ${r.sec} |`)].join('\n');
    fs.writeFileSync(process.env.E2E_REPORT, md + '\n');
  }
  fs.rmSync(DATA, { recursive: true, force: true });
});

async function scan(url) {
  const r = await api('/api/scan', { method: 'POST', body: JSON.stringify({ url, authorized: true, cloak: false }) });
  assert.equal(r.status, 200, 'scan accepted');
  const { id } = await r.json();
  for (let i = 0; i < 120; i++) {
    const s = await (await api('/api/status/' + id)).json();
    if (s.status === 'done') return s;
    if (s.status === 'failed') assert.fail('scan failed: ' + s.error);
    await new Promise(r => setTimeout(r, 1000));
  }
  assert.fail('scan timed out');
}

test('the app starts and answers', async () => {
  const j = await (await fetch(BASE + '/api/ping')).json();
  assert.equal(j.name, 'Decoy');
});

test('an unpaired extension (no token) is turned away', async () => {
  const r = await fetch(BASE + '/api/scan', { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: 'chrome-extension://abcdefghijklmnopabcdefghijklmnop' }, body: JSON.stringify({ url: `http://localhost:${PORT}/lab/clean`, authorized: true }) });
  assert.equal(r.status, 401);
});

test('a wrong token is turned away too', async () => {
  const r = await fetch(BASE + '/api/scan', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Decoy-Token': 'x'.repeat(48), Origin: 'chrome-extension://abcdefghijklmnopabcdefghijklmnop' }, body: JSON.stringify({ url: 'http://example.com/', authorized: true }) });
  assert.equal(r.status, 401);
});

test('private network addresses are refused before any browser opens', async () => {
  const r = await api('/api/scan', { method: 'POST', body: JSON.stringify({ url: 'http://192.168.1.1/', authorized: true }) });
  const { id } = await r.json();
  for (let i = 0; i < 20; i++) {
    const s = await (await api('/api/status/' + id)).json();
    if (s.status === 'failed') { assert.match(s.error, /private or unreachable network/); return; }
    assert.notEqual(s.status, 'done', 'a private address must never be scanned');
    await new Promise(r => setTimeout(r, 500));
  }
  assert.fail('expected the scan to be refused');
});

for (const [id, expect] of CASES) {
  test(`lab page "${id}" gives ${expect.join(' or ')}`, { timeout: 150000 }, async () => {
    const t0 = Date.now();
    const s = await scan(`http://localhost:${PORT}/lab/${id}`);
    rows.push({ id, expect, got: s.decision, sec: ((Date.now() - t0) / 1000).toFixed(1) });
    assert.ok(expect.includes(s.decision), `expected ${expect.join(' or ')}, got ${s.decision}`);
    if (s.decision === 'BLOCK') assert.ok(s.findings.some(f => f.severity === 'block' && f.level === 'observed'), 'a BLOCK must rest on an observed finding');
  });
}
