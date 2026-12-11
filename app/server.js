import fs0 from 'node:fs'; import path0 from 'node:path'; import { fileURLToPath as fu0 } from 'node:url';
try { const ef = path0.join(path0.dirname(fu0(import.meta.url)), '.env'); if (fs0.existsSync(ef)) process.loadEnvFile(ef); } catch {}
import express from 'express';
import multer from 'multer';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { setDemoPort } from './lib/safety.js';
import { runScan, finalize } from './lib/orchestrate.js';
import { verify as verifyReport, sign } from './lib/report.js';
import { analyzeLink } from './lib/linkintel.js';
import { checkMedia, fetchForCheck } from './lib/mediacheck.js';
import { analysePage } from './lib/pageview.js';
import { readQr, describeQr } from './lib/qr.js';
import { limiter } from './lib/queue.js';
import { keyFrom, keySource, pickModel, explainRun, AiError } from './lib/ai.js';
import { listScams, tally, toCsv, abuseText } from './lib/registry.js';
import { pushRun, cloudOn, cloudCount, overview as cloudOverview, tryUnprovenBlock, anonCheck, listEvidence, evidenceLink, publicConfig } from './lib/cloud.js';
const toCloud = run => { pushRun(run, path.join(DATA, 'shots')).then(r => { if (r && !r.skipped) run.cloud = r.id; }).catch(e => console.log('[cloud]', String(e.message || e).slice(0, 200))); };
import { getBrowser } from './lib/scan.js';
const scanQueue = limiter(2);
import { analyzeApk } from './lib/apk-static.js';
import { trackerCount, TRACKER_LIST_NOTE } from './lib/trackers.js';
import { emulatorRoutes } from './lib/emulator.js';
import { labRouter, SCENARIOS } from './lib/labsite.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 4177);
const DATA = process.env.DECOY_DATA || path.join(__dirname, 'data');
for (const d of ['uploads', 'apks', 'runs', 'shots', 'quarantine', 'evidence']) fs.mkdirSync(path.join(DATA, d), { recursive: true });
setDemoPort(PORT);

const app = express();
app.disable('x-powered-by');
// Only this tool's own page may talk to it (blocks other websites and DNS-rebinding tricks).
// The browser extension is the one exception: it must send the secret pairing code.
const okHost = new Set([`127.0.0.1:${PORT}`, `localhost:${PORT}`]);
const TOKEN_FILE = path.join(DATA, 'keys', 'extension-token');
fs.mkdirSync(path.dirname(TOKEN_FILE), { recursive: true, mode: 0o700 });
if (!fs.existsSync(TOKEN_FILE)) fs.writeFileSync(TOKEN_FILE, crypto.randomBytes(24).toString('hex'), { mode: 0o600 });
const EXT_TOKEN = fs.readFileSync(TOKEN_FILE, 'utf8').trim();
const tokenOk = t => typeof t === 'string' && t.length === EXT_TOKEN.length && crypto.timingSafeEqual(Buffer.from(t), Buffer.from(EXT_TOKEN));
const isExtOrigin = o => /^(chrome|moz|safari-web)-extension:\/\//.test(o || '');
app.use((req, res, next) => {
  const isLab = req.path.startsWith('/lab/');
  if (!isLab) {
    if (!okHost.has(req.headers.host)) return res.status(403).send('Bad host');
    const o = req.headers.origin;
    if (isExtOrigin(o)) {
      res.setHeader('Access-Control-Allow-Origin', o); res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Decoy-Token, X-OpenAI-Key'); res.setHeader('Access-Control-Allow-Methods', 'GET,POST,DELETE,OPTIONS');
      if (req.method === 'OPTIONS') return res.status(204).end();
      if (!req.path.startsWith('/api/') || req.path === '/api/extension/pair' || !tokenOk(req.headers['x-decoy-token'])) return res.status(401).json({ error: 'The extension is not paired. Open the Decoy app, go to "Browser extension" and copy the pairing code into the extension settings.' });
    } else if (o && !okHost.has(o.replace(/^https?:\/\//, ''))) return res.status(403).send('Bad origin');
  }
  const sb = process.env.SUPABASE_URL ? new URL(process.env.SUPABASE_URL).host : ''; // the live feed talks to Supabase Realtime directly
  res.setHeader('Content-Security-Policy', "default-src 'self'; connect-src 'self'" + (sb ? ` wss://${sb} https://${sb}` : '') + "; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'");
  res.setHeader('X-Content-Type-Options', 'nosniff');
  next();
});
app.use(express.json({ limit: '100kb' }));
app.use('/lab', labRouter(express, PORT));

// ---------- saved results ----------
const runs = new Map();
const runFile = id => path.join(DATA, 'runs', `${id}.json`);
const save = r => fs.writeFileSync(runFile(r.id), JSON.stringify(r));
for (const f of fs.readdirSync(path.join(DATA, 'runs'))) {
  try { const r = JSON.parse(fs.readFileSync(path.join(DATA, 'runs', f), 'utf8')); if (r.status === 'running') { r.status = 'failed'; r.error = 'Interrupted (server restarted).'; } runs.set(r.id, r); } catch {}
}
const newId = () => new Date().toISOString().replace(/[-:T.Z]/g, '').slice(0, 14) + '-' + crypto.randomBytes(3).toString('hex');

// ---------- LINK GATE ----------
app.post('/api/scan', (req, res) => {
  const b = req.body || {};
  if (b.authorized !== true) return res.status(400).json({ error: 'Please confirm you are allowed to scan this link.' });
  const rawUrl = String(b.url || '').trim().slice(0, 2000);
  if (!rawUrl) return res.status(400).json({ error: 'Paste a link first.' });
  // Same link checked recently? Reuse that result (not for the local lab pages, which we re-test on purpose).
  const cloakWanted = b.cloak !== false; const isLocal = /^https?:\/\/(localhost|127\.0\.0\.1)(:|\/|$)/i.test(rawUrl);
  if (!isLocal && b.fresh !== true) {
    const hit = [...runs.values()].find(r => r.kind === 'scan' && r.status === 'done' && r.url === rawUrl && r.cloak === cloakWanted && Date.now() - Date.parse(r.finished || r.created) < 30 * 60 * 1000);
    if (hit) return res.json({ id: hit.id, cached: true });
  }
  const id = newId();
  const run = { id, kind: 'scan', status: 'running', url: rawUrl, created: new Date().toISOString(), step: 'Starting', cloak: b.cloak !== false };
  runs.set(id, run); save(run); res.json({ id });
  (async () => {
    try {
      if (scanQueue.active() >= 2) run.step = 'Waiting for a free safe room';
      const { report } = await scanQueue(() => runScan({ rawUrl, cloak: run.cloak, DATA, onStep: s => { run.step = s; } }));
      run.report = finalize(report, id, DATA); run.decision = report.verdict.decision; run.status = 'done'; run.step = 'Finished';
    } catch (e) { run.status = 'failed'; run.error = String(e.message || e); }
    run.finished = new Date().toISOString(); save(run); if (run.status === 'done') toCloud(run);
  })();
});
app.get('/api/reports/:id/download', (req, res) => {
  const r = runs.get(req.params.id); if (!r?.report) return res.status(404).end();
  res.setHeader('Content-Disposition', `attachment; filename="privacylab-report-${r.id}.json"`); res.type('json').send(JSON.stringify(r.report, null, 2));
});
app.get('/api/reports/:id/verify', (req, res) => { const r = runs.get(req.params.id); if (!r?.report) return res.status(404).json({ error: 'not found' }); res.json(verifyReport(r.report)); });

app.get('/api/runs', (req, res) => {
  res.json([...runs.values()].sort((a, b) => b.created.localeCompare(a.created)).map(r => ({
    id: r.id, kind: r.kind, status: r.status, created: r.created, decision: r.decision || null,
    title: r.kind === 'scan' ? r.url : r.kind === 'file' ? r.name : (r.result?.meta?.package || r.name || 'APK'),
  })));
});
app.get('/api/runs/:id', (req, res) => { const r = runs.get(req.params.id); r ? res.json(r) : res.status(404).json({ error: 'not found' }); });
app.delete('/api/runs/:id', (req, res) => {
  const r = runs.get(req.params.id); if (!r) return res.status(404).json({ error: 'not found' });
  runs.delete(r.id); fs.rmSync(runFile(r.id), { force: true });
  for (const f of fs.readdirSync(path.join(DATA, 'shots'))) if (f.startsWith(r.id) || (r.report && r.report.evidence.some(e => e.name === f))) fs.rmSync(path.join(DATA, 'shots', f), { force: true });
  res.json({ ok: true });
});
app.use('/shots', express.static(path.join(DATA, 'shots')));

// ---------- APK file check (static only) ----------
const upload = multer({ dest: path.join(DATA, 'uploads'), limits: { fileSize: 250 * 1024 * 1024, files: 1 } });
app.post('/api/apk/analyze', upload.single('apk'), async (req, res) => {
  const f = req.file;
  try {
    if (!f) throw new Error('No file received.');
    if (req.body.authorized !== 'true') throw new Error('Please confirm you are allowed to analyse this app.');
    const result = await analyzeApk(f.path); const sha = result.file.sha256;
    fs.renameSync(f.path, path.join(DATA, 'apks', `${sha}.apk`));
    const id = newId(); const run = { id, kind: 'apk', name: (f.originalname || 'app.apk').slice(0, 80), sha256: sha, status: 'done', created: new Date().toISOString(), result };
    runs.set(id, run); save(run); res.json({ id });
  } catch (e) { if (f) fs.rmSync(f.path, { force: true }); res.status(400).json({ error: e.message }); }
});


// ---------- EXTENSION HELPERS ----------
app.get('/api/extension/pair', (req, res) => res.json({ token: EXT_TOKEN, server: `http://127.0.0.1:${PORT}`, extensionPath: path.resolve(__dirname, '..', 'extension') }));
app.get('/api/cloud', async (req, res) => res.json({ enabled: cloudOn(), saved: await cloudCount().catch(() => null) }));
app.get('/api/scams', (req, res) => { const list = listScams(runs); res.json({ total: list.length, techniques: tally(list), items: list }); });
app.get('/api/scams/export.csv', (req, res) => { res.setHeader('Content-Disposition', 'attachment; filename="decoy-scam-registry.csv"'); res.type('text/csv').send(toCsv(listScams(runs))); });
app.get('/api/scams/:id/abuse-report', (req, res) => { const r = runs.get(req.params.id); if (!r?.report) return res.status(404).json({ error: 'not found' }); res.type('text/plain').send(abuseText(r)); });
app.get('/api/ai/status', (req, res) => res.json({ available: !!keyFrom(req), source: keySource(req) }));
app.post('/api/ai/test', async (req, res) => { try { const k = keyFrom(req); if (!k) throw new AiError('No OpenAI key yet.'); res.json({ ok: true, model: await pickModel(k) }); } catch (e) { res.status(e.status || 400).json({ error: String(e.message || e) }); } });
app.post('/api/ai/explain', async (req, res) => {
  try {
    const key = keyFrom(req); if (!key) throw new AiError('No OpenAI key yet. Add one in the extension settings, or put OPENAI_API_KEY in app/.env.');
    const run = runs.get(String(req.body?.id || '')); if (!run?.report) throw new AiError('That result was not found.', 404);
    const r = await explainRun({ key, run, lang: req.body?.lang === 'ur' ? 'ur' : 'en', withImage: req.body?.image === true, DATA });
    res.json({ ok: true, ...r });
  } catch (e) { res.status(e.status && e.status >= 400 && e.status < 600 ? e.status : 400).json({ error: String(e.message || e) }); }
});
app.get('/api/cloud/overview', async (req, res) => { try { res.json(await cloudOverview()); } catch (e) { res.status(502).json({ error: String(e.message || e) }); } });
app.post('/api/cloud/try-unproven-block', async (req, res) => { try { res.json(await tryUnprovenBlock()); } catch (e) { res.status(502).json({ error: String(e.message || e) }); } });
app.get('/api/cloud/public', (req, res) => res.json(publicConfig()));
app.get('/api/cloud/evidence', async (req, res) => { try { res.json(await listEvidence()); } catch (e) { res.status(502).json({ error: String(e.message || e) }); } });
app.get('/api/cloud/evidence-link', async (req, res) => { try { res.json(await evidenceLink(String(req.query.path || ''))); } catch (e) { res.status(400).json({ error: String(e.message || e) }); } });
app.get('/api/cloud/anon-check', async (req, res) => { try { res.json(await anonCheck()); } catch (e) { res.status(502).json({ error: String(e.message || e) }); } });
app.get('/api/ping', (req, res) => res.json({ ok: true, name: 'Decoy', version: '0.1.0' }));
// Instant look at the link text only (no visit). Used by the extension gate for an immediate first answer.
app.post('/api/quick', (req, res) => {
  try { const a = analyzeLink(String(req.body?.url || '')); res.json({ host: a.parts.host, registrable: a.parts.registrable, signals: a.signals.map(x => ({ id: x.id, level: x.level, title: x.title, detail: x.detail })), lookalike: a.lookalike || null }); }
  catch { res.status(400).json({ error: 'Not a valid web address.' }); }
});
// Small status answer, so the extension does not download the whole report while polling.
app.get('/api/status/:id', (req, res) => {
  const r = runs.get(req.params.id); if (!r) return res.status(404).json({ error: 'not found' });
  const rep = r.report, v = rep?.verdict;
  const flist = (rep?.findings || rep?.flags || []).filter(f => f.severity !== 'info').slice(0, 6).map(f => ({ severity: f.severity, level: f.level, title: f.title, detail: f.detail }));
  res.json({ id: r.id, kind: r.kind, status: r.status, step: r.step || null, error: r.error || null, title: r.kind === 'scan' ? r.url : r.name, decision: r.decision || v?.decision || null, reason: v?.reason || null, advice: v?.advice || [], findings: flist, counts: v?.counts || null, cloud: !!r.cloud, qr: r.report?.qr || null, analysis: r.kind === 'scan' ? (() => { try { return analysePage(rep); } catch { return null; } })() : null });
});
const rm = f => { try { fs.rmSync(f, { force: true }); } catch {} };
async function withQr(result, file) {
  try {
    if (result.detected?.kind !== 'image' || !['png', 'jpeg', 'gif', 'webp', 'bmp'].includes(result.detected.fmt || '')) return result;
    const q = describeQr(await readQr(file, result.detected.fmt === 'jpeg' ? 'jpg' : result.detected.fmt)); if (!q) return result;
    result.qr = { text: q.text, kind: q.kind, url: q.url, link: q.link || null };
    result.flags = [...(result.flags || []), ...q.flags];
    const warn = q.flags.find(f => f.severity === 'warn');
    if (warn && result.verdict.decision === 'ALLOW') result.verdict = { ...result.verdict, decision: 'WARN', reason: warn.title, advice: ['Do not scan this QR code with your phone camera.', 'If you want to know where it goes, check the link in the safe room first.'] };
  } catch {}
  return result;
}
function saveFileRun(result, source, extra = {}) {
  const id = newId();
  const report = { schema: 'decoy-file-report/0.1', id, created: new Date().toISOString(), source, ...extra, file: { name: result.name, size: result.size, sha256: result.sha256, detected: result.detected, claimed: result.claimed, meta: result.meta }, verdict: result.verdict, findings: result.flags, qr: result.qr || null, apk: result.apk, limitations: result.limitations, timeline: { entries: [], head: '0'.repeat(64) } };
  report.integrity = sign(report, DATA);
  const run = { id, kind: 'file', status: 'done', name: result.name, source, created: report.created, decision: result.verdict.decision, report }; runs.set(id, run); save(run); toCloud(run); return run;
}
app.post('/api/file/check', (req, res, next) => upload.single('file')(req, res, next), async (req, res) => {
  const f = req.file;
  try {
    if (!f) throw new Error('No file received.');
    const name = String(req.body.name || f.originalname || 'file').slice(0, 160);
    const result = await withQr(await checkMedia(f.path, name, String(req.body.mime || f.mimetype || '')), f.path);
    const run = saveFileRun(result, 'upload'); res.json({ id: run.id, decision: run.decision });
  } catch (e) { res.status(400).json({ error: String(e.message || e) }); } finally { if (f) rm(f.path); }
});
app.post('/api/file/url', async (req, res) => {
  let got = null;
  try {
    const u = String(req.body?.url || '').trim(); if (!u) throw new Error('No address received.');
    got = await fetchForCheck(u, path.join(DATA, 'uploads'));
    const name = String(req.body?.name || got.name).replace(/^.*[\\/]/, '').slice(0, 160) || got.name;
    const result = await withQr(await checkMedia(got.file, name, got.contentType.split(';')[0]), got.file);
    const run = saveFileRun(result, 'url', { url: u, finalUrl: got.finalUrl, contentType: got.contentType }); res.json({ id: run.id, decision: run.decision });
  } catch (e) { res.status(400).json({ error: String(e.message || e) }); } finally { if (got) rm(got.file); }
});

app.get('/api/info', (req, res) => res.json({ port: PORT, trackerCount, trackerNote: TRACKER_LIST_NOTE, scenarios: SCENARIOS.map(s => ({ ...s, url: `http://localhost:${PORT}/lab/${s.id}` })) }));
emulatorRoutes(app, { runs, save, newId, DATA, runFile });
app.use(express.static(path.join(__dirname, 'public')));
app.use((err, req, res, next) => res.status(400).json({ error: err.code === 'LIMIT_FILE_SIZE' ? 'File is too large (limit 250 MB).' : String(err.message || err) }));
app.listen(PORT, process.env.HOST || '127.0.0.1', () => { console.log(`Lab running → http://127.0.0.1:${PORT}`); getBrowser().catch(() => {}); });
