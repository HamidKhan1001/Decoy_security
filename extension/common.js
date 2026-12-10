// Shared by the background worker, popup, gate page and settings.
// Talks ONLY to the Decoy app on this computer (the server address you set in settings).
(function (g) {
  const api = g.browser || g.chrome;
  const DEFAULTS = { server: 'http://127.0.0.1:4177', token: '', consent: false, gate: false, autoDownloads: true, analyse: true, openaiKey: '', aiOn: true, aiAuto: true, aiImage: true, lang: 'en', notify: true, allow: [], history: [], verdicts: {} };
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  async function cfg() { return { ...DEFAULTS, ...(await api.storage.local.get(DEFAULTS)) }; }
  async function setCfg(p) { await api.storage.local.set(p); }

  async function call(path, { method = 'GET', json, form } = {}) {
    const c = await cfg();
    if (!c.token) throw new Error('NOT_PAIRED');
    const headers = { 'X-Decoy-Token': c.token }; let body;
    if (path.startsWith('/api/ai/') && c.openaiKey) headers['X-OpenAI-Key'] = c.openaiKey; // goes only to the Decoy app on this computer
    if (json) { headers['Content-Type'] = 'application/json'; body = JSON.stringify(json); } else if (form) body = form;
    let r; try { r = await fetch(c.server.replace(/\/$/, '') + path, { method, headers, body }); } catch { throw new Error('NO_SERVER'); }
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { const e = new Error(j.error || r.statusText); e.status = r.status; throw e; }
    return j;
  }
  async function needConsent() { const c = await cfg(); if (!c.consent) throw new Error('NO_CONSENT'); }
  const startScan = async url => { await needConsent(); return call('/api/scan', { method: 'POST', json: { url, authorized: true, cloak: true } }); };
  const status = id => call('/api/status/' + id);
  async function waitFor(id, onStep, maxMs = 300000) {
    const t0 = Date.now();
    for (;;) { const s = await status(id); if (onStep) onStep(s); if (s.status === 'done' || s.status === 'failed') return s; if (Date.now() - t0 > maxMs) throw new Error('The check took too long.'); await sleep(1200); }
  }
  async function checkLink(url, onStep) { const { id } = await startScan(url); const s = await waitFor(id, onStep); return { ...s, runId: id }; }
  async function checkFileUrl(url, name) { const r = await call('/api/file/url', { method: 'POST', json: { url, name } }); const s = await status(r.id); return { ...s, runId: r.id }; }
  async function checkFileBlob(blob, name) {
    const fd = new FormData(); fd.append('file', blob, name); fd.append('name', name); fd.append('mime', blob.type || '');
    const r = await call('/api/file/check', { method: 'POST', form: fd }); const s = await status(r.id); return { ...s, runId: r.id };
  }
  const aiTest = () => call('/api/ai/test', { method: 'POST', json: {} });
  async function explain(runId) { const c = await cfg(); return call('/api/ai/explain', { method: 'POST', json: { id: runId, lang: c.lang, image: !!c.aiImage } }); }
  async function aiReady() { const c = await cfg(); if (!c.aiOn) return false; if (c.openaiKey) return true; try { return !!(await call('/api/ai/status')).available; } catch { return false; } }
  async function pageUrl(hash) { const c = await cfg(); return c.server.replace(/\/$/, '') + '/#/' + hash; }
  async function reportUrl(runId) { const c = await cfg(); return c.server.replace(/\/$/, '') + '/#/run/' + runId; }

  async function remember(entry) {
    const c = await cfg(); const h = [{ t: Date.now(), ...entry }, ...c.history].slice(0, 40);
    const v = { ...c.verdicts }; if (entry.kind === 'link' && entry.url && entry.decision) { v[entry.url] = { d: entry.decision, t: Date.now(), runId: entry.runId }; const keys = Object.keys(v); if (keys.length > 200) keys.sort((a, b) => v[a].t - v[b].t).slice(0, keys.length - 200).forEach(k => delete v[k]); }
    await setCfg({ history: h, verdicts: v });
  }
  const VERDICT = {
    ALLOW: { cls: 'allow', word: 'ALLOW', plain: 'Nothing bad was seen' },
    WARN: { cls: 'warn', word: 'WARN', plain: 'Be careful' },
    BLOCK: { cls: 'block', word: 'BLOCK', plain: 'Do not open it' },
    INCONCLUSIVE: { cls: 'unsure', word: 'UNSURE', plain: 'Could not be sure' },
  };
  const friendly = e => {
    const m = String(e && e.message || e);
    if (m === 'NOT_PAIRED') return 'Not paired yet. Open Decoy settings and paste the pairing code from the Decoy app.';
    if (m === 'NO_SERVER') return 'The Decoy app is not running. Start it with "npm start" in the app folder.';
    if (m === 'NO_CONSENT') return 'Please tick the consent box in Decoy settings first.';
    return m;
  };
  const baseName = p => String(p || '').split(/[\\/]/).pop();
  g.Decoy = { aiReady, pageUrl, aiTest, explain, api, cfg, setCfg, call, startScan, status, waitFor, checkLink, checkFileUrl, checkFileBlob, reportUrl, remember, VERDICT, friendly, sleep, baseName };
})(typeof self !== 'undefined' ? self : window);
