// Saves finished, signed reports to Supabase (best effort: a cloud problem never breaks a scan).
// Uses the service key, which stays on this computer in app/.env and is never sent to the browser or the extension.
import fs from 'node:fs';
import path from 'node:path';
const URLB = () => (process.env.SUPABASE_URL || '').replace(/\/$/, '');
const KEY = () => process.env.SUPABASE_SERVICE_KEY || '';
export const cloudOn = () => !!(URLB() && KEY());
const H = (extra = {}) => ({ apikey: KEY(), Authorization: 'Bearer ' + KEY(), 'Content-Type': 'application/json', ...extra });

export async function pushRun(run, shotsDir) {
  if (!cloudOn()) return { skipped: true };
  const rep = run.report; if (!rep || !rep.integrity) return { skipped: true };
  const v = rep.verdict || {};
  const row = { run_id: run.id, kind: run.kind === 'file' ? 'file' : 'link', target: String(run.kind === 'file' ? run.name : run.url).slice(0, 2000), decision: run.decision || v.decision, reason: v.reason || null, report: rep, report_sha256: rep.integrity.reportSha256, signature: rep.integrity.signature };
  const r = await fetch(`${URLB()}/rest/v1/scans?on_conflict=run_id`, { method: 'POST', headers: H({ Prefer: 'resolution=merge-duplicates,return=representation' }), body: JSON.stringify(row) });
  if (!r.ok) throw new Error('cloud save failed: ' + r.status + ' ' + (await r.text()).slice(0, 200));
  const [saved] = await r.json();
  const fs = (rep.findings || rep.flags || []).filter(f => f.rule && f.severity).map(f => ({ scan_id: saved.id, rule: String(f.rule).slice(0, 60), severity: f.severity, level: f.level === 'reported' ? 'inferred' : (['observed', 'inferred', 'not_verified'].includes(f.level) ? f.level : 'inferred'), title: String(f.title || f.rule).slice(0, 300), detail: f.detail ? String(f.detail).slice(0, 1500) : null }));
  await fetch(`${URLB()}/rest/v1/findings?scan_id=eq.${saved.id}`, { method: 'DELETE', headers: H() });
  if (fs.length) { const fr = await fetch(`${URLB()}/rest/v1/findings`, { method: 'POST', headers: H(), body: JSON.stringify(fs) }); if (!fr.ok) throw new Error('findings save failed: ' + fr.status + ' ' + (await fr.text()).slice(0, 200)); }
  const evidence = await uploadEvidence(run, shotsDir).catch(e => ({ error: String(e.message || e).slice(0, 160) }));
  await broadcast('scan-finished', { kind: row.kind, decision: row.decision, findings: fs.length, at: new Date().toISOString() }).catch(() => {});
  return { id: saved.id, findings: fs.length, evidence };
}
export async function cloudCount() {
  if (!cloudOn()) return null;
  const r = await fetch(`${URLB()}/rest/v1/scans?select=id`, { headers: H({ Prefer: 'count=exact', Range: '0-0' }) });
  const m = /\/(\d+)$/.exec(r.headers.get('content-range') || ''); return m ? Number(m[1]) : null;
}

// ---- Live proof for the Supabase page: real calls to the real project. Nothing here changes data. ----
const anon = () => process.env.SUPABASE_ANON_KEY || '';
const hdr = k => ({ apikey: k, Authorization: 'Bearer ' + k });
const count = async (table, q = '') => { const r = await fetch(`${URLB()}/rest/v1/${table}?select=id${q}`, { headers: { ...hdr(KEY()), Prefer: 'count=exact', Range: '0-0' } }); const m = /\/(\d+)$/.exec(r.headers.get('content-range') || ''); return m ? Number(m[1]) : null; };
export async function overview() {
  if (!cloudOn()) return { enabled: false };
  const latest = await fetch(`${URLB()}/rest/v1/scans?select=run_id,kind,target,decision,reason,created_at,report_sha256&order=created_at.desc&limit=6`, { headers: hdr(KEY()) }).then(r => r.json());
  const bucket = await fetch(`${URLB()}/storage/v1/bucket/evidence`, { headers: hdr(KEY()) }).then(r => r.ok ? r.json() : null).catch(() => null);
  return { enabled: true, project: new URL(URLB()).host, scans: await count('scans'), findings: await count('findings'), blocks: await count('findings', '&severity=eq.block'), latest: Array.isArray(latest) ? latest : [], bucket: bucket ? { name: bucket.name, public: bucket.public, limitMB: Math.round((bucket.file_size_limit || 0) / 1048576) } : null };
}
// Ask the database to store a BLOCK that is only a guess. It must refuse. (Refused rows are never written.)
export async function tryUnprovenBlock() {
  if (!cloudOn()) return { enabled: false };
  const one = await fetch(`${URLB()}/rest/v1/scans?select=id&limit=1`, { headers: hdr(KEY()) }).then(r => r.json());
  if (!one[0]) return { enabled: true, error: 'No saved scan yet. Run a scan first.' };
  const r = await fetch(`${URLB()}/rest/v1/findings`, { method: 'POST', headers: { ...H(), Prefer: 'return=minimal' }, body: JSON.stringify({ scan_id: one[0].id, rule: 'DEMO-GUESS', severity: 'block', level: 'inferred', title: 'A BLOCK that is only a guess' }) });
  const j = await r.json().catch(() => ({}));
  if (r.ok) { await fetch(`${URLB()}/rest/v1/findings?rule=eq.DEMO-GUESS`, { method: 'DELETE', headers: H() }); return { enabled: true, refused: false, note: 'Unexpected: the database accepted it. Row removed.' }; }
  return { enabled: true, refused: true, status: r.status, code: j.code, constraint: /constraint "([^"]+)"/.exec(j.message || '')?.[1] || null, message: j.message || '' };
}
// What can a stranger with only the public (anon) key read? Should be nothing.
export async function anonCheck() {
  if (!cloudOn() || !anon()) return { enabled: false };
  const r = await fetch(`${URLB()}/rest/v1/scans?select=run_id&limit=5`, { headers: hdr(anon()) });
  const j = await r.json().catch(() => []);
  const f = await fetch(`${URLB()}/rest/v1/findings?select=id&limit=5`, { headers: hdr(anon()) }).then(x => x.json()).catch(() => []);
  const total = await count('scans');
  return { enabled: true, status: r.status, scansVisibleToAnon: Array.isArray(j) ? j.length : 0, findingsVisibleToAnon: Array.isArray(f) ? f.length : 0, scansInDatabase: total };
}

// ---- Supabase Storage: the signed report and screenshots go in the private "evidence" bucket ----
const putObject = async (objPath, body, type) => {
  const r = await fetch(`${URLB()}/storage/v1/object/evidence/${objPath}`, { method: 'POST', headers: { apikey: KEY(), Authorization: 'Bearer ' + KEY(), 'Content-Type': type, 'x-upsert': 'true' }, body });
  if (!r.ok) throw new Error('storage upload failed: ' + r.status + ' ' + (await r.text()).slice(0, 160));
};
export async function uploadEvidence(run, shotsDir) {
  const base = `scans/${run.id}`; const files = [];
  await putObject(`${base}/report.json`, JSON.stringify(run.report, null, 2), 'application/json'); files.push('report.json');
  const shots = (run.report.evidence || []).filter(e => e.kind === 'screenshot' && e.name && shotsDir);
  for (const e of shots.slice(0, 2)) {
    const f = path.join(shotsDir, path.basename(e.name));
    if (fs.existsSync(f)) { await putObject(`${base}/${path.basename(e.name)}`, fs.readFileSync(f), 'image/png'); files.push(path.basename(e.name)); }
  }
  return { files };
}
export async function listEvidence() {
  if (!cloudOn()) return { enabled: false };
  const ls = async prefix => { const r = await fetch(`${URLB()}/storage/v1/object/list/evidence`, { method: 'POST', headers: H(), body: JSON.stringify({ prefix, limit: 50, sortBy: { column: 'created_at', order: 'desc' } }) }); const j = await r.json(); return Array.isArray(j) ? j : []; };
  const folders = await ls('scans'); const out = [];
  for (const f of folders.slice(0, 5)) out.push({ run: f.name, files: (await ls(`scans/${f.name}`)).filter(x => x.id).map(x => ({ name: x.name, bytes: x.metadata?.size ?? null })) });
  return { enabled: true, runs: folders.length, latest: out };
}
// A link that works for 5 minutes. Without it the file cannot be opened at all (the bucket is private).
export async function evidenceLink(objPath) {
  if (!cloudOn()) return { enabled: false };
  if (!/^scans\/[\w.-]+\/[\w.-]+$/.test(objPath)) throw new Error('bad path');
  const r = await fetch(`${URLB()}/storage/v1/object/sign/evidence/${objPath}`, { method: 'POST', headers: H(), body: JSON.stringify({ expiresIn: 300 }) });
  const j = await r.json(); if (!r.ok || !j.signedURL) throw new Error(j.message || 'could not sign');
  const direct = await fetch(`${URLB()}/storage/v1/object/public/evidence/${objPath}`).then(x => x.status).catch(() => null);
  return { enabled: true, url: `${URLB()}/storage/v1${j.signedURL}`, publicStatus: direct, expiresIn: 300 };
}

// ---- Supabase Realtime: tell open pages "a scan just finished" (decision only, never the link) ----
export async function broadcast(event, payload) {
  if (!cloudOn()) return;
  const r = await fetch(`${URLB()}/realtime/v1/api/broadcast`, { method: 'POST', headers: H(), body: JSON.stringify({ messages: [{ topic: 'decoy-feed', event, payload, private: false }] }) });
  if (!r.ok) throw new Error('broadcast failed: ' + r.status);
}
export const publicConfig = () => cloudOn() && anon() ? { url: URLB(), anon: anon() } : { enabled: false };
