// Saves finished, signed reports to Supabase (best effort: a cloud problem never breaks a scan).
// Uses the service key, which stays on this computer in app/.env and is never sent to the browser or the extension.
const URLB = () => (process.env.SUPABASE_URL || '').replace(/\/$/, '');
const KEY = () => process.env.SUPABASE_SERVICE_KEY || '';
export const cloudOn = () => !!(URLB() && KEY());
const H = (extra = {}) => ({ apikey: KEY(), Authorization: 'Bearer ' + KEY(), 'Content-Type': 'application/json', ...extra });

export async function pushRun(run) {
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
  return { id: saved.id, findings: fs.length };
}
export async function cloudCount() {
  if (!cloudOn()) return null;
  const r = await fetch(`${URLB()}/rest/v1/scans?select=id`, { headers: H({ Prefer: 'count=exact', Range: '0-0' }) });
  const m = /\/(\d+)$/.exec(r.headers.get('content-range') || ''); return m ? Number(m[1]) : null;
}
