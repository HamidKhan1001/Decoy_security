// Used by CI: talks to the running container and checks one scam page and one honest page.
//   node test/docker-smoke.mjs <token>
const BASE = process.env.BASE || 'http://127.0.0.1:4177', TOKEN = process.argv[2];
const api = (p, o = {}) => fetch(BASE + p, { ...o, headers: { 'X-Decoy-Token': TOKEN, 'Content-Type': 'application/json' } });
async function scan(id) {
  const { id: run } = await (await api('/api/scan', { method: 'POST', body: JSON.stringify({ url: `http://localhost:4177/lab/${id}`, authorized: true, cloak: false }) })).json();
  for (let i = 0; i < 120; i++) { const s = await (await api('/api/status/' + run)).json(); if (s.status === 'done') return s.decision; if (s.status === 'failed') throw new Error(id + ': ' + s.error); await new Promise(r => setTimeout(r, 1000)); }
  throw new Error(id + ': timed out');
}
const want = { 'phish-bank': 'BLOCK', clean: 'ALLOW' }; let bad = 0;
for (const [id, exp] of Object.entries(want)) { const got = await scan(id); console.log(`${id}: expected ${exp}, got ${got}`); if (got !== exp) bad++; }
process.exit(bad ? 1 : 0);
