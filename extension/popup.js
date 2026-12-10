const $ = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
async function render(r, title, el = 'out') {
  const v = Decoy.VERDICT[r.decision] || Decoy.VERDICT.INCONCLUSIVE; const link = await Decoy.reportUrl(r.runId);
  const fs = (r.findings || []).filter(f => (f.title || f.detail) !== r.reason).slice(0, 4).map(f => `<li>${esc(f.title || f.detail || f)}</li>`).join('');
  const c = await Decoy.cfg(); const A = c.analyse && r.analysis; const base = c.server.replace(/\/$/, '');
  const view = A ? `<div class="sub"><div class="say">${esc(A.summary)}</div>${A.shot ? `<a href="${esc(base + A.shot)}" target="_blank"><img class="shot" src="${esc(base + A.shot)}" alt="What the safe room saw"></a>` : ''}${A.asks.length ? `<div class="note">This page asks for: <b>${A.asks.map(esc).join(', ')}</b></div>` : ''}${A.notes.map(n => `<div class="err">${esc(n)}</div>`).join('')}</div>` : '';
  $(el).innerHTML = `<div class="res ${v.cls}"><b class="v">${v.word}</b> <span class="note">${esc(title)}</span><div>${esc(r.reason || v.plain)}</div>${fs ? `<ul>${fs}</ul>` : ''}${r.advice ? `<div class="note" style="margin-top:6px">${esc([].concat(r.advice||[]).join(" "))}</div>` : ''}${view}<div style="margin-top:6px"><a href="${esc(link)}" target="_blank">Open full signed report</a></div>${r.cloud ? '<div class="cloud">Saved to Supabase with its signature</div>' : ''}</div>`;
  aiBlock(r, el, c);
  if (!r.cloud && r.runId) setTimeout(async () => { try { const s = await Decoy.status(r.runId); if (s.cloud) { const d = document.createElement('div'); d.className = 'cloud'; d.textContent = 'Saved to Supabase with its signature'; $(el).querySelector('.res')?.appendChild(d); } } catch {} }, 2000);
}
async function aiBlock(r, el, c) {
  if (!r.runId || !(await Decoy.aiReady())) return; const box = document.createElement('div'); box.className = 'sub'; $(el).querySelector('.res').appendChild(box);
  const run = async () => {
    box.innerHTML = '<div class="note">Asking the AI to explain in simple words…</div>';
    try { const x = (await Decoy.explain(r.runId)).explanation; box.innerHTML = `<div class="note">AI explanation (it can be wrong, the verdict above is what counts)</div><div class="say">${esc(x.headline)}</div><div>${esc(x.what_happened)}</div>${x.screen_note ? `<div class="note">${esc(x.screen_note)}</div>` : ''}<ul>${x.what_to_do.map(t => `<li>${esc(t)}</li>`).join('')}</ul>`; if (c.lang === 'ur') box.dir = 'rtl'; }
    catch (e) { box.innerHTML = `<div class="err">${esc(Decoy.friendly(e))}</div>`; }
  };
  if (c.aiAuto && ['WARN', 'BLOCK'].includes(r.decision)) run(); else { box.innerHTML = '<button class="g">Explain in simple words (AI)</button>'; box.firstChild.onclick = run; }
}
const fail = e => { $('out').innerHTML = `<div class="err">${esc(Decoy.friendly(e))}</div>`; };
const busy = t => { $('out').innerHTML = `<div class="note">${esc(t)}</div>`; };
async function doLink(url) {
  if (!/^https?:\/\//i.test(url)) url = 'https://' + url;
  try { busy('Opening it in the safe room… this can take a minute.'); const r = await Decoy.checkLink(url, s => busy('Safe room: ' + (s.step || s.status))); if (r.status === 'failed') throw new Error(r.error || 'The check failed.'); await Decoy.remember({ kind: 'link', title: url.slice(0, 80), url, decision: r.decision, reason: r.reason, runId: r.runId }); await render(r, url); hist(); } catch (e) { fail(e); }
}
async function doFile(file) {
  try {
    busy('Checking ' + file.name + '…'); const r = await Decoy.checkFileBlob(file, file.name);
    await Decoy.remember({ kind: 'file', title: file.name, decision: r.decision, reason: r.reason, runId: r.runId }); await render(r, file.name); hist();
    if (r.qr && r.qr.url) { // a QR code was found: check the hidden link in the safe room too
      $('out2').innerHTML = `<div class="note">QR code found. Checking where it goes: ${esc(r.qr.url)} …</div>`;
      const l = await Decoy.checkLink(r.qr.url, s => { $('out2').innerHTML = `<div class="note">QR link, safe room: ${esc(s.step || s.status)}</div>`; });
      if (l.status === 'failed') throw new Error(l.error || 'The check failed.');
      await Decoy.remember({ kind: 'link', title: 'QR: ' + r.qr.url.slice(0, 70), url: r.qr.url, decision: l.decision, reason: l.reason, runId: l.runId }); await render(l, 'QR link ' + r.qr.url, 'out2'); hist();
    }
  } catch (e) { fail(e); }
}
async function hist() {
  stats();
  const c = await Decoy.cfg(); const h = c.history.slice(0, 6);
  $('hist').innerHTML = h.length ? '' : '<div class="note">Nothing checked yet.</div>';
  for (const e of h) { const v = Decoy.VERDICT[e.decision] || Decoy.VERDICT.INCONCLUSIVE; const d = document.createElement('div'); d.className = 'h'; d.innerHTML = `<span class="d ${v.cls}">${v.word}</span><span class="t" title="${esc(e.title)}">${e.kind === 'file' ? 'FILE · ' : 'LINK · '}${esc(e.title)}</span>`; d.style.cursor = 'pointer'; d.onclick = async () => Decoy.api.tabs.create({ url: await Decoy.reportUrl(e.runId) }); $('hist').appendChild(d); }
}
(async () => {
  const c = await Decoy.cfg();
  if (!c.token || !c.consent) { $('setup').hidden = false; $('setup').innerHTML = 'Setup needed: <a href="#" id="s2">open settings</a> to pair with the Decoy app.'; $('s2').onclick = e => { e.preventDefault(); Decoy.api.runtime.openOptionsPage(); }; }
  $('gate').checked = c.gate; $('auto').checked = c.autoDownloads; $('an').checked = c.analyse; $('an').onchange = () => Decoy.setCfg({ analyse: $('an').checked });
  $('gate').onchange = () => Decoy.setCfg({ gate: $('gate').checked }); $('auto').onchange = () => Decoy.setCfg({ autoDownloads: $('auto').checked });
  $('opt').onclick = e => { e.preventDefault(); Decoy.api.runtime.openOptionsPage(); };
  $('go').onclick = () => $('u').value.trim() && doLink($('u').value.trim());
  $('u').onkeydown = e => { if (e.key === 'Enter') $('go').click(); };
  $('cur').onclick = async () => { const [t] = await Decoy.api.tabs.query({ active: true, currentWindow: true }); if (t && /^https?:/.test(t.url)) doLink(t.url); else fail(new Error('Open a normal web page first.')); };
  const drop = $('drop'); drop.onclick = () => $('pick').click(); $('pick').onchange = () => $('pick').files[0] && doFile($('pick').files[0]);
  drop.ondragover = e => { e.preventDefault(); drop.classList.add('on'); }; drop.ondragleave = () => drop.classList.remove('on');
  drop.ondrop = e => { e.preventDefault(); drop.classList.remove('on'); const f = e.dataTransfer.files[0]; if (f) doFile(f); };
  hist(); stats(); demos(); health();
  $('pr1').onclick = async e => { e.preventDefault(); Decoy.api.tabs.create({ url: await Decoy.pageUrl('scams') }); };
  $('pr2').onclick = async e => { e.preventDefault(); Decoy.api.tabs.create({ url: await Decoy.pageUrl('supabase') }); };
})();
async function stats() { const c = await Decoy.cfg(); const h = c.history; $('n1').textContent = h.length; $('n2').textContent = h.filter(x => x.decision === 'BLOCK').length; $('n3').textContent = h.filter(x => x.decision === 'WARN').length; }
async function health() {
  try { await Decoy.call('/api/ping'); const cl = await Decoy.call('/api/cloud').catch(() => ({})); $('pill').textContent = cl.enabled ? 'Connected · Supabase on' : 'Connected'; $('pill').className = 'pill ok'; }
  catch (e) { $('pill').textContent = 'App not running'; $('pill').className = 'pill off'; }
}
async function demos() {
  try { const i = await Decoy.call('/api/info'); const pick = ['phish-bank', 'clickfix', 'clipboard-hijack', 'skimmer', 'drive-by', 'clean'];
    for (const id of pick) { const s = i.scenarios.find(x => x.id === id); if (!s) continue; const b = document.createElement('button'); b.className = 'g'; b.textContent = s.name.replace(/\(.*\)/, '').trim(); b.title = s.what; b.onclick = () => doLink(s.url); $('demos').appendChild(b); } } catch {}
}
