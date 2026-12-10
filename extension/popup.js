const $ = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
async function render(r, title, el = 'out') {
  const v = Decoy.VERDICT[r.decision] || Decoy.VERDICT.INCONCLUSIVE; const link = await Decoy.reportUrl(r.runId);
  const fs = (r.findings || []).filter(f => (f.title || f.detail) !== r.reason).slice(0, 4).map(f => `<li>${esc(f.title || f.detail || f)}</li>`).join('');
  const c = await Decoy.cfg(); const A = c.analyse && r.analysis; const base = c.server.replace(/\/$/, '');
  const view = A ? `<div class="sub"><div class="say">${esc(A.summary)}</div>${A.shot ? `<a href="${esc(base + A.shot)}" target="_blank"><img class="shot" src="${esc(base + A.shot)}" alt="What the safe room saw"></a>` : ''}${A.asks.length ? `<div class="note">This page asks for: <b>${A.asks.map(esc).join(', ')}</b></div>` : ''}${A.notes.map(n => `<div class="err">${esc(n)}</div>`).join('')}</div>` : '';
  $(el).innerHTML = `<div class="res ${v.cls}"><b class="v">${v.word}</b> <span class="note">${esc(title)}</span><div>${esc(r.reason || v.plain)}</div>${fs ? `<ul>${fs}</ul>` : ''}${r.advice ? `<div class="note" style="margin-top:6px">${esc([].concat(r.advice||[]).join(" "))}</div>` : ''}${view}<div style="margin-top:6px"><a href="${esc(link)}" target="_blank">Open full signed report</a></div></div>`;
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
  const c = await Decoy.cfg(); const h = c.history.slice(0, 6);
  $('hist').innerHTML = h.length ? '' : '<div class="note">Nothing checked yet.</div>';
  for (const e of h) { const v = Decoy.VERDICT[e.decision] || Decoy.VERDICT.INCONCLUSIVE; const d = document.createElement('div'); d.className = 'h'; d.innerHTML = `<span class="d ${v.cls}">${v.word}</span><span class="t" title="${esc(e.title)}">${e.kind === 'file' ? '📄' : '🔗'} ${esc(e.title)}</span>`; d.style.cursor = 'pointer'; d.onclick = async () => Decoy.api.tabs.create({ url: await Decoy.reportUrl(e.runId) }); $('hist').appendChild(d); }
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
  hist();
})();
