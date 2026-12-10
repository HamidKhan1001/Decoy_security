const q = new URLSearchParams(location.search); const target = q.get('u'); const $ = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
$('u').textContent = target;
const go = () => { location.replace(target); };
(async () => {
  try {
    if (!/^https?:\/\//i.test(target || '')) throw new Error('Bad link.');
    { const c0 = await Decoy.cfg(); const v0 = c0.verdicts[target]; if (v0 && v0.d === 'ALLOW' && Date.now() - v0.t < 86400000) { $('m').innerHTML = '<div class="big" style="color:var(--allow)">Checked before: nothing bad seen. Opening…</div>'; setTimeout(go, 300); return; } }
    const r = await Decoy.checkLink(target, s => { $('m').innerHTML = `<span class="spin"></span> <b>Safe room: ${esc(s.step || s.status)}</b>`; });
    if (r.status === 'failed') throw new Error(r.error || 'The check failed.');
    await Decoy.remember({ kind: 'link', title: target.slice(0, 80), url: target, decision: r.decision, reason: r.reason, runId: r.runId });
    const v = Decoy.VERDICT[r.decision] || Decoy.VERDICT.INCONCLUSIVE; const rep = await Decoy.reportUrl(r.runId);
    if (r.decision === 'ALLOW') { $('m').innerHTML = `<div class="big" style="color:var(--allow)">Nothing bad seen. Opening…</div>`; setTimeout(go, 700); return; }
    const c = await Decoy.cfg(); const A = c.analyse && r.analysis; const base = c.server.replace(/\/$/, '');
    const fs = (r.findings || []).filter(f => (f.title || f.detail) !== r.reason).slice(0, 4).map(f => `<li>${esc(f.title || f.detail || f)}</li>`).join('');
    $('m').innerHTML = `<div class="big" style="color:var(--${v.cls === 'unsure' ? 'unsure' : v.cls})">${v.word}: ${esc(v.plain)}</div>`;
    $('r').innerHTML = `<p>${esc(r.reason || '')}</p>${fs ? `<ul>${fs}</ul>` : ''}${A ? `<p><b>${esc(A.summary)}</b></p>${A.shot ? `<img class="shot" src="${esc(base + A.shot)}">` : ''}${A.asks.length ? `<p class="note">It asks for: ${A.asks.map(esc).join(', ')}</p>` : ''}${A.notes.map(n => `<p class="err">${esc(n)}</p>`).join('')}` : ''}<p class="note">${esc(r.advice || '')}</p><div class="row"><button id="back">Go back</button><a class="open" href="${esc(rep)}" target="_blank" style="align-self:center">Full report</a></div><p><a class="open" href="#" id="any">I understand the risk, open anyway</a></p>`;
    $('back').onclick = () => (history.length > 1 ? history.back() : window.close()); $('any').onclick = e => { e.preventDefault(); go(); };
  } catch (e) {
    $('m').innerHTML = `<div class="big" style="color:var(--unsure)">Could not check this link</div>`;
    $('r').innerHTML = `<p>${esc(Decoy.friendly(e))}</p><div class="row"><button id="back">Go back</button></div><p><a class="open" href="#" id="any">Open it anyway (unchecked)</a></p>`;
    $('back').onclick = () => (history.length > 1 ? history.back() : window.close()); $('any').onclick = e => { e.preventDefault(); go(); };
  }
})();
