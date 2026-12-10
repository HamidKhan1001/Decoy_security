// Gate mode: when switched on, a click on a link to ANOTHER website is held and sent to the Decoy check page.
// Hold Alt while clicking to skip the check once. Does nothing when gate mode is off.
(function () {
  const api = globalThis.browser || globalThis.chrome;
  let cfg = { gate: false, allow: [] };
  const load = () => api.storage.local.get({ gate: false, allow: [] }).then(v => { cfg = v; }).catch(() => {});
  load(); api.storage.onChanged.addListener(load);
  const TRUSTED = ['google.com', 'youtube.com', 'wikipedia.org', 'github.com', 'microsoft.com', 'apple.com', 'amazon.com', 'facebook.com', 'instagram.com', 'x.com', 'twitter.com', 'linkedin.com', 'whatsapp.com', 'reddit.com', 'mozilla.org', 'stackoverflow.com'];
  const reg = h => { const p = h.toLowerCase().split('.'); if (p.length > 2 && /^(co|com|org|net|gov|edu|ac)$/.test(p[p.length - 2]) && p[p.length - 1].length === 2) return p.slice(-3).join('.'); return p.slice(-2).join('.'); };
  function onClick(e) {
    if (!cfg.gate || e.altKey || (e.type === 'click' && e.button !== 0) || (e.type === 'auxclick' && e.button !== 1)) return;
    const a = e.target && e.target.closest && e.target.closest('a[href]'); if (!a) return;
    let u; try { u = new URL(a.href, location.href); } catch { return; }
    if (!/^https?:$/.test(u.protocol)) return;
    const r = reg(u.hostname); if (r === reg(location.hostname)) return;
    if (cfg.allow.some(d => r === reg(d) || u.hostname === d)) return;
    const redirecty = [...u.searchParams.values()].some(v => /^https?:/i.test(v));
    if (TRUSTED.includes(r) && !redirecty) return;
    e.preventDefault(); e.stopImmediatePropagation();
    const newTab = a.target === '_blank' || e.ctrlKey || e.metaKey || e.button === 1;
    api.runtime.sendMessage({ type: 'gate', url: u.href, newTab });
  }
  document.addEventListener('click', onClick, true); document.addEventListener('auxclick', onClick, true);
})();
