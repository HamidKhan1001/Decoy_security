const $ = id => document.getElementById(id);
(async () => {
  const c = await Decoy.cfg(); $('server').value = c.server; $('token').value = c.token; $('consent').checked = c.consent; $('auto').checked = c.autoDownloads; $('notify').checked = c.notify; $('gate').checked = c.gate; $('allow').value = c.allow.join('\n');
  $('save').onclick = async () => {
    await Decoy.setCfg({ server: $('server').value.trim() || 'http://127.0.0.1:4177', token: $('token').value.trim() });
    try { await Decoy.call('/api/ping'); $('msg').textContent = 'Connected. ✔'; } catch (e) { $('msg').textContent = Decoy.friendly(e); }
  };
  $('save2').onclick = async () => {
    await Decoy.setCfg({ consent: $('consent').checked, autoDownloads: $('auto').checked, notify: $('notify').checked, gate: $('gate').checked, allow: $('allow').value.split('\n').map(s => s.trim().toLowerCase()).filter(Boolean) });
    $('msg2').textContent = 'Saved. ✔';
  };
  $('perm').onclick = async () => { const ok = await Decoy.api.permissions.request({ origins: ['<all_urls>'] }); $('msg2').textContent = ok ? 'All-sites access granted.' : 'Not granted.'; };
})();
