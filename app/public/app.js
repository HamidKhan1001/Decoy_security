// Everything that comes from a tested site (titles, URLs, text) is inserted with textContent,
// never innerHTML, so a hostile page cannot inject code into this report screen.
const $ = (s, r = document) => r.querySelector(s);
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) { if (k === 'class') el.className = v; else if (k.startsWith('on')) el.addEventListener(k.slice(2), v); else if (v === true) el.setAttribute(k, ''); else if (v !== false && v != null) el.setAttribute(k, v); }
  for (const k of kids.flat(9)) if (k != null && k !== false) el.append(k.nodeType ? k : document.createTextNode(String(k)));
  return el;
}
const api = async (url, opt) => { const r = await fetch(url, opt); const j = await r.json().catch(() => ({})); if (!r.ok) throw new Error(j.error || r.statusText); return j; };
const post = (url, body) => api(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
const LV = { observed: 'OBSERVED', inferred: 'INFERRED', not_verified: 'NOT VERIFIED' };
const badge = l => h('span', { class: `badge b-${l}` }, LV[l] || l);
const view = $('#view'); let timer = null;
const show = (...n) => view.replaceChildren(...n.flat(9).filter(x => x != null && x !== false));
const mono = t => h('span', { class: 'mono-s' }, t);
function table(head, rows, cls, narrow) { return h('table', { class: narrow ? 'nf' : '' }, h('thead', {}, h('tr', {}, head.map(x => h('th', {}, x)))), h('tbody', {}, rows.map((r, i) => h('tr', { class: cls ? cls(i) : '' }, r.map(c => h('td', {}, c)))))); }
const legend = () => h('details', {}, h('summary', {}, 'What do OBSERVED / INFERRED / NOT VERIFIED mean?'),
  h('p', { class: 'small dim' }, badge('observed'), ' The tool saw it directly (a request, a download, a record from the browser).'),
  h('p', { class: 'small dim' }, badge('inferred'), ' A reasonable conclusion from clues. It could be wrong.'),
  h('p', { class: 'small dim' }, badge('not_verified'), ' The tool could not find out. "Not verified" does NOT mean "fine".'));

// ---------- HOME: scan a link ----------
function startScan(url, cloak, auth, err, btn) {
  err.textContent = ''; btn.disabled = true;
  return post('/api/scan', { url, authorized: auth, cloak }).then(r => { location.hash = '#/run/' + r.id; }).catch(e => { err.textContent = e.message; btn.disabled = false; });
}
async function home() {
  const url = h('input', { type: 'text', placeholder: 'Paste a link, e.g. https://example.com/download', spellcheck: false });
  const cloak = h('input', { type: 'checkbox', checked: true }), auth = h('input', { type: 'checkbox' }); const err = h('div', { class: 'err' }); const btn = h('button', {}, 'Scan link');
  btn.onclick = () => startScan(url.value.trim(), cloak.checked, auth.checked, err, btn); url.onkeydown = e => e.key === 'Enter' && btn.click();
  const recent = (await api('/api/runs')).filter(r => r.kind === 'scan').slice(0, 5);
  show(h('h1', {}, 'Is this link safe to open?'),
    h('p', { class: 'lead' }, 'Paste a link. The Link Gate opens it in a disposable browser pretending to be an Android phone, hands it fake personal data as bait, and watches what the page does with it. If the bait gets stolen, the link is blocked, with evidence.'),
    h('div', { class: 'row hero' }, url, btn),
    h('div', { class: 'opts' }, h('label', { class: 'check' }, cloak, h('span', {}, 'Also visit as a desktop computer (catches scams that hide from scanners)')),
      h('label', { class: 'check' }, auth, h('span', {}, 'I am allowed to scan this link.'))), err,
    h('div', { class: 'note' }, 'A scan takes about 30–60 seconds. Files the page offers are downloaded into quarantine and inspected, never opened or installed. Addresses on private networks are always blocked.'),
    h('h2', {}, 'What the bait is'),
    table(['Bait', 'Why'], [['Fake password, typed into the login form', 'A fake login page must send it somewhere. We see where.'], ['Fake card number', 'Card-skimming scripts copy it to a third party.'], ['Secret token planted in the page', 'Normal pages never send it anywhere. Stealers do.'], ['Fake crypto wallet in the clipboard', 'Clipboard hijackers read and swap it.'], ['Fake name/phone/address in HIDDEN fields', 'Catches pages that quietly harvest autofill data.'], ['Fake GPS location', 'Shows who receives your location.']]),
    recent.length ? h('div', {}, h('h2', {}, 'Recent scans'), table(['Link', 'Verdict'], recent.map(r => [h('a', { href: '#/run/' + r.id }, r.title.slice(0, 70)), r.decision || r.status]))) : null, legend());
}

// ---------- ATTACK LAB ----------
async function lab() {
  const info = await api('/api/info'); const log = h('div'); 
  const drawLog = async () => { const rec = await api('/lab/received'); log.replaceChildren(rec.length ? table(['Time', 'Received by the fake attacker', 'Data'], rec.slice().reverse().slice(0, 12).map(x => [new Date(x.t).toLocaleTimeString(), x.kind, mono(x.body.slice(0, 120))])) : h('p', { class: 'dim' }, 'Nothing received yet.')); };
  const err = h('div', { class: 'err' });
  show(h('h1', {}, 'Attack lab (safe tests)'),
    h('p', { class: 'lead' }, 'These are FAKE scam pages built into the tool. They copy real attack techniques but are harmless: the "attacker" is just this computer. Scan each one to see the Link Gate catch it. The two controls at the bottom are honest pages and must NOT be blocked.'),
    info.scenarios.map(s => h('div', { class: 'scen' }, h('div', {}, h('b', {}, s.name), h('div', { class: 'dim small' }, s.what), h('div', { class: 'exp' }, 'Expected verdict: ', s.expect)),
      h('button', { class: 'ghost', onclick: async (e) => { e.target.disabled = true; try { const r = await post('/api/scan', { url: s.url, authorized: true, cloak: s.id === 'cloak' }); location.hash = '#/run/' + r.id; } catch (x) { err.textContent = x.message; e.target.disabled = false; } } }, 'Scan this'))),
    err, h('h2', {}, 'What the fake attacker server really received (ground truth)'), h('p', { class: 'small dim' }, 'This is the other side of the story. If the scanner says data was stolen, it should appear here.'),
    h('div', { class: 'actions' }, h('button', { class: 'ghost', onclick: drawLog }, 'Refresh'), h('button', { class: 'ghost', onclick: async () => { await post('/lab/received/clear', {}); drawLog(); } }, 'Clear')), log);
  drawLog();
}

// ---------- RESULT ----------
const sevOrder = { block: 0, warn: 1, info: 2 };
function findingEl(f) {
  return h('div', { class: 'finding' }, h('div', { class: 't' }, h('span', { class: 'sev ' + f.severity }, f.severity.toUpperCase()), badge(f.level), ' ', f.title),
    h('div', { class: 'd' }, f.detail), (f.evidence || []).slice(0, 4).map(e => h('div', { class: 'e' }, `evidence · ${e.kind}${e.t != null ? ' @' + e.t + 'ms' : ''}: ${e.ref || ''}${e.detail ? ' — ' + e.detail : ''}`)), f.rule ? h('div', { class: 'hash' }, f.rule + (f.profile ? ' · ' + f.profile : '')) : null);
}
function profileView(p) {
  const tls = p.tls ? `${p.tls.issuer} · ${p.tls.protocol} · certificate ${p.tls.ageDays} days old` : (p.finalUrl || '').startsWith('http:') ? 'NOT encrypted (http://)' : '—';
  return h('div', {}, h('dl', { class: 'kv' },
    h('dt', {}, 'Loaded'), h('dd', {}, p.loaded ? `Yes (HTTP ${p.status || '?'}), ${(p.durationMs / 1000).toFixed(0)}s` : 'No'), h('dt', {}, 'Page title'), h('dd', {}, p.title || '—'), h('dt', {}, 'Ended on'), h('dd', {}, p.finalUrl || '—'),
    h('dt', {}, 'Redirects'), h('dd', {}, p.redirects?.length > 1 ? p.redirects.join('  →  ') : 'none'), h('dt', {}, 'Encryption'), h('dd', {}, tls), h('dt', {}, 'Requests'), h('dd', {}, `${p.requestCount} total`),
    h('dt', {}, 'Forms'), h('dd', {}, p.forms?.length ? p.forms.map(f => (f.hasPassword ? 'login form' : 'form') + ' → ' + f.action).join(' · ') : 'none')),
    p.errors?.length ? h('div', { class: 'err small' }, p.errors.join(' | ')) : null,
    p.downloads?.length ? h('div', {}, h('h3', {}, 'Files the page handed us (quarantined, never opened)'), p.downloads.map(d => h('div', { class: 'finding' }, h('div', { class: 't' }, d.name, ' ', h('span', { class: 'dim small' }, `${d.size || '?'} bytes · ${d.type || ''}`)), h('div', { class: 'hash' }, 'sha256 ' + d.sha256), h('div', { class: 'd' }, 'How: ' + d.via + (d.auto ? ' (started automatically)' : '')),
      d.apk ? h('div', { class: 'small' }, `Android app "${d.apk.label || d.apk.package}" · ${d.apk.permissions.length} permissions: `, d.apk.permissions.slice(0, 14).map(x => h('span', { class: 'pill ' + (x.risk === 'high' ? 'hi' : x.risk === 'medium' ? 'md' : '') }, x.text || x.name))) : null))) : null,
    h('h3', {}, 'Other websites contacted'), p.thirdPartyHosts.length ? table(['Server', 'Kind', 'Requests'], p.thirdPartyHosts.map(x => [x.host, x.tracker || 'unknown', String(x.requests)])) : h('p', { class: 'dim' }, 'None.'),
    p.screenshot ? h('div', { class: 'shots' }, h('img', { src: '/shots/' + p.screenshot, alt: 'screenshot' })) : null);
}
function runTabs(r) {
  const body = h('div'), bar = h('div', { class: 'tabs' }); let cur = 0; const ps = r.report.profiles;
  const draw = () => { [...bar.children].forEach((b, i) => b.classList.toggle('on', i === cur)); body.replaceChildren(profileView(ps[cur])); };
  ps.forEach((p, i) => bar.append(h('button', { onclick: () => { cur = i; draw(); } }, p.label))); draw(); return h('div', {}, bar, body);
}
async function runPage(id) {
  const r = await api('/api/runs/' + id);
  if (r.kind === 'apk') return apkReport(r);
  if (r.kind === 'file') return fileReport(r);
  if (r.status === 'running') { show(h('h1', {}, 'Scanning…'), h('p', { class: 'dim mono' }, r.url), h('p', {}, r.step || 'Starting'), h('div', { class: 'bar' }, h('i', { style: 'width:60%;animation:none' })), h('p', { class: 'small dim' }, 'A disposable browser is visiting the link, planting bait and watching. About 30–60 seconds.')); timer = setTimeout(route, 1800); return; }
  if (r.status === 'failed') { show(h('h1', {}, 'Scan failed'), h('p', { class: 'dim mono' }, r.url), h('div', { class: 'err' }, r.error), h('a', { href: '#/' }, 'Back')); return; }
  const R = r.report, V = R.verdict, info = await api('/api/info'); const sc = info.scenarios.find(s => r.url.startsWith(s.url));
  const verifyOut = h('span', { class: 'small' });
  const findings = R.findings.slice().sort((a, b) => sevOrder[a.severity] - sevOrder[b.severity]);
  const main = findings.filter(f => f.severity !== 'info'), infos = findings.filter(f => f.severity === 'info');
  show(
    h('h1', {}, 'Link report'), h('p', { class: 'dim mono' }, r.url), h('p', { class: 'small dim' }, `Report ${R.id} · ${new Date(R.created).toLocaleString()} · ${R.tool.name}`),
    h('div', { class: 'actions' }, h('a', { class: 'btn', href: `/api/reports/${r.id}/download` }, 'Download JSON'), h('button', { class: 'ghost', onclick: () => window.print() }, 'Print / save as PDF'),
      h('button', { class: 'ghost', onclick: async () => { const v = await api(`/api/reports/${r.id}/verify`); verifyOut.replaceChildren(h('span', { class: v.signatureValid && v.hashMatches && v.timelineChain ? 'check-ok' : 'check-bad' }, v.signatureValid && v.hashMatches && v.timelineChain ? '✓ signature, content hash and timeline chain all verify' : '✗ verification FAILED')); } }, 'Verify integrity'), verifyOut,
      h('button', { class: 'danger', onclick: async () => { await api('/api/runs/' + r.id, { method: 'DELETE' }); location.hash = '#/history'; } }, 'Delete')),
    h('div', { class: 'banner ' + V.decision }, h('div', { class: 'word' }, V.decision), h('div', { class: 'why' }, V.reason), h('ul', {}, V.advice.map(a => h('li', {}, a))),
      h('div', { class: 'small dim', style: 'margin-top:8px' }, `${V.counts.block} blocking · ${V.counts.warn} warning · ${V.counts.info} notes. ${V.policy}`)),
    sc ? h('div', { class: 'note' }, 'Attack-lab check: expected ', h('b', {}, sc.expect), ', got ', h('b', {}, V.decision), sc.expect.split(' or ').includes(V.decision) || (sc.expect === 'WARN' && V.decision === 'BLOCK') ? h('span', { class: 'check-ok' }, '  ✓') : h('span', { class: 'check-bad' }, '  ✗')) : null,
    h('h2', {}, 'Why this verdict'), main.length ? main.map(findingEl) : h('p', { class: 'dim' }, 'No blocking or warning findings.'),
    infos.length ? h('details', {}, h('summary', {}, `${infos.length} more notes`), infos.map(findingEl)) : null,
    h('h2', {}, 'Bait test: what we planted and what happened'),
    h('p', { class: 'small dim' }, 'Each row is one kind of bait. A row says "not seen" only about what the browser could see. Rows marked NOT VERIFIED were not tested at all, so a clean verdict never hides what was skipped.'),
    table(['Bait', 'Visit as', 'Where it was placed', 'Result'], R.bait.results.map(b => [b.label, b.profileLabel, b.placed.join('; ') || b.how, h('span', {}, badge(b.level), ' ', b.result)]), i => R.bait.results[i].leaked ? 'leak' : R.bait.results[i].level === 'not_verified' ? 'ok' : ''),
    h('details', {}, h('summary', {}, 'The fake data used in this scan (unique per scan)'), table(['Bait', 'Value'], R.bait.items.map(b => [b.label, mono(b.value)]))),
    h('h2', {}, 'What the browser saw'), runTabs(r),
    h('h2', {}, 'Link anatomy'), h('dl', { class: 'kv' }, h('dt', {}, 'Server'), h('dd', {}, R.target.link.host), h('dt', {}, 'Registered domain'), h('dd', {}, R.target.link.registrable), h('dt', {}, 'DNS'), h('dd', {}, R.target.dns.error ? 'failed: ' + R.target.dns.error : R.target.dns.addresses.join(', '))),
    h('h2', {}, 'Methods used'), table(['#', 'Method', 'Status', 'Detail'], R.methods.map(m => [m.id, m.name, m.status, m.detail]), null, true),
    h('h2', {}, 'Timeline (hash-chained)'), h('p', { class: 'small dim' }, `Each entry includes the fingerprint of the one before it. Head: ${R.timeline.head.slice(0, 16)}…`),
    h('details', {}, h('summary', {}, `${R.timeline.entries.length} entries`), table(['#', 'Visit', 'ms', 'Type', 'What', 'Detail', 'Hash'], R.timeline.entries.map(e => [String(e.seq), e.profile, String(e.t), e.type, e.summary, e.detail || '', h('span', { class: 'hash' }, e.hash.slice(0, 10))]), i => R.timeline.entries[i].detail?.startsWith('BAIT') ? 'leak' : '', true)),
    h('h2', {}, 'Evidence and integrity'), table(['Evidence', 'Kind', 'SHA-256'], R.evidence.map(e => [e.url ? h('a', { href: e.url, target: '_blank' }, e.name) : e.name, e.kind, mono(e.sha256 || '')])),
    h('dl', { class: 'kv', style: 'margin-top:12px' }, h('dt', {}, 'Report SHA-256'), h('dd', {}, mono(R.integrity.reportSha256)), h('dt', {}, 'Signature'), h('dd', {}, mono(R.integrity.signature.slice(0, 44) + '…')), h('dt', {}, 'Signing key'), h('dd', {}, mono(R.integrity.keyFingerprint)), h('dt', {}, 'Meaning'), h('dd', {}, R.integrity.note)),
    h('h2', {}, 'Limitations of this scan'), h('ul', { class: 'dim' }, R.limitations.map(l => h('li', {}, l))), legend());
}

// ---------- APK FILE CHECK (static) ----------
function apkLab() {
  const err = h('div', { class: 'err' }), auth = h('input', { type: 'checkbox' }), file = h('input', { type: 'file', accept: '.apk', style: 'display:none' }); const drop = h('div', { class: 'drop' }, 'Drop an .apk file here, or click to choose one');
  const send = async f => { err.textContent = ''; if (!f) return; if (!auth.checked) { err.textContent = 'Please tick the box first.'; return; } drop.textContent = 'Reading ' + f.name + ' …'; const fd = new FormData(); fd.append('authorized', 'true'); fd.append('apk', f); try { const r = await api('/api/apk/analyze', { method: 'POST', body: fd }); location.hash = '#/run/' + r.id; } catch (e) { err.textContent = e.message; drop.textContent = 'Drop an .apk file here, or click to choose one'; } };
  drop.onclick = () => file.click(); file.onchange = () => send(file.files[0]); drop.ondragover = e => { e.preventDefault(); drop.classList.add('over'); }; drop.ondragleave = () => drop.classList.remove('over'); drop.ondrop = e => { e.preventDefault(); drop.classList.remove('over'); send(e.dataTransfer.files[0]); };
  show(h('h1', {}, 'Check an APK file'), h('p', { class: 'lead' }, 'Read an Android app file you already have. It is only read (permissions, signer, built-in SDKs). It is never installed or run. Files that a scanned link offers are checked the same way automatically.'),
    h('label', { class: 'check' }, auth, h('span', {}, 'I am allowed to analyse this app.')), drop, file, err, h('div', { class: 'note' }, 'Running an app in a virtual phone with bait is the next step. It will come with the Android version of this tool.'), legend());
}
function apkReport(r) {
  const a = r.result, m = a.meta;
  show(h('h1', {}, m.label || m.package), h('p', { class: 'dim mono' }, `${m.package} · v${m.versionName || '?'} · SHA-256 ${a.file.sha256}`),
    h('h3', {}, 'Findings'), h('ul', { class: 'verdict' }, [...a.observed.map(t => h('li', {}, badge('observed'), ' ', t)), ...a.inferred.map(t => h('li', {}, badge('inferred'), ' ', t)), ...a.notVerified.map(t => h('li', {}, badge('not_verified'), ' ', t))]),
    h('h3', {}, `Permissions asked for (${a.permissions.length})`), h('div', {}, a.permissions.map(p => h('span', { class: 'pill ' + (p.risk === 'high' ? 'hi' : p.risk === 'medium' ? 'md' : ''), title: p.name }, p.text || p.short))),
    a.sdks.length ? h('div', {}, h('h3', {}, 'Known third-party code inside'), table(['Name', 'Type'], a.sdks.map(s => [s.name, s.category]))) : null, h('div', { class: 'note' }, a.limits.join(' ')),
    h('p', {}, h('button', { class: 'danger', onclick: async () => { await api('/api/runs/' + r.id, { method: 'DELETE' }); location.hash = '#/history'; } }, 'Delete')), legend());
}

// ---------- FILE CHECK (pictures, audio, video, documents, archives) ----------
function filesLab() {
  const err = h('div', { class: 'err' }), file = h('input', { type: 'file', style: 'display:none', multiple: true });
  const drop = h('div', { class: 'drop' }, 'Drop files here, or click to choose. Pictures, audio, video, PDFs, archives, apps…');
  const send = async list => {
    err.textContent = ''; if (!list.length) return; let last = null;
    for (const f of list) {
      drop.textContent = 'Checking ' + f.name + ' …'; const fd = new FormData(); fd.append('file', f, f.name); fd.append('name', f.name); fd.append('mime', f.type || '');
      try { const r = await fetch('/api/file/check', { method: 'POST', body: fd }); const j = await r.json(); if (!r.ok) throw new Error(j.error || r.statusText); last = j.id; } catch (e) { err.textContent = f.name + ': ' + e.message; }
    }
    if (last) location.hash = '#/run/' + last; else drop.textContent = 'Drop files here, or click to choose.';
  };
  drop.onclick = () => file.click(); file.onchange = () => send([...file.files]); drop.ondragover = e => { e.preventDefault(); drop.classList.add('over'); }; drop.ondragleave = () => drop.classList.remove('over');
  drop.ondrop = e => { e.preventDefault(); drop.classList.remove('over'); send([...e.dataTransfer.files]); };
  show(h('h1', {}, 'Check a downloaded file'),
    h('p', { class: 'lead' }, 'Pictures, audio, video, documents, archives and apps. The file is only READ, never opened, played or run. We check what it really is, whether it hides code, whether it is broken, and what private data it carries (like GPS in a photo).'),
    drop, file, err, h('div', { class: 'note' }, 'This is not a virus scanner. There is no signature database. It catches disguised programs, hidden code, broken or cut-off files and risky documents.'));
}
function fileReport(r) {
  const R = r.report, V = R.verdict, F = R.file; const verifyOut = h('span', { class: 'small' });
  const findings = R.findings.slice().sort((a, b) => sevOrder[a.severity] - sevOrder[b.severity]);
  const main = findings.filter(f => f.severity !== 'info'), infos = findings.filter(f => f.severity === 'info');
  const m = F.meta || {}; const facts = [['Name', F.name], ['Size', F.size.toLocaleString() + ' bytes'], ['Really is', F.detected.label], ['Name claims', F.claimed.kind ? `${F.claimed.kind} (.${F.claimed.ext || '?'})` : 'unknown'], ['SHA-256', mono(F.sha256)]];
  if (m.width) facts.push(['Picture size', `${m.width}×${m.height} pixels`]); if (m.durationSec != null) facts.push(['Length', m.durationSec + ' seconds']); if (m.tracks) facts.push(['Contains', m.tracks]); if (m.camera) facts.push(['Camera', m.camera]);
  if (m.gps) facts.push(['Photo location', m.gps === true ? 'present' : `${m.gps.lat}, ${m.gps.lon}`]); if (m.zipKind) facts.push(['Archive kind', `${m.zipKind}, ${m.entries} entries`]);
  if (R.url) facts.push(['Downloaded from', R.finalUrl || R.url]);
  show(h('h1', {}, 'File report'), h('p', { class: 'dim mono' }, F.name), h('p', { class: 'small dim' }, `Report ${R.id} · ${new Date(R.created).toLocaleString()} · checked ${R.source === 'url' ? 'after fetching the link' : 'from the file you gave'}`),
    h('div', { class: 'actions' }, h('a', { class: 'btn', href: `/api/reports/${r.id}/download` }, 'Download JSON'), h('button', { class: 'ghost', onclick: () => window.print() }, 'Print / save as PDF'),
      h('button', { class: 'ghost', onclick: async () => { const v = await api(`/api/reports/${r.id}/verify`); verifyOut.replaceChildren(h('span', { class: v.signatureValid && v.hashMatches ? 'ok' : 'err' }, v.signatureValid && v.hashMatches ? 'Signature valid, report unchanged' : 'Report was changed or the signature is wrong')); } }, 'Verify signature'), verifyOut,
      h('button', { class: 'danger', onclick: async () => { await api('/api/runs/' + r.id, { method: 'DELETE' }); location.hash = '#/history'; } }, 'Delete')),
    h('div', { class: 'banner ' + V.decision }, h('div', { class: 'word' }, V.decision), h('div', { class: 'why' }, V.reason), h('ul', {}, V.advice.map(a => h('li', {}, a))), h('div', { class: 'small dim', style: 'margin-top:8px' }, `${V.counts.block} blocking · ${V.counts.warn} warning · ${V.counts.info} notes. ${V.policy}`)),
    h('h2', {}, 'The file'), h('dl', { class: 'kv' }, facts.flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)])),
    R.qr ? h('div', { class: 'card' }, h('h3', {}, 'QR code found in this picture'), h('p', { class: 'mono small', style: 'word-break:break-all' }, R.qr.text), R.qr.url ? h('button', { onclick: async (e) => { e.target.disabled = true; e.target.textContent = 'Opening the safe room…'; try { const r = await post('/api/scan', { url: R.qr.url, authorized: true, cloak: true }); location.hash = '#/run/' + r.id; } catch (er) { e.target.textContent = er.message; } } }, 'Check this link in the safe room') : h('p', { class: 'small dim' }, 'This code is not a web link.')) : null,
    h('h2', {}, 'Why this verdict'), main.length ? main.map(findingEl) : h('p', { class: 'dim' }, 'No blocking or warning findings.'),
    infos.length ? h('details', { open: true }, h('summary', {}, `${infos.length} notes`), infos.map(findingEl)) : null,
    R.apk ? h('div', {}, h('h3', {}, 'Android app details'), h('p', { class: 'small' }, `${R.apk.label || R.apk.package} · ${R.apk.permissions.length} permissions`)) : null,
    h('h2', {}, 'Limitations'), h('ul', { class: 'dim' }, R.limitations.map(l => h('li', {}, l))), legend());
}

// ---------- BROWSER EXTENSION ----------
async function extPage() {
  const p = await api('/api/extension/pair'); const copy = (t, b) => { navigator.clipboard?.writeText(t); b.textContent = 'Copied'; setTimeout(() => b.textContent = 'Copy', 1500); };
  const b1 = h('button', { class: 'ghost' }, 'Copy'), b2 = h('button', { class: 'ghost' }, 'Copy'); b1.onclick = () => copy(p.server, b1); b2.onclick = () => copy(p.token, b2);
  show(h('h1', {}, 'Browser extension'), h('p', { class: 'lead' }, 'The extension is limited to links and downloaded files. It checks links in the safe room before you open them, and checks files you download (pictures, audio, video, documents, archives, apps).'),
    h('h2', {}, '1. Install it'), h('ol', { class: 'steps' }, h('li', {}, h('b', {}, 'Chrome, Edge, Brave:'), ' open ', mono('chrome://extensions'), ', turn on Developer mode, click "Load unpacked", choose this folder:'), h('li', {}, mono(p.extensionPath)),
      h('li', {}, h('b', {}, 'Firefox:'), ' open ', mono('about:debugging#/runtime/this-firefox'), ', click "Load Temporary Add-on", choose the file ', mono('manifest.json'), ' in that folder.')),
    h('h2', {}, '2. Pair it'), h('p', { class: 'small dim' }, 'Open the extension\'s settings and paste these two values. The code lets only your extension talk to this app. Keep it private.'),
    h('dl', { class: 'kv' }, h('dt', {}, 'Server'), h('dd', {}, mono(p.server), ' ', b1), h('dt', {}, 'Pairing code'), h('dd', {}, mono(p.token), ' ', b2)),
    h('h2', {}, 'What it does'), h('ul', {}, h('li', {}, h('b', {}, 'Right-click a link'), ' → "Check link with Decoy". The safe room opens it with bait and tells you the verdict.'), h('li', {}, h('b', {}, 'Right-click a picture, audio or video'), ' → check the file.'),
      h('li', {}, h('b', {}, 'Downloads:'), ' each finished download is checked and you get a notification. Dangerous ones can be deleted from the extension popup.'), h('li', {}, h('b', {}, 'Gate mode (optional):'), ' links to other websites open a Decoy check page first. BLOCK stops you, ALLOW lets you through.'), h('li', {}, h('b', {}, 'Drop a file'), ' on the popup to check any file on your computer.')),
    h('div', { class: 'note' }, 'The extension only talks to this computer. Nothing is sent to any other server. Firefox for Android supports extensions but not the right-click menu; use the popup there.'));
}

// ---------- HISTORY / HOW ----------
async function history() {
  const list = await api('/api/runs').then(l => l.filter(r => r.kind !== 'apk-dynamic'));
  show(h('h1', {}, 'Reports'), list.length ? table(['When', 'Type', 'Target', 'Verdict'], list.map(r => [new Date(r.created).toLocaleString(), r.kind === 'scan' ? 'Link scan' : r.kind === 'file' ? 'File check' : 'APK file', h('a', { href: '#/run/' + r.id }, r.title.slice(0, 80)), r.decision || r.status])) : h('p', { class: 'dim' }, 'Nothing yet. Try the attack lab.'));
}
function how() {
  show(h('h1', {}, 'How the Link Gate works'),
    h('ol', { class: 'steps' }, h('li', {}, h('b', {}, 'Read the link.'), ' Look-alike brands, tricks like "paypal.com@evil.site", look-alike letters. No visit yet.'),
      h('li', {}, h('b', {}, 'Open it in a disposable browser.'), ' Fresh profile, no logins, private network addresses blocked. It pretends to be an Android phone (and optionally a desktop).'),
      h('li', {}, h('b', {}, 'Plant bait.'), ' Unique fake password, card, token, wallet address, contact details and location. Every scan uses new random values, so a match can only come from our bait.'),
      h('li', {}, h('b', {}, 'Act like a user.'), ' Type the bait into forms (even invisible ones), submit one login form, let the page run.'),
      h('li', {}, h('b', {}, 'Search everything that left the browser.'), ' Requests, WebSocket messages, beacons. The bait is searched for as plain text, URL-encoded, base64, hex and hashed forms.'),
      h('li', {}, h('b', {}, 'Quarantine downloads.'), ' Files are hashed and inspected, never opened. APKs: permissions, signer, built-in SDKs.'),
      h('li', {}, h('b', {}, 'Decide with plain rules.'), ' BLOCK only for OBSERVED theft of bait or a known test signature. WARN for suspicious signs. ALLOW means "nothing bad observed", never "safe".'),
      h('li', {}, h('b', {}, 'Sign the report.'), ' Findings link to evidence. The timeline is hash-chained and the report is signed so changes can be detected.')),
    h('h2', {}, 'What this tool does NOT do'), h('ul', { class: 'dim' }, h('li', {}, 'It does not give a "risk score" and never calls a site "malicious" without observed evidence.'), h('li', {}, 'It cannot see what a server does after it receives data.'), h('li', {}, 'Clever scams can detect scanners or wait. A clean result is not a guarantee.'), h('li', {}, 'This is the browser-side prototype. The Android app (system-wide install check with a virtual phone) is the next step.')), legend());
}

async function scamsPage() {
  const d = await api('/api/scams');
  const copy = async (id, b) => { const t = await fetch('/api/scams/' + id + '/abuse-report').then(r => r.text()); try { await navigator.clipboard.writeText(t); b.textContent = 'Copied'; } catch { b.textContent = 'Copy failed'; } setTimeout(() => b.textContent = 'Copy report text', 1800); };
  show(h('h1', {}, 'Scam registry'), h('p', { class: 'lead' }, 'Every link or file Decoy caught (BLOCK or WARN), the trick it used, and a ready-to-send report for the web host, domain registrar or app store.'),
    h('div', { class: 'actions' }, h('a', { class: 'btn', href: '/api/scams/export.csv' }, 'Download CSV'), h('span', { class: 'dim small' }, `${d.total} caught so far`)),
    d.techniques.length ? h('div', {}, h('h2', {}, 'Scam tricks seen'), table(['Trick', 'Times'], d.techniques.map(t => [t.technique, String(t.count)]))) : null,
    h('h2', {}, 'Caught links and files'),
    d.items.length ? table(['When', 'Verdict', 'Target', 'Tricks', ''], d.items.map(s => [new Date(s.created).toLocaleString(), s.decision, h('a', { href: '#/run/' + s.id }, s.target.slice(0, 70)), s.techniques.join(', ') || s.reason, (() => { const b = h('button', { class: 'ghost' }, 'Copy report text'); b.onclick = () => copy(s.id, b); return b; })()])) : h('p', { class: 'dim' }, 'Nothing caught yet. Scan a link from the Attack lab to fill this in.'));
}
async function supabasePage() {
  const o = await api('/api/cloud/overview');
  if (!o.enabled) { show(h('h1', {}, 'Supabase'), h('p', { class: 'lead' }, 'Cloud saving is off. Put SUPABASE_URL and SUPABASE_SERVICE_KEY in app/.env and restart the app.')); return; }
  const out1 = h('div', { class: 'note' }), out2 = h('div', { class: 'note' }), evBox = h('div', {}, 'Loading…'), liveStatus = h('p', { class: 'dim' }, 'Connecting…'), liveList = h('div', {});
  const b1 = h('button', {}, 'Try to save a BLOCK with no proof'), b2 = h('button', { class: 'ghost' }, 'Read the data with only the public key');
  b1.onclick = async () => { b1.disabled = true; out1.textContent = 'Asking the database…'; try { const r = await post('/api/cloud/try-unproven-block', {}); out1.replaceChildren(r.error ? h('span', { class: 'err' }, r.error) : r.refused ? h('div', {}, h('b', { class: 'ok' }, 'REFUSED by the database. '), `Rule: ${r.constraint || r.code}. A BLOCK must rest on something we observed. Nothing was written.`) : h('span', { class: 'err' }, r.note)); } catch (e) { out1.textContent = e.message; } b1.disabled = false; };
  b2.onclick = async () => { b2.disabled = true; out2.textContent = 'Asking with the public key…'; try { const r = await api('/api/cloud/anon-check'); out2.replaceChildren(h('div', {}, h('b', { class: r.scansVisibleToAnon === 0 ? 'ok' : 'err' }, `Public key sees ${r.scansVisibleToAnon} of ${r.scansInDatabase} saved scans. `), 'Row-level security hides every row from anyone who is not the signed-in owner.')); } catch (e) { out2.textContent = e.message; } b2.disabled = false; };
  show(h('h1', {}, 'Supabase: live proof'), h('p', { class: 'lead' }, `Real data from the project ${o.project}. Every finished check is saved with its signed report.`),
    h('div', { class: 'cards' }, h('div', { class: 'card' }, h('div', { class: 'word' }, String(o.scans)), 'signed reports saved'), h('div', { class: 'card' }, h('div', { class: 'word' }, String(o.findings)), 'findings stored'), h('div', { class: 'card' }, h('div', { class: 'word' }, String(o.blocks)), 'BLOCK findings (each with observed proof)')),
    h('h2', {}, '1. Postgres: the latest saved reports'),
    o.latest.length ? table(['When', 'Type', 'Target', 'Verdict', 'Report hash'], o.latest.map(r => [new Date(r.created_at).toLocaleString(), r.kind, String(r.target).slice(0, 60), r.decision, h('span', { class: 'mono small' }, String(r.report_sha256).slice(0, 14) + '…')])) : h('p', { class: 'dim' }, 'Nothing saved yet. Run a scan.'),
    h('h2', {}, '2. The database enforces "no proof, no BLOCK"'), h('p', { class: 'small dim' }, 'A CHECK rule in Postgres: severity <> \'block\' OR level = \'observed\'.'), h('div', { class: 'actions' }, b1), out1,
    h('h2', {}, '3. Row-level security'), h('div', { class: 'actions' }, b2), out2,
    h('h2', {}, '4. Storage: the evidence locker'), h('p', { class: 'small dim' }, 'Each saved scan also puts its signed report and screenshot in a private bucket. Nobody can open them without a link we sign for 5 minutes.'), evBox,
    h('h2', {}, '5. Realtime: live feed'), h('p', { class: 'small dim' }, 'This page listens on a Supabase Realtime channel. When any scan finishes, the app broadcasts only the verdict (never the link) and this list updates by itself.'), liveStatus, liveList);
  loadEvidence(evBox); startLive(liveStatus, liveList);
}
async function loadEvidence(box) {
  try {
    const e = await api('/api/cloud/evidence'); if (!e.enabled) { box.textContent = 'Cloud saving is off.'; return; }
    if (!e.latest.length) { box.textContent = 'No evidence uploaded yet. Run a scan.'; return; }
    box.replaceChildren(...e.latest.map(r => h('div', { class: 'note' }, h('b', {}, 'Scan ' + r.run), h('div', {}, ...r.files.flatMap(f => { const a = h('a', { href: '#' }, `${f.name} (${f.bytes ? Math.round(f.bytes / 1024) + ' KB' : ''})`); a.onclick = async ev => { ev.preventDefault(); try { const l = await api('/api/cloud/evidence-link?path=' + encodeURIComponent(`scans/${r.run}/${f.name}`)); a.textContent = `Opened with a signed link (expires in ${l.expiresIn / 60} min). Direct public access gives HTTP ${l.publicStatus}.`; window.open(l.url, '_blank'); } catch (x) { a.textContent = x.message; } }; return [a, ' · ']; })))));
  } catch (x) { box.textContent = x.message; }
}
let liveWs = null;
async function startLive(status, list) {
  try { liveWs && liveWs.close(); } catch {}
  const c = await api('/api/cloud/public'); if (!c.url) { status.textContent = 'Realtime needs SUPABASE_ANON_KEY in app/.env.'; return; }
  const ws = liveWs = new WebSocket(c.url.replace('https', 'wss') + '/realtime/v1/websocket?apikey=' + c.anon + '&vsn=1.0.0');
  let beat;
  ws.onopen = () => { ws.send(JSON.stringify({ topic: 'realtime:decoy-feed', event: 'phx_join', payload: { config: { broadcast: { self: false }, presence: { key: '' }, private: false } }, ref: '1', join_ref: '1' })); beat = setInterval(() => ws.readyState === 1 && ws.send(JSON.stringify({ topic: 'phoenix', event: 'heartbeat', payload: {}, ref: String(Date.now()) })), 25000); };
  ws.onmessage = m => {
    const j = JSON.parse(m.data);
    if (j.event === 'phx_reply' && j.topic === 'realtime:decoy-feed') status.replaceChildren(h('b', { class: j.payload.status === 'ok' ? 'ok' : 'err' }, j.payload.status === 'ok' ? 'Connected. Waiting for scans…' : 'Could not join the channel.'));
    if (j.event === 'broadcast' && j.payload?.event === 'scan-finished') { const p = j.payload.payload; list.prepend(h('div', { class: 'note' }, h('b', {}, p.decision), ` · ${p.kind} · ${p.findings} findings · ${new Date(p.at).toLocaleTimeString()}`)); }
  };
  ws.onclose = () => { clearInterval(beat); if (location.hash === '#/supabase' && liveWs === ws) status.textContent = 'Disconnected.'; };
}
async function route() {
  clearTimeout(timer); if (liveWs && location.hash !== '#/supabase') { try { liveWs.close(); } catch {} liveWs = null; } const [, name, arg] = (location.hash || '#/').split('/');
  document.querySelectorAll('nav a').forEach(a => a.classList.toggle('on', a.dataset.r === (name || 'home') || (name === 'run' && a.dataset.r === 'history')));
  try { if (!name) await home(); else if (name === 'lab') await lab(); else if (name === 'apk') apkLab(); else if (name === 'files') filesLab(); else if (name === 'extension') await extPage(); else if (name === 'scams') await scamsPage(); else if (name === 'supabase') await supabasePage(); else if (name === 'history') await history(); else if (name === 'how') how(); else if (name === 'run') await runPage(arg); else await home(); }
  catch (e) { show(h('div', { class: 'err' }, e.message)); }
  window.scrollTo(0, 0);
}
addEventListener('hashchange', route); route();
