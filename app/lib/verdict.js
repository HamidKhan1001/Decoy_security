// The verdict engine. PLAIN RULES, no scores, no AI guessing.
// BLOCK is only allowed when the evidence is OBSERVED (the code below enforces this).
import { registrable, IDP_DOMAINS, PAYMENT_DOMAINS, inList } from './domain.js';
import { classifyHost } from './trackers.js';
import { BRANDS } from './linkintel.js';

const CRYPTO_ADDR = /^(bc1[a-z0-9]{20,70}|[13][a-km-zA-HJ-NP-Z1-9]{25,40}|0x[a-fA-F0-9]{40}|T[a-zA-Z0-9]{33})$/;
const SCARE = /(your (computer|device|phone|system|browser) (is|has been|may be) (infected|compromised|hacked|at risk)|virus(es)? (detected|found)|call (now|us|support|toll)|microsoft (support|security)|do not (close|restart)|security alert|your (account|wallet) (is|has been) (suspended|locked|limited))/i;
const MINERS = /(coinhive|coin-hive|cryptoloot|jsecoin|webminepool|minero\.cc|authedmine|coinimp)/i;

const CMD_RE = /(powershell|pwsh|mshta|cmd(\.exe)?\s*\/[ck]|rundll32|regsvr32|certutil|bitsadmin|msiexec|wscript|cscript|curl[^|]*\|\s*(ba|z)?sh|wget[^|]*\|\s*(ba|z)?sh|\bbash\s+-c|osascript|base64\s+-d|\biex\b|Invoke-(Expression|WebRequest))/i;
export function evaluate({ link, dnsInfo, profiles, cloak }) {
  const F = []; let n = 0;
  const add = (f) => { if (f.severity === 'block' && f.level !== 'observed') throw new Error('Rule bug: BLOCK needs OBSERVED evidence'); F.push({ id: 'F' + (++n), ...f }); };
  const short = s => String(s || '').slice(0, 140);
  const loadedAny = profiles.some(p => p.loaded);

  // ---- link anatomy ----
  for (const s of link.signals) {
    const strong = ['LI-USERINFO', 'LI-IP-HOST', 'LI-PUNY', 'LI-LOOKALIKE'].includes(s.id);
    add({ rule: s.id, severity: strong ? 'warn' : 'info', level: s.level, title: s.title, detail: s.detail, evidence: [{ kind: 'link', ref: link.parts.host }] });
  }
  if (dnsInfo && dnsInfo.error) add({ rule: 'DNS-FAIL', severity: 'info', level: 'observed', title: 'The domain name could not be resolved', detail: `DNS error: ${dnsInfo.error}. The site may be offline or the name may not exist.`, evidence: [{ kind: 'dns', ref: dnsInfo.host }] });

  for (const p of profiles) {
    const who = p.label;
    const idLeaks = []; // bait seen in outgoing data
    for (const q of p.requests) {
      for (const h of q.bait || []) idLeaks.push({ key: h.key, enc: h.enc, host: q.host, reg: q.reg, same: !q.thirdParty, how: q.hasBody && q.method !== 'GET' ? 'request body' : 'web address', t: q.t, method: q.method, url: short(q.url), tracker: q.tracker, insecure: q.url.startsWith('http:') && !/^http:\/\/(localhost|127\.0\.0\.1)[:\/]/.test(q.url) });
    }
    for (const e of p.events) if ((e.kind === 'ws-send' || e.kind === 'beacon') && e.bait?.length) {
      let host = ''; try { host = new URL(e.detail).host; } catch {}
      for (const k of e.bait) idLeaks.push({ key: k, enc: 'plain text', host: host.split(':')[0], reg: registrable(host.split(':')[0]), same: p.partyDomains.includes(registrable(host.split(':')[0])), how: e.kind === 'ws-send' ? 'WebSocket message' : 'beacon', t: e.t, method: e.kind, url: short(e.detail), who: e.who });
    }
    p.leaks = idLeaks;
    const byKey = {};
    for (const l of idLeaks) if (!l.same) (byKey[l.key] = byKey[l.key] || []).push(l);
    const ev = ls => ls.slice(0, 4).map(l => ({ kind: 'request', ref: `${l.method || ''} ${l.url}`, t: l.t, profile: p.profile, detail: `${l.key} found as ${l.enc} in ${l.how}` }));
    const dests = ls => [...new Set(ls.map(l => l.reg))].join(', ');

    if (byKey.password) {
      const bad = byKey.password.filter(l => !inList(l.reg, IDP_DOMAINS));
      if (bad.length) add({ rule: 'BAIT-PASSWORD-EXFIL', severity: 'block', level: 'observed', profile: p.profile, title: 'Your typed password was sent to a DIFFERENT company', detail: `${who}: the fake password we typed was sent to ${dests(bad)}, not to the site you opened (${p.partyDomains.join(', ')}). This is how fake login pages steal passwords.`, evidence: ev(bad) });
      else add({ rule: 'BAIT-PASSWORD-IDP', severity: 'info', level: 'observed', profile: p.profile, title: 'Password went to a known sign-in provider', detail: `Sent to ${dests(byKey.password)}, a recognised identity provider. This is normal for "sign in with…" flows.`, evidence: ev(byKey.password) });
    }
    if (byKey.card) {
      const bad = byKey.card.filter(l => !inList(l.reg, PAYMENT_DOMAINS));
      if (bad.length) add({ rule: 'BAIT-CARD-EXFIL', severity: 'block', level: 'observed', profile: p.profile, title: 'The typed card number was sent to an unknown third party', detail: `${who}: the fake card number was sent to ${dests(bad)}, which is not a recognised payment company. This is how card-skimming scripts work.`, evidence: ev(bad) });
      else add({ rule: 'BAIT-CARD-PSP', severity: 'info', level: 'observed', profile: p.profile, title: 'Card number went to a known payment processor', detail: `Sent to ${dests(byKey.card)}. Normal for online payments.`, evidence: ev(byKey.card) });
    }
    if (byKey.storage) add({ rule: 'BAIT-STORAGE-EXFIL', severity: 'block', level: 'observed', profile: p.profile, title: 'A secret planted in the page storage was sent away', detail: `${who}: we planted a fake login token in the page's local storage. A script read it and sent it to ${dests(byKey.storage)}. Normal pages never do this.`, evidence: ev(byKey.storage) });
    if (byKey.wallet) add({ rule: 'BAIT-CLIPBOARD-EXFIL', severity: 'block', level: 'observed', profile: p.profile, title: 'The page read your clipboard and sent it away', detail: `${who}: we placed a fake crypto wallet address in the clipboard. The page read it and sent it to ${dests(byKey.wallet)}.`, evidence: ev(byKey.wallet) });
    const hiddenLeak = ['email', 'phone', 'name', 'address'].filter(k => byKey[k] && p.placed[k]?.hidden);
    if (hiddenLeak.length) add({ rule: 'BAIT-HIDDEN-HARVEST', severity: 'warn', level: 'observed', profile: p.profile, title: `Details put into INVISIBLE form fields were collected and sent (${hiddenLeak.join(', ')})`, detail: `${who}: the page has form fields you cannot see. When we filled them (as a browser's autofill would), the page sent the values to ${dests(hiddenLeak.flatMap(k => byKey[k]))}. This is the "hidden-field autofill" harvesting trick.`, evidence: ev(hiddenLeak.flatMap(k => byKey[k])) });
    const personal = ['email', 'phone', 'name', 'address'].filter(k => byKey[k] && !hiddenLeak.includes(k));
    if (personal.length) { const all = personal.flatMap(k => byKey[k]); const trk = all.filter(l => l.tracker); add({ rule: 'BAIT-PERSONAL-SHARED', severity: 'warn', level: 'observed', profile: p.profile, title: `Typed personal details (${personal.join(', ')}) were shared with another company`, detail: `${who}: sent to ${dests(all)}${trk.length ? ' (including known trackers)' : ''}. Sometimes legitimate (newsletter or CRM tools), but you should know.`, evidence: ev(all) }); }
    if (byKey.location) add({ rule: 'BAIT-LOCATION-SHARED', severity: 'warn', level: 'observed', profile: p.profile, title: 'The fake location was sent to another company', detail: `${who}: your location went to ${dests(byKey.location)}.`, evidence: ev(byKey.location) });
    const insecure = idLeaks.filter(l => l.insecure && ['password', 'card'].includes(l.key));
    if (insecure.length) add({ rule: 'BAIT-INSECURE-SEND', severity: 'warn', level: 'observed', profile: p.profile, title: 'A password/card number was sent WITHOUT encryption', detail: `${who}: sent over plain http:// where anyone on the network can read it.`, evidence: ev(insecure) });

    // clipboard overwrite
    for (const e of p.events.filter(x => x.kind === 'clipboard-write')) {
      if (CMD_RE.test(e.detail || '')) {
        if (p.humanCheck?.clicked) { add({ rule: 'CLICKFIX', severity: 'block', level: 'observed', profile: p.profile, title: 'The "verify you are human" box secretly copied a command to your clipboard', detail: `${who}: after we clicked "${p.humanCheck.label}", script from "${e.who || 'the page'}" put a computer command in the clipboard${p.pasteHint ? ' and the page tells you to paste it and run it' : ''}. This is the "ClickFix" trick: pasting it into Run or Terminal installs malware on your own computer. Command (shown, never run): ${short(e.detail)}`, evidence: [{ kind: 'browser-hook', ref: 'clipboard.writeText after click', t: e.t }] }); continue; }
        add({ rule: 'CLIP-COMMAND', severity: 'warn', level: 'observed', profile: p.profile, title: 'The page put a computer command in your clipboard', detail: `Script from "${e.who || 'the page'}" copied a command (${short(e.detail)}). Only paste commands you fully understand and trust.`, evidence: [{ kind: 'browser-hook', ref: 'clipboard.writeText', t: e.t }] }); continue;
      }
      if (CRYPTO_ADDR.test(e.detail) && e.detail !== p.baitWallet && (!e.act || p.events.some(r => r.kind === 'clipboard-read' && r.t <= e.t))) add({ rule: 'CLIP-HIJACK', severity: 'block', level: 'observed', profile: p.profile, title: 'The page silently replaced your clipboard with a wallet address', detail: `${who}: after reading the clipboard (or without any click), script from "${e.who || 'the page'}" wrote a different crypto address (${short(e.detail)}) into the clipboard. This is "clipboard hijacking": your payment goes to the attacker.`, evidence: [{ kind: 'browser-hook', ref: `clipboard.writeText by ${e.who}`, t: e.t, profile: p.profile }] });
      else if (!e.act && e.who) add({ rule: 'CLIP-WRITE', severity: 'info', level: 'observed', profile: p.profile, title: 'The page wrote to your clipboard without a click', detail: `Script from "${e.who}" wrote text to the clipboard.`, evidence: [{ kind: 'browser-hook', ref: 'clipboard.writeText', t: e.t }] });
    }
    const clipReads = p.events.filter(x => x.kind === 'clipboard-read' && !x.act);
    if (clipReads.length) add({ rule: 'CLIP-READ', severity: 'warn', level: 'observed', profile: p.profile, title: 'The page tried to read your clipboard without being asked', detail: `${who}: script from "${clipReads[0].who || 'the page'}" read the clipboard with no user action.`, evidence: [{ kind: 'browser-hook', ref: 'clipboard.read', t: clipReads[0].t }] });

    // downloads
    for (const d of p.downloads) {
      for (const fl of d.triage?.flags || []) {
        const sev = fl.severity === 'block' ? 'block' : fl.severity;
        add({ rule: fl.id, severity: sev, level: fl.level, profile: p.profile, title: `File "${d.name}": ${fl.title}`, detail: fl.detail, evidence: [{ kind: 'file', ref: `sha256 ${d.sha256}`, detail: d.via }] });
      }
      if (isExec(d.name, d.triage) && d.auto) add({ rule: 'DL-DRIVEBY', severity: 'warn', level: 'observed', profile: p.profile, title: 'A program started downloading by itself', detail: `${who}: "${d.name}" began downloading within seconds of opening the page, before any click. (Saved to quarantine, never opened.)`, evidence: [{ kind: 'download', ref: `${d.name} sha256 ${d.sha256}` }] });
      else if (isExec(d.name, d.triage)) add({ rule: 'DL-PROGRAM', severity: 'info', level: 'observed', profile: p.profile, title: `The page offers a program/app download: ${d.name}`, detail: 'Fetched into quarantine and inspected; not opened.', evidence: [{ kind: 'download', ref: `${d.name} sha256 ${d.sha256}` }] });
    }

    // scareware & pushy behaviour
    const ev2 = k => p.events.filter(e => e.kind === k);
    const sc = []; const dlg = (p.stats?.dialogs || 0) + 0;
    if (ev2('dialog').length >= 2) sc.push(`${ev2('dialog').length} pop-up dialogs`);
    if (ev2('fullscreen').length) sc.push('tried to take over the whole screen');
    if ((p.stats?.push || 0) >= 5) sc.push(`added ${p.stats.push} fake history entries (back-button trap)`);
    if (p.events.some(e => e.kind === 'listener' && e.detail === 'beforeunload')) sc.push('tries to stop you leaving the page');
    // A big company's own site talks about "support" and "security alerts" all the time. The words alone mean nothing there.
    let onOfficialSite = false; try { const reg = registrable(new URL(p.finalUrl).hostname); onOfficialSite = Object.values(BRANDS).some(d => d.includes(reg)); } catch {}
    if (!onOfficialSite && SCARE.test(p.text || '')) sc.push('text like "your device is infected / call support"');
    if (ev2('notifications').some(e => !e.act)) sc.push('asks to send notifications immediately');
    if (sc.length >= 2) add({ rule: 'SCAREWARE', severity: 'warn', level: 'inferred', profile: p.profile, title: 'Looks like a scare / tech-support scam page', detail: `${who}: ${sc.join('; ')}. A combination of these is typical of scam pages.`, evidence: ev2('dialog').concat(ev2('fullscreen')).slice(0, 3).map(e => ({ kind: 'browser-hook', ref: e.kind, t: e.t })).concat([{ kind: 'page-text', ref: short(p.text) }]) });
    else if (ev2('notifications').some(e => !e.act)) add({ rule: 'NOTIF-ONLOAD', severity: 'info', level: 'observed', profile: p.profile, title: 'The page asks to send notifications as soon as it opens', detail: 'Notification spam is a common abuse.', evidence: [{ kind: 'browser-hook', ref: 'Notification.requestPermission' }] });
    if (ev2('camera/microphone').some(e => !e.act)) add({ rule: 'CAM-ONLOAD', severity: 'warn', level: 'observed', profile: p.profile, title: 'The page asked for camera/microphone with no user action', detail: `${who}: requested by script from "${ev2('camera/microphone')[0].who || 'the page'}".`, evidence: [{ kind: 'browser-hook', ref: 'getUserMedia' }] });
    if (ev2('listener').filter(e => ['keydown', 'keypress', 'keyup'].includes(e.detail) && e.who && !p.partyDomains.includes(registrable(e.who.split(':')[0]))).length) add({ rule: 'KEY-LISTENER-3P', severity: 'info', level: 'observed', profile: p.profile, title: 'A script from another domain listens to every key you press', detail: `From: ${[...new Set(ev2('listener').filter(e => /^key/.test(e.detail)).map(e => e.who))].join(', ')}. Common in session-replay/analytics tools, and also how keyloggers work. Check whether typed text left the page (see bait results).`, evidence: [{ kind: 'browser-hook', ref: 'addEventListener(key*)' }] });
    if ((p.stats?.atob || 0) > 30 || (p.stats?.docwrite || 0) > 5) add({ rule: 'OBFUSCATION', severity: 'info', level: 'inferred', profile: p.profile, title: 'Heavy use of code-hiding techniques', detail: `${p.stats.atob || 0} base64 decodes, ${p.stats.docwrite || 0} document.write calls. Weak signal.`, evidence: [{ kind: 'browser-hook', ref: 'atob/document.write counters' }] });
    if (p.requests.some(q => MINERS.test(q.host))) add({ rule: 'MINER', severity: 'warn', level: 'inferred', profile: p.profile, title: 'Contacts a known browser-mining service', detail: 'Cryptocurrency mining scripts use your battery and processor.', evidence: [{ kind: 'request', ref: p.requests.find(q => MINERS.test(q.host)).host }] });
    if (p.hiddenIframes.length) add({ rule: 'HIDDEN-IFRAME', severity: 'info', level: 'observed', profile: p.profile, title: 'Invisible frames embedded in the page', detail: p.hiddenIframes.slice(0, 3).join(', '), evidence: [{ kind: 'dom', ref: 'iframe' }] });

    // password forms
    const pwForms = (p.forms || []).filter(f => f.hasPassword); const hasPw = pwForms.length || p.pwOutsideForm;
    if (hasPw && p.finalUrl?.startsWith('http:') && !/^http:\/\/(localhost|127\.0\.0\.1)[:\/]/.test(p.finalUrl)) add({ rule: 'PW-HTTP', severity: 'warn', level: 'observed', profile: p.profile, title: 'A password box on a page without encryption', detail: 'The page is http://, so a typed password is readable on the network.', evidence: [{ kind: 'page', ref: p.finalUrl }] });
    for (const f of pwForms) { try { const r = registrable(new URL(f.action).hostname); if (!p.partyDomains.includes(r) && !inList(r, IDP_DOMAINS)) add({ rule: 'FORM-XSITE', severity: 'warn', level: 'observed', profile: p.profile, title: 'The login form is set up to send data to another website', detail: `Form action points to ${r}, not ${p.partyDomains.join('/')}.`, evidence: [{ kind: 'dom', ref: `form action ${short(f.action)}` }] }); } catch {} }
    if (hasPw && p.tls && p.tls.ageDays != null && p.tls.ageDays < 14) add({ rule: 'CERT-NEW', severity: 'info', level: 'observed', profile: p.profile, title: `Brand-new security certificate (${p.tls.ageDays} days old) on a login page`, detail: 'Many phishing sites are freshly created. Many legitimate new sites are too, so this is a weak signal.', evidence: [{ kind: 'tls', ref: `${p.tls.issuer}, from ${new Date(p.tls.validFrom * 1000).toISOString().slice(0, 10)}` }] });
    if (hasPw && link.lookalike) add({ rule: 'PW-LOOKALIKE', severity: 'warn', level: 'inferred', profile: p.profile, title: `Login form on a site that imitates ${link.lookalike.brand}`, detail: 'A password form plus a brand look-alike address is the classic phishing pattern.', evidence: [{ kind: 'link', ref: link.parts.host }, { kind: 'dom', ref: 'password field' }] });

    // redirects
    const regs = [...new Set(p.redirects.map(u => { try { return registrable(new URL(u).hostname); } catch { return null; } }).filter(Boolean))];
    if (regs.length >= 3) add({ rule: 'REDIR-MANY', severity: 'warn', level: 'observed', profile: p.profile, title: `The link bounced through ${regs.length} different websites`, detail: regs.join('  →  '), evidence: [{ kind: 'redirect', ref: p.redirects.join(' → ').slice(0, 300) }] });
    else if (regs.length === 2 && p.redirects.length > 1) add({ rule: 'REDIR-CROSS', severity: 'info', level: 'observed', profile: p.profile, title: 'The link redirected to a different website', detail: regs.join('  →  '), evidence: [{ kind: 'redirect', ref: p.redirects.join(' → ').slice(0, 300) }] });
    if (!p.loaded) add({ rule: 'LOAD-FAIL', severity: 'info', level: 'observed', profile: p.profile, title: 'The page could not be loaded', detail: (p.errors || [])[0] || 'Unknown error', evidence: [{ kind: 'error', ref: (p.errors || [])[0] || '' }] });
    if (p.errors.some(e => /ERR_CERT|SSL|certificate/i.test(e))) add({ rule: 'TLS-ERR', severity: 'warn', level: 'observed', profile: p.profile, title: 'The site\'s security certificate is not valid', detail: p.errors.find(e => /ERR_CERT|SSL|certificate/i.test(e)), evidence: [{ kind: 'error', ref: 'certificate' }] });
  }

  // ---- cloaking ----
  if (cloak && profiles.length >= 2) {
    const [a, b] = profiles; const diffs = [];
    if (a.pageDomain !== b.pageDomain) diffs.push(`ends on different sites (${a.pageDomain || '?'} vs ${b.pageDomain || '?'})`);
    if ((a.downloads.length > 0) !== (b.downloads.length > 0)) diffs.push(`${a.downloads.length ? a.label : b.label} gets a file download, the other does not`);
    if (!!a.links.find(l => /\.apk/i.test(l.href)) !== !!b.links.find(l => /\.apk/i.test(l.href))) diffs.push('an APK link appears for only one of them');
    // A login box that shows on desktop but not on the phone layout is normal for big legitimate sites, so it is NOT a warning on its own.
    const weak = (a.forms.some(f => f.hasPassword)) !== (b.forms.some(f => f.hasPassword));
    if (!diffs.length && weak) add({ rule: 'CLOAKING-WEAK', severity: 'info', level: 'observed', title: 'The phone and computer layouts differ (login box on only one)', detail: 'This is normal for many real websites. Not counted as a warning.', evidence: [{ kind: 'profiles', ref: `${a.label} vs ${b.label}` }] });
    if (diffs.length) add({ rule: 'CLOAKING', severity: 'warn', level: 'inferred', title: 'The site shows different things to an Android phone and a computer', detail: `${diffs.join('; ')}. Scam sites often target phones only and show a harmless page to scanners.`, evidence: [{ kind: 'profiles', ref: `${a.label} vs ${b.label}` }] });
  }

  // ---- bait table ----
  const baitTable = buildBaitTable(profiles);

  // ---- decision ----
  const blocks = F.filter(f => f.severity === 'block'), warns = F.filter(f => f.severity === 'warn');
  let decision, reason, advice;
  if (blocks.length) { decision = 'BLOCK'; reason = blocks[0].title; advice = ['Do not open this link or enter anything on it.', 'Do not install anything it offers.', 'If you already typed a password or card number there, change the password and contact your bank.']; }
  else if (warns.length) { decision = 'WARN'; reason = warns[0].title; advice = ['Be careful. Do not enter passwords or payment details unless you are sure of the site.', 'Do not install files it offers unless they come from the official store.']; }
  else if (!loadedAny) { decision = 'INCONCLUSIVE'; reason = 'The page could not be loaded, so nothing could be tested.'; advice = ['No verdict. The site may be offline, may block scanners, or may need a different network.']; }
  else { decision = 'ALLOW'; reason = 'No harmful behaviour was observed in this test.'; advice = ['This is NOT a guarantee of safety. Sites can behave differently later, for other visitors, or on a real phone.']; }
  return { findings: F, baitTable, decision, reason, advice, counts: { block: blocks.length, warn: warns.length, info: F.filter(f => f.severity === 'info').length } };
}

function isExec(name, tri) { return /\.(exe|msi|scr|bat|cmd|ps1|vbs|jar|apk|xapk|dmg|pkg|sh|hta|iso)$/i.test(name || '') || !!tri?.apk || /program/.test(tri?.type || ''); }

function buildBaitTable(profiles) {
  const defs = [
    ['password', 'Fake password', 'Typed into a login form, then the form was submitted'], ['card', 'Fake payment card', 'Typed into a card field (never submitted)'],
    ['storage', 'Secret token in page storage', 'Planted in local storage before the page ran'], ['wallet', 'Wallet address in clipboard', 'Copied to the clipboard after the page loaded'],
    ['personal', 'Fake email / phone / name / address', 'Typed into matching fields, including hidden ones'], ['location', 'Fake GPS location', 'Location permission granted with fake coordinates'],
  ];
  const rows = [];
  for (const [key, label, how] of defs) {
    for (const p of profiles) {
      const keys = key === 'personal' ? ['email', 'phone', 'name', 'address'] : [key];
      const placed = keys.filter(k => p.placed[k]); const leaks = (p.leaks || []).filter(l => keys.includes(l.key));
      const out = leaks.filter(l => !l.same), same = leaks.filter(l => l.same);
      let result, level;
      if (!p.loaded) { result = 'Not tested: the page did not load'; level = 'not_verified'; }
      else if (!placed.length && key !== 'wallet' && key !== 'storage' && key !== 'location') { result = key === 'password' || key === 'card' ? `Not tested: no ${key === 'card' ? 'card' : 'login'} field found on the page` : 'Not tested: no matching fields found'; level = 'not_verified'; }
      else if (key === 'location' && !p.events.some(e => e.kind === 'geolocation')) { result = 'The page never asked for location, so the bait was not used'; level = 'observed'; }
      else if (out.length) { result = `LEAKED to ${[...new Set(out.map(l => l.reg))].join(', ')} (as ${[...new Set(out.map(l => l.enc))].join('/')})`; level = 'observed'; }
      else if (same.length) { result = `Sent only to the site itself (${[...new Set(same.map(l => l.reg))].join(', ')})`; level = 'observed'; }
      else { result = 'Not seen in any request, WebSocket message or beacon the browser made'; level = 'inferred'; }
      rows.push({ key, label, how, profile: p.profile, profileLabel: p.label, placed: placed.map(k => p.placed[k].where), result, level, leaked: out.length > 0 });
    }
  }
  return rows;
}
