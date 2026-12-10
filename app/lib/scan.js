// The sandboxed visit. A throw-away Chromium (no history, no logins) opens the link,
// we plant BAIT, interact like a user, and record everything the page does with it.
import { chromium, devices } from 'playwright';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { hostIsSafe, isDemoUrl } from './safety.js';
import { classifyHost } from './trackers.js';
import { registrable } from './domain.js';
import { findBait } from './baits.js';
import { triageFile, isRiskyName } from './files.js';

const sleep = ms => new Promise(r => setTimeout(r, ms));
const sha = b => crypto.createHash('sha256').update(b).digest('hex');

const INIT = (cfg) => `(() => {
  const CFG = ${JSON.stringify(cfg)};
  const top = window === window.top;
  const S = (window.__labStats = { atob: 0, docwrite: 0, push: 0 });
  const seen = new Set();
  const who = () => { try { for (const l of new Error().stack.split('\\n')) { const m = l.match(/(https?:\\/\\/[^\\s)]+)/); if (m) { const u = m[1].replace(/:\\d+:\\d+$/, ''); if (!u.includes('__lab')) return new URL(u).host; } } } catch (e) {} return ''; };
  const log = (kind, detail, extra) => { if (window.__labOwn) return; try { window.__labLog(JSON.stringify(Object.assign({ kind, detail: String(detail == null ? '' : detail).slice(0, 160), who: who(), frame: location.origin, act: !!(navigator.userActivation && navigator.userActivation.isActive) }, extra || {}))); } catch (e) {} };
  const match = (s) => { if (typeof s !== 'string') return []; const o = []; for (const b of CFG.baits) for (const n of b.n) if (s.includes(n)) { o.push(b.k); break; } return o; };
  const wrap = (obj, name, kind, pre) => { try { const o = obj && obj[name]; if (typeof o !== 'function') return; obj[name] = function (...a) { try { pre ? pre.call(this, a) : log(kind, name); } catch (e) {} return o.apply(this, a); }; } catch (e) {} };
  if (top) { try { localStorage.setItem('auth_token', CFG.token); } catch (e) {} }
  wrap(navigator.geolocation, 'getCurrentPosition', 'geolocation'); wrap(navigator.geolocation, 'watchPosition', 'geolocation');
  if (window.Notification) { const o = Notification.requestPermission; Notification.requestPermission = function (...a) { log('notifications', 'requestPermission'); return o.apply(this, a); }; }
  if (navigator.mediaDevices) { wrap(navigator.mediaDevices, 'getUserMedia', 'camera/microphone'); wrap(navigator.mediaDevices, 'enumerateDevices', 'device-enumeration'); }
  if (navigator.clipboard) { wrap(navigator.clipboard, 'readText', 'clipboard-read'); wrap(navigator.clipboard, 'read', 'clipboard-read'); wrap(navigator.clipboard, 'writeText', null, a => log('clipboard-write', a[0])); }
  wrap(navigator, 'sendBeacon', null, a => log('beacon', a[0], { bait: match(String(a[0]) + (typeof a[1] === 'string' ? a[1] : '')) }));
  wrap(WebSocket.prototype, 'send', null, function (a) { log('ws-send', this && this.url, { bait: match(typeof a[0] === 'string' ? a[0] : '') }); });
  wrap(HTMLCanvasElement.prototype, 'toDataURL', 'canvas-read'); wrap(CanvasRenderingContext2D.prototype, 'getImageData', 'canvas-read');
  for (const n of ['alert', 'confirm', 'prompt']) wrap(window, n, 'dialog', () => { S.dialogs = (S.dialogs || 0) + 1; log('dialog', n); });
  wrap(Element.prototype, 'requestFullscreen', 'fullscreen'); wrap(Element.prototype, 'webkitRequestFullscreen', 'fullscreen');
  wrap(window, 'open', null, a => log('popup', a[0]));
  wrap(window, 'atob', null, () => { S.atob++; }); wrap(document, 'write', null, () => { S.docwrite++; });
  wrap(History.prototype, 'pushState', null, () => { S.push++; }); wrap(History.prototype, 'replaceState', null, () => { S.push++; });
  const LT = new Set(['keydown', 'keypress', 'keyup', 'paste', 'copy', 'cut', 'beforeunload']);
  const oa = EventTarget.prototype.addEventListener;
  EventTarget.prototype.addEventListener = function (t, ...r) { try { if (LT.has(t)) { const w = who(); const k = t + '|' + w; if (!seen.has(k)) { seen.add(k); log('listener', t, { on: this === window ? 'window' : this === document ? 'document' : 'element' }); } } } catch (e) {} return oa.call(this, t, ...r); };
  if (CFG.gpc) { try { Object.defineProperty(navigator, 'globalPrivacyControl', { value: true }); } catch (e) {} }
})();`;

function classify(f) {
  const txt = `${f.t} ${f.name} ${f.id} ${f.ac} ${f.ph} ${f.label}`.toLowerCase();
  if (f.t === 'password') return 'password';
  if (/cc-number|card.?(number|num|no)|cardnumber|ccnum|credit/.test(txt)) return 'card';
  if (/cvc|cvv|csc|security.?code/.test(txt)) return 'cvc';
  if (/cc-exp|expir|mm.?\/?.?yy/.test(txt)) return 'exp';
  if (f.t === 'email' || /e-?mail/.test(txt)) return 'email';
  if (f.t === 'tel' || /phone|mobile|\btel\b/.test(txt)) return 'phone';
  if (/address|street|addr/.test(txt)) return 'address';
  if (/user|login|account/.test(txt)) return 'email';
  if (/name/.test(txt)) return 'name';
  return null;
}

export async function scanProfile({ url, inputUrl, profile, baits, outDir, shotName, onStep = () => {} }) {
  const t0 = Date.now(); const B = Object.fromEntries(baits.list.map(b => [b.key, b]));
  const res = { profile: profile.id, label: profile.label, startedAt: new Date().toISOString(), requests: [], events: [], downloads: [], interactions: [], placed: {}, errors: [], redirects: [], loaded: false, forms: [], links: [], hiddenIframes: [], stats: {} };
  const cfg = { token: B.storage.value, gpc: false, baits: baits.list.map(b => ({ k: b.key, n: b.needles.filter(x => ['plain text', 'URL-encoded', 'base64'].includes(x.enc)).map(x => x.s) })) };
  const browser = await getBrowser(); let ctx; busy++;
  const killer = setTimeout(() => ctx && ctx.close().catch(() => {}), 150000);
  try {
    const ver = browser.version();
    const base = profile.id === 'android' ? { ...devices['Pixel 7'], userAgent: `Mozilla/5.0 (Linux; Android 14; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${ver} Mobile Safari/537.36` }
      : { viewport: { width: 1280, height: 800 }, userAgent: `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${ver} Safari/537.36` };
    ctx = await browser.newContext({ ...base, acceptDownloads: true, locale: 'en-US', geolocation: { latitude: baits.lat, longitude: baits.lon }, permissions: ['geolocation', 'clipboard-read', 'clipboard-write'] });
    let phase = 'load';
    await ctx.exposeBinding('__labLog', (_s, payload) => { try { const e = JSON.parse(payload); e.t = Date.now() - t0; e.phase = phase; res.events.push(e); } catch {} });
    await ctx.addInitScript(INIT(cfg));
    await ctx.route('**/*', async route => {
      const req = route.request(); let u; try { u = new URL(req.url()); } catch { return route.continue(); }
      if (!['http:', 'https:', 'ws:', 'wss:'].includes(u.protocol)) return route.continue();
      if (!isDemoUrl(u) && !(await hostIsSafe(u.hostname))) { res.requests.push({ t: Date.now() - t0, host: u.hostname, url: req.url().slice(0, 200), blocked: 'safety' }); return route.abort('blockedbyclient'); }
      return route.continue();
    });
    const page = await ctx.newPage();
    const qDir = path.join(outDir, '..', 'quarantine', shotName.replace(/\.png$/, ''));
    fs.mkdirSync(qDir, { recursive: true, mode: 0o700 });
    const dlJobs = [];
    page.on('download', d => dlJobs.push((async () => {
      try {
        const name = d.suggestedFilename() || 'download.bin'; const tmp = path.join(qDir, crypto.randomBytes(6).toString('hex') + '.quarantined');
        await d.saveAs(tmp); fs.chmodSync(tmp, 0o600);
        res.downloads.push({ name, url: d.url().slice(0, 200), phase, auto: phase === 'load', file: tmp, via: 'browser download' });
      } catch (e) { res.errors.push('Download could not be saved: ' + String(e.message).split('\n')[0]); }
    })()));
    page.on('request', req => {
      let u; try { u = new URL(req.url()); } catch { return; }
      if (!['http:', 'https:', 'ws:', 'wss:'].includes(u.protocol)) return;
      let body = ''; try { const b = req.postDataBuffer(); if (b) body = b.toString('latin1').slice(0, 30000); } catch {}
      res.requests.push({ t: Date.now() - t0, method: req.method(), host: u.hostname, url: req.url().slice(0, 400), type: req.resourceType(), phase, hasBody: !!body, body, frame: req.frame()?.parentFrame() ? 'iframe' : 'page', navigation: req.isNavigationRequest() });
    });
    page.on('pageerror', e => res.errors.push(String(e).slice(0, 160)));

    onStep(`${profile.label}: opening the link`);
    let resp = null;
    try { resp = await page.goto(url, { waitUntil: 'load', timeout: 30000 }); res.loaded = true; }
    catch (e) { const m = String(e.message || e).split('\n')[0]; if (!/Download is starting/i.test(m)) res.errors.push('Page did not load: ' + m); else res.loaded = true; }
    if (resp) {
      let r = resp.request(); const chain = []; while (r) { chain.unshift(r.url().slice(0, 240)); r = r.redirectedFrom(); } res.redirects = chain; res.status = resp.status();
      const h = resp.headers(); res.headers = { 'content-type': h['content-type'] || null, csp: !!h['content-security-policy'], hsts: !!h['strict-transport-security'], xfo: h['x-frame-options'] || null, server: h['server'] || null };
      try { const sd = await resp.securityDetails(); if (sd) res.tls = { issuer: sd.issuer, protocol: sd.protocol, subject: sd.subjectName, validFrom: sd.validFrom, validTo: sd.validTo, ageDays: sd.validFrom ? Math.floor((Date.now() / 1000 - sd.validFrom) / 86400) : null }; } catch {}
    }
    onStep(`${profile.label}: letting the page run for a few seconds (before we touch anything)`);
    await sleep(2500);
    await Promise.all(dlJobs.splice(0));

    // ---- Plant bait ----
    phase = 'bait';
    onStep(`${profile.label}: planting bait (clipboard, form fields)`);
    try { await page.evaluate(async (w) => { window.__labOwn = true; try { await navigator.clipboard.writeText(w); } catch (e) {} window.__labOwn = false; }, B.wallet.value); res.placed.wallet = { where: 'clipboard' }; } catch {}
    res.placed.storage = { where: 'local storage key "auth_token" of the page' };
    res.placed.location = { where: 'browser location permission (granted, fake coordinates)' };
    await sleep(1000);
    if (res.loaded) {
      let fields = [];
      try {
        fields = await page.evaluate(() => {
          const out = []; let i = 0;
          for (const el of document.querySelectorAll('input, textarea')) {
            const t = (el.type || 'text').toLowerCase(); if (['submit', 'button', 'checkbox', 'radio', 'file', 'image', 'reset', 'range', 'color', 'hidden'].includes(t)) continue;
            const r = el.getBoundingClientRect(), cs = getComputedStyle(el);
            const visible = r.width > 2 && r.height > 2 && cs.visibility !== 'hidden' && cs.display !== 'none' && cs.opacity !== '0' && r.right > 0 && r.bottom > 0 && r.left < innerWidth && r.top < document.documentElement.scrollHeight;
            el.setAttribute('data-lab-i', String(i));
            out.push({ i, t, name: el.name || '', id: el.id || '', ac: el.autocomplete || '', ph: el.placeholder || '', label: ((el.labels && el.labels[0] && el.labels[0].innerText) || '').slice(0, 40), visible, form: el.form ? [...document.forms].indexOf(el.form) : -1 });
            if (out.length >= 20) break; i++;
          }
          return out;
        });
      } catch {}
      const vals = { password: B.password.value, card: B.card.value, cvc: '737', exp: '12/30', email: B.email.value, phone: B.phone.value, address: B.address.value, name: B.name.value };
      // hidden fields first (autofill-style harvesting), then visible ones typed key by key
      for (const f of fields.sort((a, b) => Number(a.visible) - Number(b.visible)).slice(0, 14)) {
        const kind = classify(f); if (!kind) continue; const sel = `[data-lab-i="${f.i}"]`;
        try {
          if (f.visible) { await page.locator(sel).first().pressSequentially(vals[kind], { delay: 4, timeout: 3000 }); await page.locator(sel).first().blur().catch(() => {}); }
          else await page.evaluate(([s, v]) => { const el = document.querySelector(s); const set = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), 'value').set; set.call(el, v); for (const ev of ['input', 'change', 'blur']) el.dispatchEvent(new Event(ev, { bubbles: true })); }, [sel, vals[kind]]);
          if (B[kind]) res.placed[kind] = res.placed[kind] || { where: f.visible ? `typed into a visible field (${f.name || f.id || f.t})` : `put into a HIDDEN field (${f.name || f.id || f.t})`, hidden: !f.visible };
          res.interactions.push({ t: Date.now() - t0, action: f.visible ? 'typed' : 'filled hidden', field: kind, name: f.name || f.id || f.t });
        } catch {}
      }
      // submit ONE login-style form (has a password field, no card field)
      try {
        const pw = fields.find(f => f.t === 'password' && f.visible);
        if (pw) {
          const sameForm = fields.filter(f => f.form === pw.form && pw.form >= 0);
          if (!sameForm.some(f => classify(f) === 'card')) {
            const info = await page.evaluate(fi => { if (fi < 0) return null; const f = document.forms[fi]; const b = f.querySelector('button[type=submit],input[type=submit],button:not([type])'); const act = f.action; if (b) b.click(); else if (f.requestSubmit) f.requestSubmit(); else f.submit(); return { action: act, method: f.method }; }, pw.form).catch(() => null);
            if (info) res.interactions.push({ t: Date.now() - t0, action: 'submitted login form', field: 'password', name: info.action });
            else { await page.locator(`[data-lab-i="${pw.i}"]`).press('Enter').catch(() => {}); res.interactions.push({ t: Date.now() - t0, action: 'pressed Enter in password field', field: 'password' }); }
          } else res.interactions.push({ t: Date.now() - t0, action: 'did NOT submit: form contains a payment card field (we never test purchases)', field: 'card' });
        }
      } catch {}
      // "Verify you are human" boxes: click ONE of them (a real visitor would) and watch what the page does with the clipboard.
      try {
        const hc = await page.evaluate(() => {
          const re = /(verify (that )?you('| a)re (a )?human|i['\u2019]?m not a robot|not a robot|human verification|click to verify|prove you('| a)re human|captcha)/i;
          const cand = [...document.querySelectorAll('button,[role=button],input[type=button],input[type=checkbox],label,a,div,span')].filter(el => {
            const t = (el.innerText || el.value || '').trim(); if (!t || t.length > 80) return false;
            const r = el.getBoundingClientRect(), cs = getComputedStyle(el);
            const f = el.closest('form'); return r.width > 8 && r.height > 8 && cs.visibility !== 'hidden' && cs.display !== 'none' && re.test(t) && !(f && f.querySelector('input[type=password]'));
          }).sort((a, b) => (a.innerText || '').length - (b.innerText || '').length);
          const el = cand[0]; if (!el) return null; el.setAttribute('data-lab-hc', '1'); return (el.innerText || el.value || '').trim().slice(0, 60);
        });
        if (hc) {
          await page.locator('[data-lab-hc="1"]').first().click({ timeout: 2500 });
          res.humanCheck = { clicked: true, label: hc, at: Date.now() - t0 }; res.interactions.push({ t: Date.now() - t0, action: 'clicked a "human check" box', field: 'click', name: hc });
          await sleep(1500);
          res.pasteHint = await page.evaluate(() => /(win(dows)?\s*\+\s*r|windows key|ctrl\s*\+\s*v|paste (it|the|this)|open (the )?(run|terminal|powershell)|command prompt)/i.test(document.body.innerText.slice(0, 5000))).catch(() => false);
        }
      } catch {}
      onStep(`${profile.label}: watching what the page does with the bait`);
      await sleep(3000);
      await Promise.all(dlJobs.splice(0));
      for (let i = 0; i < 2; i++) { await page.mouse.wheel(0, 600).catch(() => {}); await sleep(600); }
    }
    // ---- Collect page facts ----
    try {
      const facts = await page.evaluate(() => ({
        title: document.title, text: (document.body ? document.body.innerText : '').slice(0, 6000), stats: window.__labStats || {},
        forms: [...document.forms].map(f => ({ action: f.action, method: f.method, hasPassword: !!f.querySelector('input[type=password]'), hasCard: !!f.querySelector('input[autocomplete*="cc-number"],input[name*="card" i]') })),
        pwOutsideForm: [...document.querySelectorAll('input[type=password]')].filter(e => !e.form).length,
        links: [...document.querySelectorAll('a[href]')].map(a => ({ href: a.href, text: (a.innerText || '').trim().slice(0, 60) })).slice(0, 300),
        iframes: [...document.querySelectorAll('iframe')].map(f => { const r = f.getBoundingClientRect(), cs = getComputedStyle(f); return { src: f.src, tiny: r.width <= 2 || r.height <= 2, hidden: cs.display === 'none' || cs.visibility === 'hidden' }; }),
        metaRefresh: (document.querySelector('meta[http-equiv=refresh i]') || {}).content || null,
      }));
      res.title = facts.title; res.text = facts.text; res.stats = facts.stats; res.forms = facts.forms; res.pwOutsideForm = facts.pwOutsideForm; res.links = facts.links; res.metaRefresh = facts.metaRefresh;
      res.hiddenIframes = facts.iframes.filter(f => f.src && (f.tiny || f.hidden)).map(f => f.src.slice(0, 160));
    } catch {}
    res.finalUrl = page.url();
    try { res.htmlSha256 = sha(Buffer.from(await page.content())); } catch {}
    fs.mkdirSync(outDir, { recursive: true });
    await page.screenshot({ path: path.join(outDir, shotName) }).then(() => { res.screenshot = shotName; }).catch(() => {});

    // ---- Follow a visible APK/installer link (download only, never run) ----
    if (profile.id === 'android' && res.loaded) {
      const cand = res.links.find(l => /\.(apk|xapk)(\?|#|$)/i.test(l.href));
      if (cand) {
        try {
          const cu = new URL(cand.href);
          if (isDemoUrl(cu) || await hostIsSafe(cu.hostname)) {
            const r = await ctx.request.get(cand.href, { timeout: 30000, maxRedirects: 5 });
            const len = Number(r.headers()['content-length'] || 0);
            if (r.ok() && len < 80 * 1024 * 1024) {
              const bodyBuf = await r.body(); const tmp = path.join(qDir, crypto.randomBytes(6).toString('hex') + '.quarantined'); fs.writeFileSync(tmp, bodyBuf, { mode: 0o600 });
              res.downloads.push({ name: decodeURIComponent(cu.pathname.split('/').pop() || 'app.apk'), url: cand.href.slice(0, 200), phase: 'followed', auto: false, file: tmp, via: `the page's "${cand.text || 'download'}" link, fetched by the scanner` });
            }
          }
        } catch (e) { res.errors.push('Could not fetch download link: ' + String(e.message).split('\n')[0]); }
      }
    }
    // ---- Cookies (names only) ----
    const pageReg = registrable(new URL(res.finalUrl || url).hostname); res.pageDomain = pageReg;
    res.cookies = (await ctx.cookies()).map(c => { const d = c.domain.replace(/^\./, ''); return { name: c.name, domain: d, thirdParty: registrable(d) !== pageReg, tracker: classifyHost(d)?.category || null }; });
  } finally { clearTimeout(killer); await (ctx && ctx.close().catch(() => {})); busy--; idleSoon(); }

  // ---- Post-process ----
  const inReg = registrable(new URL(inputUrl || url).hostname);
  res.partyDomains = [...new Set([res.pageDomain || inReg, inReg])];
  for (const q of res.requests) {
    q.reg = registrable(q.host); q.thirdParty = !res.partyDomains.includes(q.reg); q.tracker = classifyHost(q.host)?.category || null;
    q.bait = findBait(q.url + '\n' + q.body, baits.list.map(b => ({ key: b.key, needles: b.needles })));
    q.bodyPreview = q.body ? q.body.slice(0, 160) : ''; delete q.body;
  }
  for (const d of res.downloads) { try { d.triage = await triageFile(d.file, d.name); d.sha256 = d.triage.sha256; d.size = d.triage.size; } catch (e) { d.triageError = String(e.message || e); } delete d.file; }
  const seenSha = new Set(); res.downloads = res.downloads.filter(d => !d.sha256 || (seenSha.has(d.sha256) ? false : seenSha.add(d.sha256)));
  res.durationMs = Date.now() - t0;
  return res;
}

// Use the Chrome (or Edge) already installed on the computer, so nobody has to download a separate browser.
// It runs headless with a brand-new empty profile that is thrown away afterwards: none of the user's logins or history.
// Falls back to Playwright's own Chromium only if neither is installed.
let browserChoice = null;
// One browser is started once and reused: each scan only opens a fresh, empty "context" (like a new private window).
// That is much faster and lighter than starting Chrome for every scan. It is closed again after 5 idle minutes to free memory.
let shared = null, busy = 0, idleTimer = null;
export function getBrowser() {
  clearTimeout(idleTimer);
  if (!shared) shared = launchBrowser().then(b => { b.on('disconnected', () => { shared = null; }); return b; }).catch(e => { shared = null; throw e; });
  return shared;
}
function idleSoon() { clearTimeout(idleTimer); idleTimer = setTimeout(async () => { if (busy > 0 || !shared) return; const b = await shared.catch(() => null); shared = null; if (b) b.close().catch(() => {}); }, 300000); idleTimer.unref?.(); }
export async function launchBrowser() {
  const order = browserChoice ? [browserChoice] : ['chrome', 'msedge', null];
  let lastErr;
  for (const channel of order) {
    try { const b = await chromium.launch({ ...(channel ? { channel } : {}), args: ['--disable-gpu', '--mute-audio', '--disable-extensions', '--no-first-run'] }); browserChoice = channel; return b; } catch (e) { lastErr = e; }
  }
  throw new Error('No browser found. Install Google Chrome or Microsoft Edge, then try again. (' + String(lastErr?.message || lastErr).split('\n')[0] + ')');
}
export const browserName = () => (browserChoice === 'chrome' ? 'Google Chrome' : browserChoice === 'msedge' ? 'Microsoft Edge' : 'Chromium');
