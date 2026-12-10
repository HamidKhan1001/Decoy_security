import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { validateTargetUrl } from './safety.js';
import { analyzeLink, resolveDns } from './linkintel.js';
import { makeBaits } from './baits.js';
import { scanProfile } from './scan.js';
import { evaluate } from './verdict.js';
import { chainTimeline, sign, canonical } from './report.js';
import { registrable } from './domain.js';

const sha = b => crypto.createHash('sha256').update(b).digest('hex');
const PW = createRequire(import.meta.url)('playwright/package.json');

export async function runScan({ rawUrl, cloak, DATA, onStep }) {
  // A link scanner must be able to look at tricky links (e.g. with "name@"), so we strip
  // credentials ourselves (the browser would ignore them anyway) and flag them.
  let u0; try { u0 = new URL(rawUrl); } catch { throw new Error('That is not a valid web address.'); }
  const link = analyzeLink(u0.toString());
  u0.username = ''; u0.password = '';
  const url = await validateTargetUrl(u0.toString());
  const id = null;
  onStep('Reading the link itself (no visit yet)');
  const dnsInfo = await resolveDns(new URL(url).hostname);
  const baits = makeBaits();
  const shots = path.join(DATA, 'shots'); fs.mkdirSync(shots, { recursive: true });
  const scanId = crypto.randomBytes(4).toString('hex');
  const profiles = [{ id: 'android', label: 'Android phone' }];
  if (cloak) profiles.push({ id: 'desktop', label: 'Desktop computer' });
  // Both visits (phone and computer) run at the same time in separate empty browser contexts.
  const results = await Promise.all(profiles.map(async p => {
    const r = await scanProfile({ url, inputUrl: url, profile: p, baits, outDir: shots, shotName: `scan-${scanId}-${p.id}.png`, onStep });
    r.baitWallet = baits.list.find(b => b.key === 'wallet').value; return r;
  }));
  onStep('Applying the rules and building the report');
  const v = evaluate({ link, dnsInfo, profiles: results, cloak });

  // ----- timeline (chronological, merged) -----
  const tl = [];
  for (const p of results) {
    for (const q of p.requests) {
      const interesting = q.blocked || q.navigation || q.thirdParty || q.bait?.length || (q.method && q.method !== 'GET');
      if (interesting) tl.push({ profile: p.profile, t: q.t, type: q.blocked ? 'blocked' : 'request', summary: `${q.method || ''} ${q.host}${(() => { try { return new URL(q.url).pathname.slice(0, 50); } catch { return ''; } })()}`.trim(), detail: q.bait?.length ? `BAIT FOUND: ${q.bait.map(b => `${b.key} (${b.enc})`).join(', ')}` : (q.tracker ? `tracker: ${q.tracker}` : q.thirdParty ? 'third-party' : ''), phase: q.phase });
    }
    for (const e of p.events) tl.push({ profile: p.profile, t: e.t, type: 'browser-feature', summary: `${e.kind}${e.detail && !['requestPermission'].includes(e.detail) ? ': ' + e.detail.slice(0, 60) : ''}`, detail: `${e.who ? 'by script from ' + e.who : ''}${e.act ? ' (after user action)' : ' (no user action)'}`.trim(), phase: e.phase });
    for (const i of p.interactions) tl.push({ profile: p.profile, t: i.t, type: 'lab-action', summary: `Lab: ${i.action} (${i.field})`, detail: i.name || '', phase: 'bait' });
    for (const d of p.downloads) tl.push({ profile: p.profile, t: 0, type: 'download', summary: `Download: ${d.name}`, detail: `sha256 ${d.sha256 || '?'}`, phase: d.phase });
  }
  tl.sort((a, b) => a.profile.localeCompare(b.profile) || a.t - b.t);
  const chain = chainTimeline(tl.slice(0, 600));

  // ----- evidence list -----
  const evidence = [];
  for (const p of results) {
    if (p.screenshot) { const f = path.join(shots, p.screenshot); if (fs.existsSync(f)) evidence.push({ name: p.screenshot, kind: 'screenshot', profile: p.profile, sha256: sha(fs.readFileSync(f)), url: '/shots/' + p.screenshot }); }
    if (p.htmlSha256) evidence.push({ name: `page-html-${p.profile}`, kind: 'page snapshot hash', profile: p.profile, sha256: p.htmlSha256 });
    for (const d of p.downloads) evidence.push({ name: d.name, kind: 'quarantined file (not executed)', profile: p.profile, sha256: d.sha256, size: d.size });
  }

  const methods = [
    ['M1', 'Link anatomy', 'ran', 'Brand look-alikes, tricks like "name@", look-alike characters, shorteners. No network.'],
    ['M2', 'DNS lookup', 'ran', dnsInfo.error ? `Failed: ${dnsInfo.error}` : `Resolved to ${dnsInfo.addresses.join(', ')}`],
    ['M3', 'Disposable browser visit', 'ran', 'Fresh Chromium, no history/logins, private network addresses blocked. Profiles: ' + results.map(r => r.label).join(', ')],
    ['M4', 'Bait: fake login', results.some(r => r.placed.password) ? 'ran' : 'skipped (no login field)', 'Unique fake password typed key-by-key; one login form submitted.'],
    ['M5', 'Bait: fake payment card', results.some(r => r.placed.card) ? 'ran' : 'skipped (no card field)', 'Typed to catch skimmers. Never submitted.'],
    ['M6', 'Bait: planted secret token', 'ran', 'Fake token placed in page storage before page scripts run.'],
    ['M7', 'Bait: clipboard wallet address', 'ran', 'Fake crypto address placed in clipboard; also watches for silent overwrites.'],
    ['M8', 'Bait: hidden-field harvesting', results.some(r => Object.values(r.placed).some(x => x.hidden)) ? 'ran' : 'skipped (no hidden fields)', 'Invisible form fields are filled to catch autofill-phishing.'],
    ['M9', 'Bait: fake location', 'ran', 'Location permission granted with unique fake coordinates.'],
    ['M10', 'Multi-encoding leak matcher', 'ran', 'Looks for each bait as plain text, URL-encoded, base64, hex, and MD5/SHA-1/SHA-256 hashes in every request, WebSocket message and beacon.'],
    ['M11', 'Script attribution', 'ran', 'Records which script host used each browser feature (from stack traces).'],
    ['M12', 'Download quarantine and file triage', results.some(r => r.downloads.length) ? 'ran' : 'nothing to inspect', 'Files are hashed and parsed, never opened. APKs: permissions, signer, SDKs.'],
    ['M13', 'Behaviour hooks', 'ran', 'Permission requests, dialogs, fullscreen, history spam, clipboard, canvas reads.'],
    ['M14', 'Cloaking check', cloak ? 'ran' : 'not selected', 'Second visit as a desktop computer; compare.'],
    ['M15', 'Signed, hash-chained report', 'ran', 'Ed25519 signature, SHA-256 chain over the timeline.'],
  ].map(([id, name, status, detail]) => ({ id, name, status, detail }));

  const report = {
    schema: 'privacylab-link-report/0.1', id: null, created: new Date().toISOString(),
    tool: { name: 'Privacy Lab (working name)', playwright: PW.version, chromium: results[0] ? 'bundled' : '' },
    target: { input: rawUrl, scanned: url, link: link.parts, dns: dnsInfo },
    verdict: { decision: v.decision, reason: v.reason, advice: v.advice, counts: v.counts, policy: 'BLOCK requires OBSERVED evidence. ALLOW means "nothing bad observed", never "safe".' },
    findings: v.findings, bait: { runId: baits.id, items: baits.list.map(b => ({ key: b.key, label: b.label, kind: b.kind, value: b.value })), results: v.baitTable },
    methods, profiles: results.map(r => ({ id: r.profile, label: r.label, finalUrl: r.finalUrl, title: r.title, status: r.status, loaded: r.loaded, redirects: r.redirects, tls: r.tls, headers: r.headers, screenshot: r.screenshot, durationMs: r.durationMs, errors: r.errors, forms: r.forms, thirdPartyHosts: [...new Set(r.requests.filter(q => q.thirdParty && !q.blocked).map(q => q.host))].map(h => ({ host: h, tracker: r.requests.find(q => q.host === h)?.tracker || null, requests: r.requests.filter(q => q.host === h).length })), requestCount: r.requests.length, cookies: r.cookies, downloads: r.downloads.map(d => ({ name: d.name, via: d.via, phase: d.phase, auto: d.auto, sha256: d.sha256, size: d.size, type: d.triage?.type, apk: d.triage?.apk, flags: d.triage?.flags })), interactions: r.interactions, hiddenIframes: r.hiddenIframes })),
    timeline: chain, evidence,
    limitations: [
      'ALLOW does not mean safe. Pages can behave differently later, for other visitors, on a real phone, or after a delay.',
      'Only what the browser made visible was inspected. Data sent by code outside the browser, or in formats we cannot search, is NOT VERIFIED.',
      'The bait is fake, so personal-data findings show behaviour, not real harm. Some legitimate services (newsletters, payment providers) also receive typed data.',
      'Brand look-alike and scareware findings are heuristics (INFERRED), not proof.',
      'The site may have recognised the scanner and behaved innocently (cloaking). The desktop/phone comparison reduces but does not remove this risk.',
      'Checkout forms are never submitted; login forms are submitted once with fake credentials.',
      'The page was visited from this computer\'s network address; the site operator can see that a visit happened.',
    ],
  };
  return { report, chain, v, link };
}

export function finalize(report, id, DATA) { report.id = id; report.integrity = sign(report, DATA); return report; }
