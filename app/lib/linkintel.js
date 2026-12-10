// Link anatomy: looks at the web address ONLY (no visit). Heuristics = INFERRED, never proof.
import dns from 'node:dns/promises';
import net from 'node:net';
import { registrable } from './domain.js';

export const BRANDS = {
  paypal: ['paypal.com'], google: ['google.com', 'gmail.com', 'youtube.com', 'goo.gl'], microsoft: ['microsoft.com', 'live.com', 'office.com', 'outlook.com', 'microsoftonline.com'],
  apple: ['apple.com', 'icloud.com'], amazon: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.in', 'amzn.to'], facebook: ['facebook.com', 'fb.com', 'meta.com'], instagram: ['instagram.com'],
  netflix: ['netflix.com'], binance: ['binance.com'], coinbase: ['coinbase.com'], metamask: ['metamask.io'], whatsapp: ['whatsapp.com', 'whatsapp.net'], telegram: ['telegram.org', 't.me'],
  dropbox: ['dropbox.com'], docusign: ['docusign.com', 'docusign.net'], linkedin: ['linkedin.com'], github: ['github.com'], ebay: ['ebay.com'], wellsfargo: ['wellsfargo.com'],
  chase: ['chase.com'], bankofamerica: ['bankofamerica.com'], hsbc: ['hsbc.com'], barclays: ['barclays.co.uk', 'barclays.com'], santander: ['santander.com'], revolut: ['revolut.com'],
  steam: ['steampowered.com', 'steamcommunity.com'], discord: ['discord.com', 'discord.gg'], outlook: ['outlook.com', 'live.com'], icloud: ['icloud.com'], dhl: ['dhl.com'], fedex: ['fedex.com'], usps: ['usps.com'],
};
const SHORTENERS = new Set(['bit.ly', 't.co', 'tinyurl.com', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly', 'shorturl.at', 't.ly', 'rb.gy', 's.id', 'tiny.cc', 'lnkd.in', 'bl.ink']);
const RISKY_TLD = new Set(['zip', 'mov', 'tk', 'ml', 'ga', 'cf', 'gq', 'top', 'xyz', 'click', 'country', 'work', 'support', 'rest', 'cyou', 'icu', 'buzz', 'monster', 'sbs']);
const KEYWORDS = /(login|log-in|signin|sign-in|verify|verification|secure|account|update|wallet|confirm|bonus|prize|giveaway|free|recover|unlock|suspend|billing|invoice|refund)/i;

function edit(a, b) {
  const m = a.length, n = b.length; const d = Array.from({ length: m + 1 }, (_, i) => [i, ...Array(n).fill(0)]);
  for (let j = 0; j <= n; j++) d[0][j] = j;
  for (let i = 1; i <= m; i++) for (let j = 1; j <= n; j++) d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
  return d[m][n];
}
const leet = s => s.replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e').replace(/5/g, 's').replace(/rn/g, 'm').replace(/vv/g, 'w');

export function analyzeLink(raw) {
  const u = new URL(raw); const host = u.hostname.toLowerCase(); const reg = registrable(host);
  const S = []; const add = (id, level, title, detail) => S.push({ id, level, title, detail });
  const parts = { scheme: u.protocol.replace(':', ''), host, registrable: reg, path: u.pathname, hasQuery: !!u.search, userinfo: u.username ? u.username : null };

  if (u.username) add('LI-USERINFO', 'inferred', 'The address contains "name@" before the real server', `Everything before the "@" is ignored by the browser. The real server is "${host}". Scammers use this trick to make a link look like a trusted site ("${u.username}").`);
  if (net.isIP(host)) add('LI-IP-HOST', 'inferred', 'The link points to a bare IP address', 'Legitimate services almost always use a name, not a number.');
  if (host.includes('xn--')) add('LI-PUNY', 'inferred', 'The domain uses international look-alike characters (punycode)', 'Letters from other alphabets can imitate Latin letters (for example a Cyrillic "а" instead of "a").');
  if (u.protocol === 'http:') add('LI-HTTP', 'observed', 'The link does not use encryption (http://)', 'Anything typed on that page can be read on the network.');
  if (SHORTENERS.has(reg)) add('LI-SHORT', 'observed', 'This is a link-shortener', 'The real destination is hidden. The scan will follow the redirects and show where it ends.');
  const tld = host.split('.').pop(); if (RISKY_TLD.has(tld)) add('LI-TLD', 'inferred', `The ending ".${tld}" is often used by throw-away sites`, 'Weak signal on its own.');
  if (host.split('.').length >= 5) add('LI-SUBS', 'inferred', 'Very many sub-domain levels', 'Used to push the real name out of sight in a phone screen.');
  if ((host.match(/-/g) || []).length >= 3) add('LI-HYPHENS', 'inferred', 'Many hyphens in the domain name', 'Weak signal on its own.');
  if (KEYWORDS.test(host + u.pathname)) add('LI-WORDS', 'inferred', 'Contains pressure/account words (login, verify, secure, update…)', 'Weak signal on its own.');

  // brand look-alikes
  const label = reg.split('.')[0]; const subs = host.slice(0, Math.max(0, host.length - reg.length)).split('.').filter(Boolean);
  let hit = null;
  for (const [brand, official] of Object.entries(BRANDS)) {
    if (official.includes(reg)) { hit = null; break; }
    if (!hit && subs.some(s => s.includes(brand) || leet(s).includes(brand))) hit = { brand, how: `the brand name "${brand}" appears in the sub-domain, but the real domain is "${reg}"` };
    else if (!hit && label !== brand && (label.includes(brand) || leet(label).includes(brand))) hit = { brand, how: `"${reg}" contains "${brand}" but is not ${official[0]}` };
    else if (!hit && brand.length >= 5 && label !== brand && (edit(label, brand) <= 2 || leet(label) === brand)) hit = { brand, how: `"${label}" looks like "${brand}" with changed letters` };
  }
  if (hit) add('LI-LOOKALIKE', 'inferred', `Possible imitation of ${hit.brand}`, `${hit.how}. This is a text-similarity guess, not proof.`);
  return { parts, signals: S, lookalike: hit };
}

export async function resolveDns(host) {
  if (net.isIP(host)) return { host, addresses: [host], note: 'literal IP' };
  try { const r = await dns.lookup(host, { all: true }); return { host, addresses: r.map(x => x.address) }; }
  catch (e) { return { host, addresses: [], error: e.code || String(e.message) }; }
}
