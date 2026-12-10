// Plain-words "what did the safe room see" summary. Advice only: it never changes the verdict.
import { BRANDS } from './linkintel.js';
import { registrable } from './domain.js';

export function analysePage(rep) {
  const profs = rep?.profiles || []; if (!profs.length) return null;
  const main = profs.find(p => p.loaded) || profs[0];
  const asks = [], notes = [];
  const any = fn => profs.some(fn);
  if (any(p => (p.forms || []).some(f => f.hasPassword))) asks.push('a password');
  if (any(p => (p.forms || []).some(f => f.hasCard))) asks.push('card or payment details');
  if (any(p => (p.downloads || []).length)) asks.push('to download a file');
  const ev = rep.timeline?.entries || [];
  for (const [re, label] of [[/geolocation/i, 'your location'], [/notification/i, 'to send you notifications'], [/camera|microphone|media/i, 'your camera or microphone'], [/clipboard/i, 'your clipboard']]) {
    if (ev.some(e => e.type === 'browser-feature' && re.test(e.summary || '') && /requestPermission|permission/i.test(e.summary + e.detail))) asks.push(label);
  }
  let finalHost = ''; try { finalHost = new URL(main.finalUrl).hostname; } catch {}
  const reg = finalHost ? registrable(finalHost) : '';
  const title = (main.title || '').toLowerCase();
  let brandSays = null;
  for (const [brand, official] of Object.entries(BRANDS)) {
    if (title.includes(brand) && reg && !official.some(o => reg === o || reg.endsWith('.' + o))) { brandSays = { brand, official: official[0], reg }; break; }
  }
  if (brandSays) notes.push(`The page says "${brandSays.brand}" but the address is ${brandSays.reg}, not ${brandSays.official}.`);
  const sent = (rep.bait || []).some?.(b => b.leaked || b.sentToThirdParty);
  const shot = (rep.evidence || []).filter(e => e.kind === 'screenshot');
  const best = shot.find(e => e.profile === 'desktop') || shot[0];
  const d = rep.verdict?.decision;
  const ok = d === 'BLOCK' ? 'Do not click. Close it.' : brandSays ? 'Be careful: it may be pretending to be another site.' : d === 'WARN' ? 'Be careful. Read the warnings first.' : d === 'ALLOW' ? (asks.length ? 'Nothing bad seen, but it asks for ' + asks.join(', ') + '. Only continue if you trust the site.' : 'Looks OK to open. Nothing bad was seen.') : 'Could not be sure. Treat it with care.';
  return { shot: best ? best.url : null, title: main.title || '', host: finalHost, asks, notes, summary: ok, sentBait: !!sent };
}
