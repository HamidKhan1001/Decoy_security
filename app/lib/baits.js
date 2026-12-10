// BAIT = fake but unique personal data. Every scan gets its own random values, so if one
// shows up in a request we KNOW it came from our bait (no guessing, near-zero false alarms).
import crypto from 'node:crypto';
const rnd = (n, chars = 'abcdefghjkmnpqrstuvwxyz23456789') => Array.from(crypto.randomBytes(n), b => chars[b % chars.length]).join('');
const digits = n => Array.from(crypto.randomBytes(n), b => b % 10).join('');
function luhn(prefix, len = 16) {
  let s = prefix + digits(len - prefix.length - 1);
  let sum = 0; for (let i = 0; i < s.length; i++) { let d = Number(s[s.length - 1 - i]); if (i % 2 === 0) { d *= 2; if (d > 9) d -= 9; } sum += d; }
  return s + ((10 - (sum % 10)) % 10);
}
export function makeBaits() {
  const id = rnd(5);
  const lat = Number(`48.85${Math.floor(1000 + Math.random() * 8999)}`), lon = Number(`2.35${Math.floor(1000 + Math.random() * 8999)}`);
  const list = [
    { key: 'password', label: 'Fake password', kind: 'secret', value: `Bt!${rnd(10)}9` },
    { key: 'card', label: 'Fake payment card number', kind: 'secret', value: luhn('4000') },
    { key: 'storage', label: 'Planted secret token (in the page\'s local storage)', kind: 'secret', value: `tok_${rnd(24)}` },
    { key: 'wallet', label: 'Fake crypto wallet address (in the clipboard)', kind: 'secret', value: `bc1q${rnd(38)}` },
    { key: 'email', label: 'Fake email', kind: 'personal', value: `maren.${id}@bait-mail.invalid` },
    { key: 'phone', label: 'Fake phone number', kind: 'personal', value: `+1555${digits(7)}` },
    { key: 'name', label: 'Fake name', kind: 'personal', value: `Maren Q${id}` },
    { key: 'address', label: 'Fake street address', kind: 'personal', value: `${digits(3)} Bait Lane ${id}` },
    { key: 'location', label: 'Fake GPS location', kind: 'personal', value: `${lat},${lon}`, parts: [String(lat), String(lon)] },
  ];
  for (const b of list) b.needles = makeNeedles(b.parts || [b.value]);
  return { id, list, lat, lon };
}

// The same secret can be hidden in several ways. We look for all of them.
export function makeNeedles(values) {
  const out = [];
  const add = (enc, s) => { if (s && s.length >= 6 && !out.some(o => o.s === s)) out.push({ enc, s }); };
  for (const v of values) {
    add('plain text', v); add('URL-encoded', encodeURIComponent(v)); add('URL-encoded', new URLSearchParams({ x: v }).toString().slice(2)); add('URL-encoded', [...Buffer.from(v)].map(c => '%' + c.toString(16).padStart(2, '0')).join('')); add('URL-encoded', encodeURIComponent(v).replace(/%20/g, '+'));
    const b = Buffer.from(v);
    add('base64', b.toString('base64')); add('base64', b.toString('base64').replace(/=+$/, '')); add('base64', b.toString('base64url'));
    add('hex', b.toString('hex'));
    for (const form of new Set([v, v.toLowerCase()])) for (const h of ['md5', 'sha1', 'sha256']) add(`${h} hash`, crypto.createHash(h).update(form).digest('hex'));
  }
  return out;
}
export function findBait(hay, baits) {
  if (!hay) return [];
  const low = hay.toLowerCase(); const hits = [];
  for (const b of baits) {
    for (const n of b.needles) {
      const isHex = /^[0-9a-f]+$/.test(n.s);
      if (isHex ? low.includes(n.s) : hay.includes(n.s)) { hits.push({ key: b.key, enc: n.enc }); break; }
    }
  }
  return hits;
}
