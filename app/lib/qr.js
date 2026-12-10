// Reads a QR code from a picture so the hidden link can be checked ("quishing" defence).
// Uses the same installed Chrome as the scanner: the picture is drawn on a canvas and decoded with jsQR. Nothing is visited here.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { launchBrowser } from './scan.js';
import { analyzeLink } from './linkintel.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const JSQR = path.resolve(here, '..', 'node_modules', 'jsqr', 'dist', 'jsQR.js');
const MIME = { png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp', bmp: 'image/bmp' };

export async function readQr(file, ext = 'png') {
  const size = fs.statSync(file).size; if (size > 15 * 1024 * 1024) return { found: false, skipped: 'picture is too big to scan for a QR code' };
  const mime = MIME[ext] || 'image/png';
  const dataUrl = `data:${mime};base64,${fs.readFileSync(file).toString('base64')}`;
  const browser = await launchBrowser();
  try {
    const page = await browser.newPage({ javaScriptEnabled: true });
    await page.setContent('<canvas id=c></canvas>'); await page.addScriptTag({ path: JSQR });
    const out = await page.evaluate(async (src) => {
      const img = new Image(); img.src = src; try { await img.decode(); } catch { return { error: 'The picture could not be opened.' }; }
      const tries = [1, 0.5, 2];
      for (const k of tries) {
        let w = Math.round(img.naturalWidth * k), h = Math.round(img.naturalHeight * k); const big = Math.max(w, h); if (big > 2400) { w = Math.round(w * 2400 / big); h = Math.round(h * 2400 / big); } if (w < 40 || h < 40) continue;
        const c = document.getElementById('c'); c.width = w; c.height = h; const g = c.getContext('2d', { willReadFrequently: true }); g.fillStyle = '#fff'; g.fillRect(0, 0, w, h); g.drawImage(img, 0, 0, w, h);
        const r = jsQR(g.getImageData(0, 0, w, h).data, w, h, { inversionAttempts: 'attemptBoth' }); if (r && r.data) return { text: r.data };
      }
      return { text: null };
    }, dataUrl);
    if (out.error) return { found: false, skipped: out.error };
    return out.text ? { found: true, text: out.text.slice(0, 2000) } : { found: false };
  } finally { await browser.close().catch(() => {}); }
}

// Turn what the QR contains into plain findings. A QR link is never visited here; the caller can send it to the safe room.
export function describeQr(q) {
  if (!q || !q.found) return null;
  const t = q.text.trim(); const out = { text: t, kind: 'text', url: null, flags: [] };
  let u = null; try { u = new URL(/^[a-z][a-z0-9+.-]*:/i.test(t) ? t : (/^[\w.-]+\.[a-z]{2,}(\/|$)/i.test(t) ? 'https://' + t : '')); } catch {}
  if (u && /^https?:$/.test(u.protocol)) {
    out.kind = 'link'; out.url = u.toString(); const li = analyzeLink(out.url); out.link = { host: li.host, registrable: li.registrable, signals: li.signals, lookalike: li.lookalike };
    const bad = li.signals.filter(s => ['LI-LOOKALIKE', 'LI-IP-HOST', 'LI-SHORT', 'LI-USERINFO', 'LI-PUNY', 'LI-TLD'].includes(s.id));
    const many = li.signals.length >= 2 ? li.signals : [];
    const why = bad.length ? bad : many;
    if (why.length) out.flags.push({ id: 'QR-SUSPECT-LINK', rule: 'QR-SUSPECT-LINK', severity: 'warn', level: 'inferred', title: 'The QR code hides a link that looks suspicious', detail: why.map(s => s.title).join('; ') + '. Do not scan it with your phone camera. Check it in the safe room first.' });
    else out.flags.push({ id: 'QR-LINK', rule: 'QR-LINK', severity: 'info', level: 'observed', title: 'This picture contains a QR code with a link', detail: out.url });
  } else if (u && /^(upi|bitcoin|ethereum|wa|tel|sms|smsto|mailto|intent|market|whatsapp):/i.test(u.protocol + '')) {
    out.kind = 'action'; out.flags.push({ id: 'QR-ACTION', rule: 'QR-ACTION', severity: 'warn', level: 'observed', title: `The QR code triggers an action (${u.protocol.replace(':', '')}), not a normal web page`, detail: t.slice(0, 160) + '. Payment, call, message and app-install codes can move money or install things the moment they are opened.' });
  } else out.flags.push({ id: 'QR-TEXT', rule: 'QR-TEXT', severity: 'info', level: 'observed', title: 'This picture contains a QR code with text', detail: t.slice(0, 160) });
  return out;
}
