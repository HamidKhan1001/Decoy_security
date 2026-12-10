// Download check for pictures, audio, video, documents, archives and programs.
// The file is only READ. It is never opened, played, decoded, installed or run.
// We check what the file REALLY is (its first bytes), whether it hides something,
// whether its structure is broken, and what private data it carries (e.g. GPS in a photo).
// Honest limit: this is NOT a virus scanner. No signature database, no sandbox execution.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import { pipeline } from 'node:stream/promises';
import { Readable } from 'node:stream';
import { triageFile, LAB_MARKER } from './files.js';
import { validateTargetUrl } from './safety.js';

const EICAR = 'EICAR-STANDARD-' + 'ANTIVIRUS-TEST-FILE';
const MAX_READ = 60 * 1024 * 1024;

const EXT_KIND = {};
for (const e of 'jpg jpeg jpe jfif png gif webp bmp ico tif tiff heic heif avif svg'.split(' ')) EXT_KIND[e] = 'image';
for (const e of 'mp3 wav ogg oga flac m4a aac amr mid midi wma opus'.split(' ')) EXT_KIND[e] = 'audio';
for (const e of 'mp4 m4v mov mkv webm avi flv wmv 3gp mpg mpeg ogv'.split(' ')) EXT_KIND[e] = 'video';
for (const e of 'pdf doc docx xls xlsx ppt pptx rtf odt ods odp txt csv'.split(' ')) EXT_KIND[e] = 'document';
for (const e of 'zip rar 7z gz tgz tar bz2 xz'.split(' ')) EXT_KIND[e] = 'archive';
for (const e of 'exe msi scr dll bat cmd ps1 vbs js jar apk xapk dmg pkg sh lnk hta iso deb rpm com cpl'.split(' ')) EXT_KIND[e] = 'program';
const MEDIA_LIKE = new Set(['image', 'audio', 'video', 'document']);
const MIME_KIND = m => /^image\//.test(m) ? 'image' : /^audio\//.test(m) ? 'audio' : /^video\//.test(m) ? 'video' : /pdf|msword|officedocument|text\/plain|rtf/.test(m) ? 'document' : null;

function sniff(b) {
  const s = (o, l) => b.subarray(o, o + l).toString('latin1');
  const n = b.length;
  if (n === 0) return { kind: 'empty', label: 'empty file' };
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return { kind: 'image', fmt: 'jpeg', label: 'JPEG picture' };
  if (s(0, 8) === '\x89PNG\r\n\x1a\n') return { kind: 'image', fmt: 'png', label: 'PNG picture' };
  if (s(0, 6) === 'GIF87a' || s(0, 6) === 'GIF89a') return { kind: 'image', fmt: 'gif', label: 'GIF picture' };
  if (s(0, 4) === 'RIFF' && s(8, 4) === 'WEBP') return { kind: 'image', fmt: 'webp', label: 'WebP picture' };
  if (s(0, 4) === 'RIFF' && s(8, 4) === 'WAVE') return { kind: 'audio', fmt: 'wav', label: 'WAV audio' };
  if (s(0, 4) === 'RIFF' && s(8, 4) === 'AVI ') return { kind: 'video', fmt: 'avi', label: 'AVI video' };
  if (s(0, 2) === 'BM' && [12, 40, 108, 124].includes(b.readUInt32LE(14))) return { kind: 'image', fmt: 'bmp', label: 'BMP picture' };
  if (n > 4 && b[0] === 0 && b[1] === 0 && b[2] === 1 && b[3] === 0) return { kind: 'image', fmt: 'ico', label: 'icon image' };
  if (s(0, 4) === 'II*\0' || s(0, 4) === 'MM\0*') return { kind: 'image', fmt: 'tiff', label: 'TIFF picture' };
  if (s(4, 4) === 'ftyp') {
    const brand = s(8, 4);
    if (/^(heic|heix|hevc|mif1|msf1)/.test(brand)) return { kind: 'image', fmt: 'heic', label: 'HEIC picture' };
    if (brand === 'avif') return { kind: 'image', fmt: 'avif', label: 'AVIF picture' };
    if (brand === 'M4A ' || brand === 'M4B ') return { kind: 'audio', fmt: 'mp4', label: 'M4A audio' };
    if (brand === 'qt  ') return { kind: 'video', fmt: 'mp4', label: 'QuickTime video' };
    return { kind: 'video', fmt: 'mp4', label: `MP4-family video (${brand.trim()})` };
  }
  if (b[0] === 0x1a && b[1] === 0x45 && b[2] === 0xdf && b[3] === 0xa3) return { kind: 'video', fmt: 'mkv', label: 'Matroska/WebM video' };
  if (s(0, 3) === 'FLV') return { kind: 'video', fmt: 'flv', label: 'Flash video (FLV)' };
  if (s(0, 4) === 'OggS') return { kind: 'audio', fmt: 'ogg', label: 'Ogg audio/video' };
  if (s(0, 4) === 'fLaC') return { kind: 'audio', fmt: 'flac', label: 'FLAC audio' };
  if (s(0, 4) === 'MThd') return { kind: 'audio', fmt: 'midi', label: 'MIDI music' };
  if (s(0, 5) === '#!AMR') return { kind: 'audio', fmt: 'amr', label: 'AMR audio' };
  if (s(0, 3) === 'ID3' || (b[0] === 0xff && (b[1] & 0xe0) === 0xe0 && (b[1] & 0x06) !== 0)) return { kind: 'audio', fmt: 'mp3', label: 'MP3/AAC audio' };
  if (s(0, 4) === '%PDF') return { kind: 'document', fmt: 'pdf', label: 'PDF document' };
  if (s(0, 5) === '{\\rtf') return { kind: 'document', fmt: 'rtf', label: 'RTF document' };
  if (b[0] === 0xd0 && b[1] === 0xcf && b[2] === 0x11 && b[3] === 0xe0) return { kind: 'document', fmt: 'ole', label: 'old Office document (OLE)' };
  if (s(0, 4) === 'PK\x03\x04' || s(0, 4) === 'PK\x05\x06') return { kind: 'archive', fmt: 'zip', label: 'ZIP archive (APK, JAR, DOCX… are ZIPs)' };
  if (s(0, 4) === 'Rar!') return { kind: 'archive', fmt: 'rar', label: 'RAR archive' };
  if (b[0] === 0x37 && b[1] === 0x7a && b[2] === 0xbc && b[3] === 0xaf) return { kind: 'archive', fmt: '7z', label: '7-Zip archive' };
  if (b[0] === 0x1f && b[1] === 0x8b) return { kind: 'archive', fmt: 'gz', label: 'gzip archive' };
  if (s(0, 2) === 'MZ') return { kind: 'program', fmt: 'pe', label: 'Windows program (EXE/DLL)' };
  if (s(0, 4) === '\x7fELF') return { kind: 'program', fmt: 'elf', label: 'Linux/Android native program (ELF)' };
  if ([0xfeedface, 0xfeedfacf, 0xcafebabe, 0xcffaedfe].includes(b.readUInt32BE(0))) return { kind: 'program', fmt: 'macho', label: 'macOS program or Java class' };
  if (s(0, 2) === '#!') return { kind: 'program', fmt: 'script', label: 'script' };
  const head = s(0, Math.min(n, 1024)).replace(/^﻿|^\xEF\xBB\xBF/, '').trimStart().toLowerCase();
  if (/^(<\?xml[^>]*>\s*)?(<!--[\s\S]*?-->\s*)?<svg[\s>]/.test(head) || (head.startsWith('<?xml') && head.includes('<svg'))) return { kind: 'image', fmt: 'svg', label: 'SVG picture (it is text, can contain code)' };
  if (/^(<!doctype html|<html|<head|<body|<script)/.test(head)) return { kind: 'web', fmt: 'html', label: 'web page (HTML)' };
  if (/^[\x09\x0a\x0d\x20-\x7e]+$/.test(s(0, Math.min(n, 512)))) return { kind: 'text', fmt: 'text', label: 'plain text' };
  return { kind: 'unknown', label: 'unrecognised data' };
}

// ---- small readers ----
function jpegInfo(b) { // dimensions, end offset, EXIF (GPS, camera)
  let i = 2, w = 0, h = 0, exif = null, eoi = -1;
  while (i + 4 < b.length) {
    if (b[i] !== 0xff) { i++; continue; }
    const m = b[i + 1]; if (m === 0xff) { i++; continue; }
    if (m === 0xd9) { eoi = i + 2; break; }
    if (m === 0xd8 || (m >= 0xd0 && m <= 0xd7) || m === 0x01) { i += 2; continue; }
    const len = b.readUInt16BE(i + 2);
    if (m === 0xe1 && b.toString('latin1', i + 4, i + 10) === 'Exif\0\0' && !exif) exif = parseExif(b.subarray(i + 10, i + 2 + len));
    if ((m >= 0xc0 && m <= 0xcf) && ![0xc4, 0xc8, 0xcc].includes(m)) { h = b.readUInt16BE(i + 5); w = b.readUInt16BE(i + 7); }
    if (m === 0xda) { // image data: find EOI by scanning from the end for FFD9 (cheap, good enough)
      const last = b.lastIndexOf(Buffer.from([0xff, 0xd9])); eoi = last >= 0 ? last + 2 : -1; break;
    }
    i += 2 + len;
  }
  return { w, h, exif, end: eoi };
}
function parseExif(t) {
  try {
    const le = t.toString('latin1', 0, 2) === 'II'; const u16 = o => le ? t.readUInt16LE(o) : t.readUInt16BE(o), u32 = o => le ? t.readUInt32LE(o) : t.readUInt32BE(o);
    const ifd = o => { const n = u16(o), out = {}; for (let k = 0; k < n; k++) { const e = o + 2 + k * 12; out[u16(e)] = { type: u16(e + 2), count: u32(e + 4), off: e + 8 }; } return out; };
    const str = e => { const o = e.count > 4 ? u32(e.off) : e.off; return t.toString('latin1', o, o + e.count).replace(/\0.*$/, '').trim(); };
    const rat = (e, n) => { const o = u32(e.off); const r = []; for (let k = 0; k < n; k++) r.push(u32(o + k * 8) / (u32(o + k * 8 + 4) || 1)); return r; };
    const i0 = ifd(u32(4)); const out = {};
    if (i0[0x010f]) out.make = str(i0[0x010f]); if (i0[0x0110]) out.model = str(i0[0x0110]); if (i0[0x0132]) out.taken = str(i0[0x0132]);
    if (i0[0x8825]) {
      const g = ifd(u32(i0[0x8825].off)); out.hasGps = true;
      if (g[2] && g[4] && g[1] && g[3]) {
        const la = rat(g[2], 3), lo = rat(g[4], 3); const ref = e => t.toString('latin1', e.off, e.off + 1);
        out.lat = +((la[0] + la[1] / 60 + la[2] / 3600) * (ref(g[1]) === 'S' ? -1 : 1)).toFixed(5); out.lon = +((lo[0] + lo[1] / 60 + lo[2] / 3600) * (ref(g[3]) === 'W' ? -1 : 1)).toFixed(5);
      }
    }
    return out;
  } catch { return null; }
}
function pngInfo(b) { // dims + chunk walk (detect truncation, appended data, big text chunks)
  const w = b.readUInt32BE(16), h = b.readUInt32BE(20); let i = 8, end = -1, text = 0, chunks = 0, bad = false;
  while (i + 12 <= b.length) {
    const len = b.readUInt32BE(i), type = b.toString('latin1', i + 4, i + 8); chunks++;
    if (!/^[A-Za-z]{4}$/.test(type) || i + 12 + len > b.length) { bad = true; break; }
    if (['tEXt', 'iTXt', 'zTXt'].includes(type)) text += len;
    i += 12 + len; if (type === 'IEND') { end = i; break; }
  }
  return { w, h, end, text, bad: bad || end < 0 };
}
function mp4Info(b) {
  let i = 0, ftyp = false, moov = null, mdat = false, bad = false, last = 0;
  while (i + 8 <= b.length) {
    let size = b.readUInt32BE(i); const type = b.toString('latin1', i + 4, i + 8); let hdr = 8;
    if (size === 1) { if (i + 16 > b.length) { bad = true; break; } size = Number(b.readBigUInt64BE(i + 8)); hdr = 16; } else if (size === 0) size = b.length - i;
    if (!/^[\x20-\x7e]{4}$/.test(type) || size < hdr) { bad = true; break; }
    if (type === 'ftyp') ftyp = true; if (type === 'mdat') mdat = true; if (type === 'moov') moov = [i + hdr, Math.min(i + size, b.length)];
    last = Math.min(i + size, b.length); if (i + size > b.length) { bad = i + size > b.length + 0 ? 'cut' : false; break; } i += size;
  }
  let dur = null, vid = false, snd = false;
  if (moov) {
    const m = b.subarray(moov[0], moov[1]); const k = m.indexOf('mvhd');
    if (k >= 0 && k + 24 < m.length) { const ver = m[k + 4]; try { const ts = m.readUInt32BE(k + (ver ? 24 : 16)); const d = ver ? Number(m.readBigUInt64BE(k + 28)) : m.readUInt32BE(k + 20); if (ts) dur = d / ts; } catch {} }
    vid = m.indexOf('vide') >= 0; snd = m.indexOf('soun') >= 0;
  }
  return { ftyp, moov: !!moov, mdat, bad, dur, vid, snd, trailing: b.length - last };
}
function wavInfo(b) {
  const riff = b.readUInt32LE(4) + 8; let byteRate = 0, data = 0, i = 12;
  while (i + 8 <= b.length) { const id = b.toString('latin1', i, i + 4), len = b.readUInt32LE(i + 4); if (id === 'fmt ' && i + 20 <= b.length) byteRate = b.readUInt32LE(i + 16); if (id === 'data') { data = len; break; } i += 8 + len + (len & 1); }
  return { riff, dur: byteRate && data ? data / byteRate : null, mismatch: riff !== b.length };
}
function zipList(b) { // central directory
  const sig = Buffer.from([0x50, 0x4b, 0x05, 0x06]); const e = b.lastIndexOf(sig); if (e < 0) return null;
  const n = b.readUInt16LE(e + 10); let o = b.readUInt32LE(e + 16); const out = [];
  for (let k = 0; k < n && o + 46 <= b.length && b.readUInt32LE(o) === 0x02014b50; k++) {
    const flags = b.readUInt16LE(o + 8), comp = b.readUInt32LE(o + 20), unc = b.readUInt32LE(o + 24), nl = b.readUInt16LE(o + 28), xl = b.readUInt16LE(o + 30), cl = b.readUInt16LE(o + 32);
    out.push({ name: b.toString('utf8', o + 46, o + 46 + nl), enc: !!(flags & 1), comp, unc }); o += 46 + nl + xl + cl;
  }
  return { entries: out, count: n };
}

const SIG = [
  [/This program cannot be run in DOS mode/, 'PE', 'a Windows program'],
  [/<\?php/, 'PHP', 'PHP code'],
  [/<script[\s>]/i, 'JS', 'a <script> tag'],
  [/powershell(\.exe)?\s+-/i, 'PS', 'a PowerShell command'],
  [/WScript\.Shell/, 'WS', 'Windows script host code'],
  [/cmd(\.exe)?\s+\/c\s/i, 'CMD', 'a command-line instruction'],
];
const RISKY_IN_ZIP = /\.(exe|scr|bat|cmd|ps1|vbs|js|jar|apk|lnk|hta|msi|dll|com|cpl|sh)$/i;

export async function checkMedia(file, name, claimedMime) {
  const st = fs.statSync(file), size = st.size;
  const buf = fs.readFileSync(file).subarray(0, MAX_READ);
  const truncated = size > MAX_READ;
  const sha256 = crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
  const det = sniff(buf); const ext = path.extname(name || '').slice(1).toLowerCase();
  const claimedKind = EXT_KIND[ext] || MIME_KIND(String(claimedMime || '').toLowerCase()) || null;
  const flags = []; const meta = {};
  let n = 0; const add = (id, severity, title, detail, level = 'observed') => { if (severity === 'block' && level !== 'observed') throw new Error('Rule bug: BLOCK needs OBSERVED evidence'); flags.push({ id, rule: id, severity, level, title, detail }); };
  const mediaClaim = MEDIA_LIKE.has(claimedKind);
  const text = buf.length <= 40 * 1024 * 1024 ? buf.toString('latin1') : buf.subarray(0, 40 * 1024 * 1024).toString('latin1');

  // 0. test signatures
  if (text.includes(LAB_MARKER)) add('FILE-TESTSIG', 'block', "Contains this tool's harmless TEST virus signature", 'This marker only exists in the built-in test files. It proves the checker reads file contents.');
  if (text.includes(EICAR)) add('FILE-EICAR', 'block', 'Contains the standard anti-virus TEST string (EICAR)', 'EICAR is a harmless industry test file. Real viruses are not EICAR, but every scanner must react to it.');

  // 1. what is it really vs what does the name claim
  if (det.kind === 'empty') add('FILE-EMPTY', 'warn', 'The file is empty (0 bytes)', 'The download probably failed.');
  if (det.kind === 'program' && (mediaClaim || claimedKind === 'archive')) add('MEDIA-DISGUISED', 'block', `A program is pretending to be ${claimedKind === 'image' ? 'a picture' : claimedKind === 'audio' ? 'a sound file' : claimedKind === 'video' ? 'a video' : 'a ' + claimedKind}`, `"${name}" is named like ${claimedKind} (.${ext || claimedMime}), but its first bytes show it is a ${det.label}. Opening it could run it.`);
  else if (det.kind === 'web' && mediaClaim) add('MEDIA-IS-WEBPAGE', 'warn', `It is a web page, not ${claimedKind === 'image' ? 'a picture' : 'the ' + claimedKind + ' you expected'}`, 'Often a failed download (login or error page) or a trick. Do not open it as a file.');
  else if (claimedKind && det.kind !== 'unknown' && det.kind !== claimedKind && !(claimedKind === 'document' && ['archive', 'text', 'web'].includes(det.kind)) && !(claimedKind === 'archive' && det.kind === 'program') && !(claimedKind === 'program')) {
    add('MEDIA-KIND-DIFFERS', mediaClaim && ['image', 'audio', 'video'].includes(det.kind) && det.kind !== claimedKind ? 'warn' : 'info', `The name says ${claimedKind}, the content is ${det.label}`, 'The file ending does not match what is inside. Harmless mistakes happen, so this is only a note unless the content is also risky.');
  } else if (claimedKind && ['image', 'audio', 'video'].includes(claimedKind) && det.kind === 'unknown') add('MEDIA-UNRECOGNISED', 'warn', `Named as ${claimedKind}, but the content is not recognisable ${claimedKind} data`, 'It may be damaged, encrypted, or a disguised file. We could not confirm what it is.');
  else if (det.fmt && ext && claimedKind === det.kind && det.fmt !== ext && !{ jpeg: ['jpg', 'jpeg', 'jpe', 'jfif'], tiff: ['tif', 'tiff'], mp3: ['mp3', 'aac', 'm4a'], mp4: ['mp4', 'm4v', 'mov', 'm4a', '3gp', 'heic'], mkv: ['mkv', 'webm'], ogg: ['ogg', 'oga', 'ogv', 'opus'], heic: ['heic', 'heif'], ole: ['doc', 'xls', 'ppt'], zip: ['docx', 'xlsx', 'pptx'], text: ['txt', 'csv'] }[det.fmt]?.includes(ext) && det.fmt !== ext) add('MEDIA-FORMAT-NOTE', 'info', `Named .${ext} but it is really ${det.label}`, 'Usually harmless (a renamed file).');
  if (/\.(pdf|jpe?g|png|gif|docx?|xlsx?|txt|mp4|mp3|mov|wav)\.(exe|apk|scr|bat|cmd|js|vbs|jar|msi|hta|lnk)$/i.test(name || '')) add('FILE-DOUBLEEXT', 'warn', 'Double file ending', `"${name}" looks like a document or media file but ends like a program.`);

  // 2. hidden or appended code
  const hits = SIG.filter(([re]) => re.test(text));
  if (['image', 'audio', 'video', 'document', 'text'].includes(det.kind) || det.kind === 'unknown') {
    for (const [, id, label] of hits) {
      if (det.fmt === 'svg' || det.fmt === 'html') continue;
      if (id === 'PE') add('MEDIA-HIDDEN-PE', 'block', `A Windows program is hidden inside this ${det.label}`, `The file contains ${label} inside it. A normal ${det.kind} never contains one. This is a known way to smuggle malware past filters.`);
      else if (det.kind !== 'text' && det.fmt !== 'pdf' && det.fmt !== 'ole') add('MEDIA-HIDDEN-CODE', 'warn', `Hidden code inside this ${det.label}: ${label}`, 'Pictures, sound and video do not need code. It may be harmless text in the metadata, or an attempt to hide a script.');
    }
  }

  // 3. per format
  if (det.fmt === 'jpeg') {
    const j = jpegInfo(buf); meta.width = j.w; meta.height = j.h;
    if (j.w && j.h && j.w * j.h > 150e6) add('IMG-BOMB', 'warn', 'Enormous picture size', `${j.w}×${j.h} pixels. Such files can freeze or crash viewers ("decompression bomb").`);
    if (j.end > 0 && size - j.end > 512) { const tail = buf.subarray(j.end).toString('latin1'); add('MEDIA-APPENDED', /PK\x03\x04|MZ|<script|<\?php/.test(tail) ? 'warn' : 'info', `${size - j.end} extra bytes after the end of the picture`, 'Data after the picture ends is invisible to viewers. Sometimes it is a camera thumbnail or an editor note; sometimes hidden content.'); }
    if (j.exif) { meta.camera = [j.exif.make, j.exif.model].filter(Boolean).join(' ') || null; meta.taken = j.exif.taken || null;
      if (j.exif.hasGps) { meta.gps = j.exif.lat != null ? { lat: j.exif.lat, lon: j.exif.lon } : true; add('MEDIA-GPS', 'info', 'This photo contains the GPS location where it was taken', j.exif.lat != null ? `Coordinates ${j.exif.lat}, ${j.exif.lon}. If you share this file, people can see where it was taken. Many apps strip this; some do not.` : 'Location data is present. If you share this file, people can see where it was taken.'); } }
  } else if (det.fmt === 'png') {
    const p = pngInfo(buf); meta.width = p.w; meta.height = p.h;
    if (p.w * p.h > 150e6) add('IMG-BOMB', 'warn', 'Enormous picture size', `${p.w}×${p.h} pixels. Such files can freeze or crash viewers.`);
    if (p.bad) add('MEDIA-BROKEN', 'warn', 'The PNG structure is damaged or cut off', 'The file ends before it is complete. The download may be incomplete or the file tampered with.');
    else if (size - p.end > 16) { const tail = buf.subarray(p.end).toString('latin1'); add('MEDIA-APPENDED', /PK\x03\x04|MZ|<script|<\?php/.test(tail) ? 'warn' : 'info', `${size - p.end} extra bytes after the end of the picture`, 'Data after the picture ends is invisible to viewers. It can be a way to hide content.'); }
    if (p.text > 20000) add('IMG-BIGTEXT', 'info', 'Large hidden text inside the picture metadata', `${p.text} bytes of text are stored in the picture's metadata.`);
  } else if (det.fmt === 'gif') { meta.width = buf.readUInt16LE(6); meta.height = buf.readUInt16LE(8); }
  else if (det.fmt === 'svg') {
    const active = []; if (/<script[\s>]/i.test(text)) active.push('a <script> tag'); if (/\son[a-z]+\s*=/i.test(text)) active.push('event handlers (onload=…)'); if (/javascript:/i.test(text)) active.push('a javascript: link'); if (/<foreignObject/i.test(text)) active.push('embedded HTML (foreignObject)'); if (/<(iframe|embed|object)\b/i.test(text)) active.push('an embedded frame/object');
    if (active.length) add('SVG-ACTIVE', 'warn', 'This SVG picture contains active code', `Contains ${active.join(', ')}. Opened directly in a browser, an SVG can run scripts. Open it only inside a viewer you trust.`);
    if (/(href|src)\s*=\s*["']https?:\/\//i.test(text)) add('SVG-REMOTE', 'info', 'This SVG loads something from the internet', 'Remote content can be used to track that you opened the file.');
  } else if (det.fmt === 'mp4') {
    const m = mp4Info(buf); meta.durationSec = m.dur != null ? +m.dur.toFixed(1) : null; meta.tracks = [m.vid ? 'video' : null, m.snd ? 'audio' : null].filter(Boolean).join(' + ') || null;
    if (!m.ftyp) add('MEDIA-BROKEN', 'warn', 'MP4 header missing', 'The file does not start like a proper MP4 file.');
    if (m.ftyp && !m.moov) add('MEDIA-INCOMPLETE', 'warn', 'Video index (moov) is missing', 'The file cannot play normally. Most often the download was cut off. Check the file size against the source.');
    if (m.bad === 'cut' || (m.ftyp && m.moov && m.bad === true)) add('MEDIA-BROKEN', 'warn', 'The video structure is damaged or cut off', 'A part of the file is missing or corrupted.');
    else if (m.trailing > 4096) add('MEDIA-APPENDED', 'info', `${m.trailing} extra bytes after the last video section`, 'Unexpected trailing data.');
  } else if (det.fmt === 'wav') {
    const w = wavInfo(buf); meta.durationSec = w.dur != null ? +w.dur.toFixed(1) : null;
    if (w.mismatch) add('MEDIA-SIZE-MISMATCH', w.riff < size ? 'warn' : 'info', w.riff < size ? `${size - w.riff} extra bytes after the end of the audio` : 'The audio file is shorter than its header says', w.riff < size ? 'Data after the sound ends is invisible to players. It can be a way to hide content.' : 'The download may be incomplete.');
  } else if (det.fmt === 'pdf') {
    const hasJs = /\/(JavaScript|JS)\b/.test(text), launch = /\/Launch\b/.test(text), open = /\/OpenAction\b/.test(text), emb = /\/EmbeddedFile\b/.test(text), enc = /\/Encrypt\b/.test(text);
    if (launch) add('PDF-LAUNCH', 'warn', 'The PDF can launch a program', 'It contains a "Launch" action. Normal documents do not need this.');
    if (hasJs) add('PDF-JS', 'warn', 'The PDF contains JavaScript', 'Used by some forms, but also by many malicious PDFs.');
    if (emb) add('PDF-EMBEDDED', 'info', 'The PDF carries an embedded file', 'Files can be hidden inside PDFs. Check before opening attachments.');
    if (open && !hasJs && !launch) add('PDF-OPENACTION', 'info', 'The PDF runs an action when opened', 'Often harmless (jump to a page).');
    if (enc) add('PDF-ENCRYPTED', 'info', 'The PDF is encrypted', 'We cannot see inside encrypted files.', 'not_verified');
    if (!/%%EOF\s*$/.test(text.slice(-64))) add('MEDIA-INCOMPLETE', 'info', 'The PDF does not end properly', 'It may be incomplete or have data appended.');
  } else if (det.fmt === 'ole') {
    if (/(VBA|_VBA_PROJECT|Macros)/.test(text)) add('DOC-MACRO', 'warn', 'The old Office file contains macros', 'Macros are small programs inside documents and a classic way to spread malware. Do not "Enable content" unless you trust the sender.');
  } else if (det.fmt === 'zip') {
    const z = zipList(buf);
    if (z) {
      const names = z.entries.map(e => e.name); const total = z.entries.reduce((s, e) => s + e.unc, 0), comp = z.entries.reduce((s, e) => s + e.comp, 0);
      meta.entries = z.count; meta.uncompressedBytes = total;
      const apk = names.includes('AndroidManifest.xml') && names.some(x => /^classes\d*\.dex$/.test(x));
      const ooxml = names.includes('[Content_Types].xml');
      meta.zipKind = apk ? 'Android app (APK)' : names.includes('META-INF/MANIFEST.MF') ? 'Java package (JAR)' : ooxml ? 'Office document (OOXML)' : 'ZIP archive';
      if (apk && claimedKind !== 'program' && ext !== 'apk' && ext !== 'xapk') add('MEDIA-DISGUISED', 'block', `An Android app is pretending to be a${/^[aeiou]/.test(claimedKind || '') ? 'n' : ''} ${claimedKind || ext || 'file'}`, `"${name}" is really an Android app (it contains AndroidManifest.xml and code). Installing it could give it control of your phone.`);
      if (ooxml && names.some(x => /vbaProject\.bin$/.test(x))) add('DOC-MACRO', 'warn', 'The Office document contains macros', 'Macros are small programs inside documents. Do not enable them unless you trust the sender.');
      if (ooxml && z.entries.some(e => /\/(externalLinks|oleObject)/i.test(e.name) || /\.(exe|bat|js|vbs)$/i.test(e.name))) add('DOC-EMBED', 'info', 'The Office document embeds linked or object content', 'Check before clicking inside it.');
      const risky = names.filter(x => RISKY_IN_ZIP.test(x) && !/\/$/.test(x));
      if (!apk && !ooxml && risky.length) add('ZIP-PROGRAMS', mediaClaim ? 'warn' : 'info', `${risky.length} program file${risky.length > 1 ? 's' : ''} inside the archive`, `Examples: ${risky.slice(0, 4).join(', ')}. Archives are a common way to deliver programs. Extract only if you expect them.`);
      if (names.some(x => /(^|\/)\.\.(\/|\\)|^\/|^[A-Za-z]:[\\/]/.test(x))) add('ZIP-TRAVERSAL', 'warn', 'The archive tries to write outside its folder', 'Some entries use "../" or absolute paths. Some unpackers would put files in places like your Startup folder.');
      if (names.some(x => /\.(pdf|jpe?g|png|docx?|xlsx?|txt|mp4|mp3)\.(exe|scr|bat|cmd|js|vbs|lnk)$/i.test(x))) add('ZIP-DOUBLEEXT', 'warn', 'A file inside has a double ending', 'For example "invoice.pdf.exe". It looks like a document but is a program.');
      if (z.entries.some(e => e.enc)) add('ZIP-ENCRYPTED', 'info', 'Some files inside are password-protected', 'We cannot see inside them. Attackers use passwords to hide files from scanners.', 'not_verified');
      if (total > 2e9 && comp && total / comp > 100) add('ZIP-BOMB', 'warn', 'Possible "zip bomb"', `Unpacks to ${(total / 1e9).toFixed(1)} GB from ${(comp / 1e6).toFixed(1)} MB. Opening it may fill your disk.`);
    } else add('ZIP-UNREADABLE', 'info', 'The ZIP structure could not be read', 'It may be cut off or damaged.', 'not_verified');
  } else if (det.fmt === 'rar' || det.fmt === '7z' || det.fmt === 'gz') add('ARCHIVE-NOT-OPENED', 'info', `${det.label}: contents not inspected`, 'We only list the contents of ZIP files. Extract with care.', 'not_verified');
  else if (det.fmt === 'html') add('FILE-HTML', /<script[\s>]/i.test(text) ? 'warn' : 'info', /<script[\s>]/i.test(text) ? 'A web page with scripts' : 'A web page file', 'HTML files can run code when opened in a browser. "Invoice.html" attachments are a common phishing method.');
  else if (det.kind === 'program') add('FILE-PROGRAM', 'info', `This is a program: ${det.label}`, 'Running programs from unknown sources is risky. This check cannot tell if it is harmful.', 'observed');

  // 4. size sanity
  if (!['empty'].includes(det.kind) && size < 200 && ['video', 'audio'].includes(claimedKind)) add('MEDIA-TINY', 'info', 'Very small for a ' + claimedKind + ' file', `Only ${size} bytes. A real ${claimedKind} is usually much larger.`);
  if (truncated) add('FILE-BIG', 'info', 'Large file: only the first 60 MB were inspected', 'Everything after that point was not checked.', 'not_verified');

  // 5. merge the generic triage (APK permissions, signer, SDKs, etc.)
  let apk = null;
  try {
    const t = await triageFile(file, name || 'file');
    for (const f of t.flags) if (!flags.some(x => x.id === f.id || (x.id.startsWith('MEDIA-') && f.id === 'FILE-DOUBLEEXT'))) flags.push({ rule: f.id, ...f });
    apk = t.apk || null;
  } catch {}

  const blocks = flags.filter(f => f.severity === 'block'), warns = flags.filter(f => f.severity === 'warn');
  const decision = blocks.length ? 'BLOCK' : warns.length ? 'WARN' : 'ALLOW';
  const reason = blocks[0] ? blocks[0].title : warns[0] ? warns[0].title : `Nothing wrong was found in the checks we run on this ${det.label || 'file'}.`;
  const advice = blocks.length ? ['Do not open this file.', 'Delete it from your Downloads folder and empty the bin.', 'If someone sent it to you, tell them their account may be hacked.']
    : warns.length ? ['Open it only if you trust the person who sent it.', 'Be extra careful with "enable content" or "enable macros" prompts.', 'If unsure, delete it.']
    : ['This does not mean the file is safe. It means these specific checks found nothing.', 'Keep your phone and computer updated.'];
  return {
    name: name || 'file', size, sha256, detected: { kind: det.kind, label: det.label, fmt: det.fmt }, claimed: { ext: ext || null, kind: claimedKind, mime: claimedMime || null }, meta, flags, apk,
    verdict: { decision, reason, advice, counts: { block: blocks.length, warn: warns.length, info: flags.length - blocks.length - warns.length }, policy: 'BLOCK requires OBSERVED evidence. ALLOW means "these checks found nothing", never "safe".' },
    limitations: [
      'This is NOT a virus scanner: no signature database, and the file is never opened, played or run.',
      'We check what the file is, hidden code, broken structure and private data. A clean result does not prove the file is harmless.',
      'Pictures, audio and video are not decoded, so exploits aimed at a specific player cannot be seen.',
      'Encrypted or password-protected content cannot be inspected.',
    ],
    truncated,
  };
}

// ---- download a URL safely for checking (used when the extension cannot upload the file itself) ----
export async function fetchForCheck(rawUrl, dir, { maxBytes = 200 * 1024 * 1024, timeoutMs = 60000 } = {}) {
  let url = await validateTargetUrl(rawUrl);
  const ctl = new AbortController(); const timer = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    for (let hop = 0; hop < 6; hop++) {
      const res = await fetch(url, { redirect: 'manual', signal: ctl.signal, headers: { 'User-Agent': 'Mozilla/5.0 (Linux; Android 14; Pixel 7) AppleWebKit/537.36 Chrome/120 Mobile Safari/537.36', Accept: '*/*' } });
      if ([301, 302, 303, 307, 308].includes(res.status)) { const loc = res.headers.get('location'); if (!loc) throw new Error('Bad redirect'); url = await validateTargetUrl(new URL(loc, url).toString()); res.body?.cancel(); continue; }
      if (!res.ok) throw new Error(`The server answered HTTP ${res.status}. The file may need a login, so the checker cannot fetch it. Drop the file into the extension instead.`);
      const cd = res.headers.get('content-disposition') || ''; const m = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(cd);
      let name = m ? decodeURIComponent(m[1]) : decodeURIComponent(new URL(url).pathname.split('/').pop() || 'download');
      name = name.replace(/[\\/:*?"<>|\x00-\x1f]/g, '_').slice(0, 120) || 'download';
      const out = path.join(dir, 'f-' + crypto.randomBytes(6).toString('hex')); let got = 0;
      const src = Readable.fromWeb(res.body);
      src.on('data', c => { got += c.length; if (got > maxBytes) src.destroy(new Error(`The file is larger than ${(maxBytes / 1e6) | 0} MB.`)); });
      await pipeline(src, fs.createWriteStream(out, { mode: 0o600 }));
      return { file: out, name, finalUrl: url, status: res.status, contentType: res.headers.get('content-type') || '' };
    }
    throw new Error('Too many redirects.');
  } finally { clearTimeout(timer); }
}
