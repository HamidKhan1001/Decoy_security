// File triage for anything a link tries to hand us. The file is only READ (hashed, parsed).
// It is NEVER opened, installed or executed.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { analyzeApk } from './apk-static.js';

// Our own harmless test marker (used by the built-in attack lab) + the standard AV test string,
// assembled at run time so this source file itself is not mistaken for a virus.
export const LAB_MARKER = 'PRIVACYLAB-TEST-' + 'MALWARE-SIGNATURE-1';
const EICAR = 'EICAR-STANDARD-' + 'ANTIVIRUS-TEST-FILE';

const EXEC_EXT = /\.(exe|msi|scr|bat|cmd|ps1|vbs|js|jar|apk|xapk|dmg|pkg|sh|lnk|hta|iso|appimage|deb|rpm)$/i;
export const isRiskyName = n => EXEC_EXT.test(n || '');

export async function triageFile(file, name) {
  const st = fs.statSync(file); const size = st.size;
  const buf = fs.readFileSync(file, { flag: 'r' }).subarray(0, Math.min(size, 60 * 1024 * 1024));
  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
  const head = buf.subarray(0, 8);
  let type = 'unknown data';
  if (head.subarray(0, 4).toString('latin1') === 'PK\x03\x04') type = 'ZIP archive (APK, JAR, DOCX… are ZIPs)';
  else if (head.subarray(0, 2).toString('latin1') === 'MZ') type = 'Windows program (EXE/DLL)';
  else if (head.subarray(0, 4).toString('latin1') === '\x7fELF') type = 'Linux/Android native program (ELF)';
  else if ([0xfeedface, 0xfeedfacf, 0xcafebabe, 0xcffaedfe].includes(head.readUInt32BE(0)) || head.readUInt32LE(0) === 0xfeedfacf) type = 'macOS program (Mach-O) or Java class';
  else if (head.subarray(0, 4).toString('latin1') === '%PDF') type = 'PDF document';
  else if (head.subarray(0, 2).toString('latin1') === '#!') type = 'script';
  else if (/^[\x09\x0a\x0d\x20-\x7e]{8}$/.test(head.toString('latin1'))) type = 'plain text';
  const text = buf.toString('latin1');
  const out = { name, size, sha256, type, flags: [], quarantined: true };
  const ext = path.extname(name || '').toLowerCase();
  const isZip = type.startsWith('ZIP');
  if (text.includes(LAB_MARKER)) out.flags.push({ id: 'FILE-TESTSIG', level: 'observed', severity: 'block', title: 'Contains the lab\'s harmless TEST virus signature', detail: 'This marker only exists in the built-in test files. It proves the scanner reads and recognises file contents.' });
  if (text.includes(EICAR)) out.flags.push({ id: 'FILE-EICAR', level: 'observed', severity: 'block', title: 'Contains the standard anti-virus TEST string (EICAR)', detail: 'EICAR is a harmless industry test file. Real viruses are not EICAR, but every scanner must react to it.' });
  if (/\.(pdf|jpe?g|png|gif|docx?|xlsx?|txt|mp4|mp3)\.(exe|apk|scr|bat|cmd|js|vbs|jar|msi|hta)$/i.test(name || '')) out.flags.push({ id: 'FILE-DOUBLEEXT', level: 'observed', severity: 'warn', title: 'Double file ending', detail: `"${name}" looks like a document or picture but is really a program.` });
  if (ext === '.apk' && !isZip) out.flags.push({ id: 'FILE-FAKEAPK', level: 'observed', severity: 'warn', title: 'Named ".apk" but it is not an Android app', detail: `The file content is "${type}". Real APKs are ZIP archives.` });
  if (/\.(exe|msi|scr|dll)$/i.test(name || '') && !type.startsWith('Windows')) out.flags.push({ id: 'FILE-TYPEMISMATCH', level: 'observed', severity: 'warn', title: 'File ending does not match its content', detail: `Named "${ext}" but the content is "${type}".` });

  if (isZip && (ext === '.apk' || ext === '.xapk' || ext === '.bin' || !ext)) {
    try {
      const a = await analyzeApk(file); const perms = a.permissions; const has = n => perms.some(p => p.short === n); const bound = a.components.bound || [];
      const sms = has('READ_SMS') || has('RECEIVE_SMS') || has('SEND_SMS'), a11y = bound.some(x => /BIND_ACCESSIBILITY_SERVICE/.test(x)), overlay = has('SYSTEM_ALERT_WINDOW'), admin = bound.some(x => /BIND_DEVICE_ADMIN/.test(x));
      out.apk = { package: a.meta.package, label: a.meta.label, versionName: a.meta.versionName, targetSdk: a.meta.targetSdk, permissions: perms.map(p => ({ name: p.short, text: p.text, risk: p.risk })), sdks: a.sdks, trackerDomains: a.trackerDomains, signer: a.sig ? { verified: a.sig.verified, sha256: a.sig.sha256, dn: a.sig.dn } : null, debuggable: !!a.app.debuggable, exportedCount: a.components.exported.length };
      out.flags.push({ id: 'APK-PARSED', level: 'observed', severity: 'info', title: `It is an Android app: ${a.meta.label || a.meta.package}`, detail: `Package "${a.meta.package}", asks for ${perms.length} permissions. The app was NOT installed or run.` });
      if (a.sig?.dn && /Android Debug/i.test(a.sig.dn)) out.flags.push({ id: 'APK-DEBUGCERT', level: 'observed', severity: 'warn', title: 'Signed with a developer test certificate', detail: 'Real published apps are signed with a private release key, not the generic Android debug key.' });
      if (a.sig && !a.sig.verified) out.flags.push({ id: 'APK-BADSIG', level: 'observed', severity: 'warn', title: 'The app\'s signature is invalid', detail: 'The file was altered after signing, or is signed incorrectly.' });
      if (sms && (a11y || overlay)) out.flags.push({ id: 'APK-COMBO-BANKER', level: 'inferred', severity: 'warn', title: 'Permission mix typical of banking trojans', detail: 'It can read text messages (one-time codes) AND read or draw over the screen. Some legitimate apps do this too, so this is a warning, not proof.' });
      if (admin) out.flags.push({ id: 'APK-ADMIN', level: 'inferred', severity: 'warn', title: 'Asks to become a device administrator', detail: 'Makes the app hard to uninstall. Rare for normal apps.' });
      if (has('REQUEST_INSTALL_PACKAGES')) out.flags.push({ id: 'APK-DROPPER', level: 'inferred', severity: 'warn', title: 'Can install other apps', detail: 'Possible "dropper": installs more software after you install it.' });
      if (has('MANAGE_EXTERNAL_STORAGE')) out.flags.push({ id: 'APK-ALLFILES', level: 'observed', severity: 'info', title: 'Asks for access to all files', detail: 'Broad permission.' });
    } catch (e) { out.flags.push({ id: 'APK-UNPARSEABLE', level: 'not_verified', severity: 'info', title: 'Could not read it as an APK', detail: String(e.message || e).slice(0, 200) }); }
  }
  return out;
}
