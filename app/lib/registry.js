// "Scam registry": every link/file we caught (BLOCK or WARN), the scam trick it used, and a ready-to-send abuse report.
const TECH = {
  'CLICKFIX': 'Fake "verify you are human" (ClickFix)', 'BAIT-PASSWORD-EXFIL': 'Password theft', 'BAIT-CARD-EXFIL': 'Card-number theft',
  'BAIT-STORAGE-EXFIL': 'Login-token theft', 'BAIT-CLIPBOARD-EXFIL': 'Clipboard theft', 'CLIP-HIJACK': 'Crypto-wallet clipboard hijack',
  'CLIP-COMMAND': 'Command copied to clipboard', 'BAIT-HIDDEN-HARVEST': 'Hidden-field data harvesting', 'BAIT-PERSONAL-SHARED': 'Personal details shared with other sites',
  'BAIT-INSECURE-SEND': 'Password sent without encryption', 'DL-DRIVEBY': 'Drive-by download', 'FILE-FAKEAPK': 'Fake Android app', 'FILE-TESTSIG': 'Test virus signature',
  'SCAREWARE': 'Fake virus warning (scareware)', 'CLOAKING': 'Shows different pages to phone and computer (cloaking)', 'LI-LOOKALIKE': 'Look-alike of a known brand',
  'QR-SUSPECT-LINK': 'Suspicious link hidden in a QR code', 'QR-ACTION': 'QR code that triggers a payment/call/app action', 'MEDIA-HIDDEN-PE': 'Windows program hidden inside a picture/media file',
  'MEDIA-DISGUISED': 'Program disguised as a picture', 'REDIR-MANY': 'Bounces through many websites', 'TLS-ERR': 'Invalid security certificate',
};
export const techName = f => TECH[f.rule] || f.title || f.rule;

export function listScams(runs) {
  return [...runs.values()].filter(r => (r.kind === 'scan' || r.kind === 'file') && r.report && ['BLOCK', 'WARN'].includes(r.decision))
    .sort((a, b) => (b.created || '').localeCompare(a.created || '')).map(r => {
      const fs = (r.report.findings || r.report.flags || []).filter(f => f.severity !== 'info' && f.rule);
      let host = ''; try { if (r.kind === 'scan') host = new URL(r.url).hostname; } catch {}
      return { id: r.id, kind: r.kind, target: r.kind === 'scan' ? r.url : r.name, host, decision: r.decision, reason: r.report.verdict?.reason || '', created: r.created, techniques: [...new Set(fs.map(techName))], rules: [...new Set(fs.map(f => f.rule))], savedToCloud: !!r.cloud };
    });
}
export function tally(list) {
  const m = new Map(); for (const s of list) for (const t of s.techniques) m.set(t, (m.get(t) || 0) + 1);
  return [...m.entries()].sort((a, b) => b[1] - a[1]).map(([technique, count]) => ({ technique, count }));
}
export function toCsv(list) {
  const q = v => '"' + String(v ?? '').replace(/"/g, '""') + '"';
  return ['when,type,verdict,target,host,techniques,reason,report_id', ...list.map(s => [s.created, s.kind, s.decision, s.target, s.host, s.techniques.join('; '), s.reason, s.id].map(q).join(','))].join('\n');
}
export function abuseText(run, serverUrl = '') {
  const rep = run.report, v = rep.verdict || {}, fs = (rep.findings || []).filter(f => f.severity !== 'info');
  const L = [`Subject: Report of a suspected ${run.decision === 'BLOCK' ? 'scam / phishing / malware' : 'suspicious'} page: ${run.kind === 'scan' ? run.url : run.name}`, '',
    'Hello,', '', `We tested the address below in an isolated test browser using fake (decoy) data and observed the behaviour listed here. We ask that you review it and take action if it breaks your rules.`, '',
    `Address: ${run.kind === 'scan' ? run.url : '(file) ' + run.name}`, `Tested: ${run.created}`, `Our verdict: ${run.decision}. ${v.reason || ''}`, '', 'What we observed:'];
  for (const f of fs) L.push(`- [${f.level}] ${f.title}${f.detail ? ': ' + String(f.detail).slice(0, 400) : ''}`);
  L.push('', 'How to verify: the report is signed (Ed25519) and hashed.', `Report ID: ${run.id}`, `SHA-256: ${rep.integrity?.reportSha256 || 'n/a'}`, '',
    'Limits: Decoy only reports what it observed in one visit. It is not a virus scanner and does not judge intent.', '', 'Thank you.');
  return L.join('\n');
}
