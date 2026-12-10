// Builds the evidence report: every finding points to evidence, the timeline is
// hash-chained (each entry includes the fingerprint of the previous one), and the whole
// report is signed with a key that lives only on this computer.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export function canonical(v) {
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  if (v && typeof v === 'object') return '{' + Object.keys(v).sort().filter(k => v[k] !== undefined).map(k => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}';
  return JSON.stringify(v);
}
const sha = s => crypto.createHash('sha256').update(s).digest('hex');

export function chainTimeline(events) {
  let prev = '0'.repeat(64); const out = [];
  events.forEach((e, i) => { const body = { seq: i + 1, ...e, prev }; const hash = sha(canonical(body)); out.push({ ...body, hash }); prev = hash; });
  return { entries: out, head: prev };
}
export function verifyChain(entries) {
  let prev = '0'.repeat(64);
  for (const e of entries) { const { hash, ...body } = e; if (body.prev !== prev || sha(canonical(body)) !== hash) return false; prev = hash; }
  return true;
}

let keys = null;
function getKeys(dataDir) {
  if (keys) return keys;
  const dir = path.join(dataDir, 'keys'); const f = path.join(dir, 'ed25519-private.pem');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (!fs.existsSync(f)) { const k = crypto.generateKeyPairSync('ed25519'); fs.writeFileSync(f, k.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 }); }
  const priv = crypto.createPrivateKey(fs.readFileSync(f)); const pub = crypto.createPublicKey(priv);
  const pem = pub.export({ type: 'spki', format: 'pem' });
  keys = { priv, pub, pem, fingerprint: sha(pem).slice(0, 16) };
  return keys;
}
export function sign(report, dataDir) {
  const k = getKeys(dataDir); const { integrity, ...body } = report;
  const digest = sha(canonical(body));
  return { algorithm: 'Ed25519 over SHA-256 of canonical JSON (this field excluded)', reportSha256: digest, signature: crypto.sign(null, Buffer.from(digest), k.priv).toString('base64'), publicKeyPem: k.pem, keyFingerprint: k.fingerprint, note: 'Proves the report was not changed after this computer created it. It does not prove the tool saw everything.' };
}
export function verify(report) {
  try {
    const { integrity, ...body } = report; const digest = sha(canonical(body));
    const pub = crypto.createPublicKey(integrity.publicKeyPem);
    return { hashMatches: digest === integrity.reportSha256, signatureValid: crypto.verify(null, Buffer.from(digest), pub, Buffer.from(integrity.signature, 'base64')), timelineChain: verifyChain(report.timeline.entries) };
  } catch (e) { return { error: String(e.message || e) }; }
}
