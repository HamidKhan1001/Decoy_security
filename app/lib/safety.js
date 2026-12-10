// Safety rules: this tool opens web pages on YOUR machine, so it must never be
// tricked into touching your home network or cloud-metadata addresses.
import dns from 'node:dns/promises';
import net from 'node:net';

export function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) || a >= 224;
  }
  if (net.isIPv6(ip)) {
    const l = ip.toLowerCase();
    return l === '::1' || l === '::' || l.startsWith('fc') || l.startsWith('fd') ||
      l.startsWith('fe80') || l.startsWith('::ffff:') ;
  }
  return true;
}

// The built-in DEMO site lives on 127.0.0.1 / localhost at ONE port only.
let demoPort = null;
export function setDemoPort(p) { demoPort = String(p); }
export function isDemoUrl(u) { return demoPort && (u.hostname === '127.0.0.1' || u.hostname === 'localhost') && u.port === demoPort; }

const cache = new Map();
export async function hostIsSafe(host) {
  if (cache.has(host)) return cache.get(host);
  let ok = false;
  try {
    if (net.isIP(host)) ok = !isPrivateIp(host);
    else {
      const addrs = await dns.lookup(host, { all: true });
      ok = addrs.length > 0 && addrs.every(a => !isPrivateIp(a.address));
    }
  } catch { ok = false; }
  cache.set(host, ok);
  return ok;
}

export async function validateTargetUrl(raw) {
  let u;
  try { u = new URL(raw); } catch { throw new Error('That is not a valid web address.'); }
  if (!['http:', 'https:'].includes(u.protocol)) throw new Error('Only http:// and https:// addresses are allowed.');
  if (u.username || u.password) throw new Error('Addresses with a username/password are not allowed.');
  if (!isDemoUrl(u) && !(await hostIsSafe(u.hostname))) throw new Error('That address points to a private or unreachable network, so it is blocked for safety.');
  return u.toString();
}
