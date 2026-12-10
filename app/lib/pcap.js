// Reads a network recording (.pcap) made by the Android emulator and lists WHO the
// app talked to. It can see server NAMES (from DNS and the unencrypted start of a
// secure connection) but NOT the encrypted contents.
export function parsePcap(buf, guestIp = '10.0.2.15') {
  if (buf.length < 24) return { dest: [], dns: [], http: [], packets: 0 };
  const magic = buf.readUInt32LE(0);
  let le = true, nano = false;
  if (magic === 0xa1b2c3d4) { le = true; } else if (magic === 0xd4c3b2a1) { le = false; } else if (magic === 0xa1b23c4d) { nano = true; } else if (magic === 0x4d3cb2a1) { le = false; nano = true; } else return { dest: [], dns: [], http: [], packets: 0, error: 'Unknown capture format' };
  const r32 = (o) => le ? buf.readUInt32LE(o) : buf.readUInt32BE(o);
  const link = r32(20);
  let off = 24, t0 = null, packets = 0;
  const dnsMap = new Map(), dns = [], http = [], flows = new Map();
  const ipStr = (b, o) => `${b[o]}.${b[o + 1]}.${b[o + 2]}.${b[o + 3]}`;

  const readName = (m, o) => {
    const labels = []; let jumped = false, end = o, guard = 0;
    while (guard++ < 40 && o < m.length) {
      const len = m[o];
      if (len === 0) { if (!jumped) end = o + 1; break; }
      if ((len & 0xc0) === 0xc0) { if (!jumped) end = o + 2; o = ((len & 0x3f) << 8) | m[o + 1]; jumped = true; continue; }
      labels.push(m.slice(o + 1, o + 1 + len).toString('latin1')); o += len + 1;
    }
    return { name: labels.join('.'), end };
  };
  const parseDns = (m, t) => {
    if (m.length < 12) return;
    const qd = m.readUInt16BE(4), an = m.readUInt16BE(6), isResp = (m[2] & 0x80) !== 0;
    let o = 12, qname = '';
    for (let i = 0; i < qd; i++) { const n = readName(m, o); if (i === 0) qname = n.name; o = n.end + 4; }
    if (!isResp) { if (qname) dns.push({ t, name: qname }); return; }
    for (let i = 0; i < an && o < m.length; i++) {
      const n = readName(m, o); o = n.end; if (o + 10 > m.length) break;
      const type = m.readUInt16BE(o), rdlen = m.readUInt16BE(o + 8); o += 10;
      if (type === 1 && rdlen === 4) dnsMap.set(ipStr(m, o), qname);
      if (type === 28 && rdlen === 16) dnsMap.set(m.slice(o, o + 16).toString('hex'), qname);
      o += rdlen;
    }
  };
  const sniOf = (p) => {
    try {
      if (p[0] !== 0x16 || p[5] !== 0x01) return null;
      let o = 9 + 2 + 32; o += 1 + p[o];
      o += 2 + p.readUInt16BE(o); o += 1 + p[o];
      const extEnd = o + 2 + p.readUInt16BE(o); o += 2;
      while (o + 4 <= extEnd && o + 4 <= p.length) {
        const type = p.readUInt16BE(o), len = p.readUInt16BE(o + 2);
        if (type === 0) { const nlen = p.readUInt16BE(o + 7); return p.slice(o + 9, o + 9 + nlen).toString('latin1'); }
        o += 4 + len;
      }
    } catch {}
    return null;
  };

  while (off + 16 <= buf.length) {
    const sec = r32(off), frac = r32(off + 4), incl = r32(off + 8); off += 16;
    if (off + incl > buf.length) break;
    const pkt = buf.slice(off, off + incl); off += incl; packets++;
    const ts = sec + frac / (nano ? 1e9 : 1e6); if (t0 === null) t0 = ts; const t = +(ts - t0).toFixed(2);
    let o = 0, ver = 0;
    if (link === 1) { if (pkt.length < 14) continue; const et = pkt.readUInt16BE(12); o = 14; ver = et === 0x0800 ? 4 : et === 0x86dd ? 6 : 0; }
    else if (link === 101) { ver = pkt[0] >> 4; } else if (link === 113) { o = 16; ver = pkt[o] >> 4; } else continue;
    let proto, src, dst, ip6 = false;
    if (ver === 4) { const ihl = (pkt[o] & 15) * 4; proto = pkt[o + 9]; src = ipStr(pkt, o + 12); dst = ipStr(pkt, o + 16); o += ihl; }
    else if (ver === 6) { proto = pkt[o + 6]; src = pkt.slice(o + 8, o + 24).toString('hex'); dst = pkt.slice(o + 24, o + 40).toString('hex'); o += 40; ip6 = true; }
    else continue;
    let sport, dport, payload;
    if (proto === 17) { sport = pkt.readUInt16BE(o); dport = pkt.readUInt16BE(o + 2); payload = pkt.slice(o + 8); }
    else if (proto === 6) { sport = pkt.readUInt16BE(o); dport = pkt.readUInt16BE(o + 2); const doff = (pkt[o + 12] >> 4) * 4; payload = pkt.slice(o + doff); }
    else continue;
    if (proto === 17 && (dport === 53 || sport === 53)) { parseDns(payload, t); continue; }
    const outgoing = ip6 ? true : src === guestIp;
    if (!outgoing) continue;
    if (dst.startsWith('10.0.2.') || dst === '255.255.255.255') continue; // emulator's own virtual router
    const key = `${proto === 6 ? 'tcp' : 'udp'}:${dst}:${dport}`;
    let f = flows.get(key); if (!f) { f = { ip: dst, port: dport, proto: proto === 6 ? 'tcp' : 'udp', first: t, last: t, bytes: 0, sni: null, cleartext: false }; flows.set(key, f); }
    f.last = t; f.bytes += payload.length;
    if (proto === 6 && payload.length > 5 && !f.sni) { const s = sniOf(payload); if (s) f.sni = s; }
    if (proto === 6 && dport === 80 && payload.length > 10) {
      const txt = payload.toString('latin1', 0, Math.min(payload.length, 4000));
      const m = txt.match(/^(GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH) (\S+) HTTP\/1\.[01]\r\n/);
      if (m) { const host = (txt.match(/\r\nHost: ([^\r\n]+)/i) || [])[1] || dst; f.cleartext = true; http.push({ t, method: m[1], host, path: m[2].slice(0, 300), body: txt.slice(txt.indexOf('\r\n\r\n') + 4, txt.indexOf('\r\n\r\n') + 2004) }); }
    }
  }
  const dest = [...flows.values()].map(f => ({ ...f, host: f.sni || dnsMap.get(f.ip) || f.ip, named: !!(f.sni || dnsMap.get(f.ip)), quic: f.proto === 'udp' && f.port === 443 }));
  return { dest, dns, http, packets };
}
