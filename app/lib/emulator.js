// Emulator Lab: installs the APK in a throw-away Android emulator profile ("PrivacyLab"),
// sets the privacy conditions, runs the app, and records what the OPERATING SYSTEM and
// the NETWORK show. Encrypted traffic contents are NOT read (that needs a rootable image).
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { SDK_HOME } from './apk-static.js';
import { parsePcap } from './pcap.js';
import { classifyHost } from './trackers.js';
import { compare } from './compare.js';

const ADB = path.join(SDK_HOME, 'platform-tools', 'adb');
const EMU = path.join(SDK_HOME, 'emulator', 'emulator');
const AVD_NAME = 'PrivacyLab';
const SERIAL = 'emulator-5554';
const AVD_DIR = path.join(os.homedir(), '.android', 'avd');
const sleep = ms => new Promise(r => setTimeout(r, ms));

const run = (cmd, args, o = {}) => new Promise(res => execFile(cmd, args, { timeout: o.timeout || 30000, maxBuffer: 64 * 1024 * 1024, encoding: o.encoding || 'utf8' }, (err, stdout, stderr) => res({ err, stdout, stderr })));
const adb = (args, o) => run(ADB, ['-s', SERIAL, ...args], o);
const sh = (cmd, o) => adb(['shell', cmd], o);

function sysImages() {
  const base = path.join(SDK_HOME, 'system-images'); const out = [];
  if (!fs.existsSync(base)) return out;
  for (const api of fs.readdirSync(base)) for (const tag of fs.readdirSync(path.join(base, api)).filter(x => !x.startsWith('.'))) for (const abi of fs.readdirSync(path.join(base, api, tag)).filter(x => !x.startsWith('.'))) out.push({ api, tag, abi, dir: `system-images/${api}/${tag}/${abi}/` });
  return out;
}

function ensureAvd() {
  const ini = path.join(AVD_DIR, `${AVD_NAME}.ini`), dir = path.join(AVD_DIR, `${AVD_NAME}.avd`);
  if (fs.existsSync(ini)) return { created: false };
  const imgs = sysImages().filter(i => i.abi === 'x86_64' || i.abi === 'arm64-v8a');
  if (!imgs.length) throw new Error('No Android system image installed. Install one with Android Studio (SDK Manager).');
  // prefer an image WITHOUT Play Store; then newest
  const img = imgs.sort((a, b) => (a.tag.includes('playstore') - b.tag.includes('playstore')) || b.api.localeCompare(a.api, undefined, { numeric: true }))[0];
  fs.mkdirSync(dir, { recursive: true });
  const cfg = { 'AvdId': AVD_NAME, 'avd.ini.displayname': AVD_NAME, 'avd.ini.encoding': 'UTF-8', 'PlayStore.enabled': img.tag.includes('playstore') ? 'true' : 'false',
    'abi.type': img.abi, 'hw.cpu.arch': img.abi === 'x86_64' ? 'x86_64' : 'arm64', 'hw.ramSize': '3072', 'hw.lcd.density': '420', 'hw.lcd.width': '1080', 'hw.lcd.height': '2400',
    'hw.gpu.enabled': 'yes', 'hw.gpu.mode': 'auto', 'hw.keyboard': 'yes', 'image.sysdir.1': img.dir, 'tag.id': img.tag, 'disk.dataPartition.size': '6G', 'showDeviceFrame': 'no', 'hw.sdCard': 'no' };
  fs.writeFileSync(path.join(dir, 'config.ini'), Object.entries(cfg).map(([k, v]) => `${k}=${v}`).join('\n') + '\n');
  fs.writeFileSync(ini, `avd.ini.encoding=UTF-8\npath=${dir}\npath.rel=avd/${AVD_NAME}.avd\ntarget=${img.api}\n`);
  return { created: true, image: img };
}

async function consoleCmd(cmds) {
  const tokFile = path.join(os.homedir(), '.emulator_console_auth_token');
  const token = fs.existsSync(tokFile) ? fs.readFileSync(tokFile, 'utf8').trim() : '';
  return new Promise((resolve, reject) => {
    const s = net.connect(5554, '127.0.0.1'); let buf = ''; const queue = [`auth ${token}`, ...cmds]; let waiting = true; const outs = [];
    const timer = setTimeout(() => { s.destroy(); reject(new Error('Emulator console timeout')); }, 15000);
    s.on('data', d => {
      buf += d.toString();
      while (/(^|\r?\n)(OK|KO[^\r\n]*)\r?\n/.test(buf)) {
        const m = buf.match(/(^|\r?\n)(OK|KO[^\r\n]*)\r?\n/); outs.push(m[2]); buf = buf.slice(m.index + m[0].length);
        if (queue.length) s.write(queue.shift() + '\n'); else { clearTimeout(timer); s.end(); resolve(outs); return; }
      }
    });
    s.on('error', e => { clearTimeout(timer); reject(e); });
  });
}

export async function status() {
  const st = { sdk: fs.existsSync(ADB) && fs.existsSync(EMU), avdExists: fs.existsSync(path.join(AVD_DIR, `${AVD_NAME}.ini`)), running: false, booted: false, images: sysImages().map(i => `${i.api} / ${i.tag} / ${i.abi}`) };
  if (!st.sdk) return st;
  const d = await run(ADB, ['devices']);
  st.running = new RegExp(`${SERIAL}\\s+device`).test(d.stdout || '');
  st.starting = !st.running && /emulator-5554\s+(offline|unauthorized)/.test(d.stdout || '');
  if (st.running) { const b = await sh('getprop sys.boot_completed'); st.booted = (b.stdout || '').trim() === '1'; const p = await sh('getprop ro.build.version.release'); st.android = (p.stdout || '').trim(); }
  const cfgFile = path.join(AVD_DIR, `${AVD_NAME}.avd`, 'config.ini');
  if (fs.existsSync(cfgFile)) { const c = fs.readFileSync(cfgFile, 'utf8'); st.imageTag = (c.match(/^tag\.id=(.*)$/m) || [])[1]; st.rootable = !/playstore/.test(st.imageTag || ''); }
  return st;
}

let emuProc = null;
async function startEmulator({ window = true } = {}) {
  const s = await status(); if (!s.sdk) throw new Error('Android SDK (adb/emulator) not found.');
  if (s.running) return { already: true };
  const made = ensureAvd();
  const args = ['-avd', AVD_NAME, '-port', '5554', '-no-snapshot', '-no-audio', '-no-boot-anim', '-netspeed', 'full', '-netdelay', 'none'];
  if (!window) args.push('-no-window');
  const log = fs.openSync(path.join(os.tmpdir(), 'privacylab-emulator.log'), 'a');
  emuProc = spawn(EMU, args, { detached: true, stdio: ['ignore', log, log] }); emuProc.unref();
  return { started: true, ...made };
}

async function waitBoot(maxMs = 300000) {
  const end = Date.now() + maxMs;
  while (Date.now() < end) { const s = await status(); if (s.booted) return true; await sleep(3000); }
  return false;
}

const FULL = p => (p.includes('.') ? p : 'android.permission.' + p);
function rand(n) { return Math.floor(Math.random() * 10 ** n).toString().padStart(n, '0'); }

async function seedContact(name, phone) {
  const a = await sh(`content insert --uri content://com.android.contacts/raw_contacts --bind account_type:n: --bind account_name:n:`);
  const q = await sh('content query --uri content://com.android.contacts/raw_contacts --projection _id');
  const ids = [...(q.stdout || '').matchAll(/_id=(\d+)/g)].map(m => Number(m[1])); const id = ids.length ? Math.max(...ids) : null;
  if (!id) return false;
  await sh(`content insert --uri content://com.android.contacts/data --bind raw_contact_id:i:${id} --bind mimetype:s:vnd.android.cursor.item/name --bind data1:s:${name}`);
  await sh(`content insert --uri content://com.android.contacts/data --bind raw_contact_id:i:${id} --bind mimetype:s:vnd.android.cursor.item/phone_v2 --bind data1:s:${phone}`);
  return true;
}

async function runCondition({ apkPath, meta, cond, outDir, seconds, tag, onStep }) {
  const pkg = meta.package;
  const res = { cond, startedAt: new Date().toISOString(), requests: [], events: [], cookies: [], notes: [], shots: [], evidence: [] };
  const lat = Number(`48.85${rand(4)}`), lon = Number(`2.35${rand(4)}`);
  const cname = `Zq${rand(6)} Canary`, cphone = `+1555${rand(7)}`;
  res.canary = { lat, lon, used: cond.location === 'allow', contactName: cname, contactPhone: cphone };
  fs.mkdirSync(outDir, { recursive: true });

  onStep('Resetting the phone state for this run');
  await adb(['shell', 'cmd', 'connectivity', 'airplane-mode', 'disable']);
  await adb(['uninstall', pkg]);
  const inst = await adb(['install', '-r', '-t', apkPath], { timeout: 180000 });
  if (!/Success/.test(inst.stdout || '')) throw new Error('Install failed: ' + ((inst.stdout || '') + (inst.stderr || '')).trim().split('\n').slice(-2).join(' '));

  onStep('Setting permissions');
  const runtime = (meta.permissionsFull || []).filter(p => p.runtime).map(p => FULL(p.name));
  res.granted = [];
  for (const p of runtime) {
    if (cond.permissions === 'grant') { const r = await sh(`pm grant ${pkg} ${p}`); if (!r.err) res.granted.push(p.split('.').pop()); }
    else await sh(`pm revoke ${pkg} ${p}`);
  }
  res.notes.push(cond.permissions === 'grant' ? `OBSERVED: granted ${res.granted.length} runtime permission(s) using adb.` : 'OBSERVED: runtime permissions left denied.');

  onStep('Preparing fake identity (canaries)');
  await sh('cmd location set-location-enabled true');
  await consoleCmd([`geo fix ${lon} ${lat}`]).catch(() => {});
  res.canary.contactSeeded = await seedContact(cname, cphone).catch(() => false);
  if (!res.canary.contactSeeded) res.notes.push('NOT VERIFIED: could not add the fake contact to this phone image.');

  onStep('Network: ' + (cond.internet === 'off' ? 'airplane mode ON' : 'online'));
  if (cond.internet === 'off') await sh('cmd connectivity airplane-mode enable');

  const pcap = path.join(outDir, `${tag}.pcap`);
  await consoleCmd([`network capture start ${pcap}`]).catch(e => res.notes.push('NOT VERIFIED: network recording could not start: ' + e.message));
  await adb(['logcat', '-c']);

  onStep(`Launching the app and watching for ${seconds}s`);
  const mk = await sh(`monkey -p ${pkg} -c android.intent.category.LAUNCHER 1`);
  if (/No activities found|Error/i.test((mk.stdout || '') + (mk.stderr || ''))) res.notes.push('NOT VERIFIED: the app could not be launched from its icon.');
  const end = Date.now() + seconds * 1000; let n = 0;
  while (Date.now() < end) {
    await sleep(Math.min(seconds * 1000 / 3, Math.max(end - Date.now(), 0)));
    const shot = await adb(['exec-out', 'screencap', '-p'], { encoding: 'buffer', timeout: 20000 });
    if (shot.stdout && shot.stdout.length > 1000) { const nm = `${tag}-screen${++n}.png`; fs.writeFileSync(path.join(outDir, nm), shot.stdout); res.shots.push(nm); }
  }

  onStep('Collecting evidence');
  await consoleCmd(['network capture stop']).catch(() => {});
  const ops = await sh(`cmd appops get ${pkg}`);
  const log = await adb(['logcat', '-d', '-v', 'time'], { timeout: 30000 });
  fs.writeFileSync(path.join(outDir, `${tag}-logcat.txt`), (log.stdout || '').slice(-3_000_000));
  fs.writeFileSync(path.join(outDir, `${tag}-appops.txt`), ops.stdout || '');
  const pk = await sh(`dumpsys package ${pkg}`); const grantedNow = [...(pk.stdout || '').matchAll(/(android\.permission\.[A-Z_]+): granted=true/g)].map(m => m[1].split('.').pop());
  res.grantedNow = [...new Set(grantedNow)];
  for (const m of (ops.stdout || '').matchAll(/^\s*([A-Z_0-9]+): (allow|ignore|deny|default|foreground)(.*)$/gm)) {
    const rest = m[3] || '';
    if (/time=/.test(rest) && !/^\s*;?\s*time=\+?-/.test(rest)) res.events.push({ kind: m[1], detail: `accessed (${m[2]})` });
    if (/rejectTime=/.test(rest)) res.events.push({ kind: m[1], detail: 'access attempted but rejected' });
  }
  await sh(`am force-stop ${pkg}`);
  await sh('cmd connectivity airplane-mode disable');
  await consoleCmd([`geo fix 0 0`]).catch(() => {});

  // network recording → destinations
  if (fs.existsSync(pcap)) {
    const p = parsePcap(fs.readFileSync(pcap));
    res.pcap = { packets: p.packets, name: `${tag}.pcap`, dns: [...new Set(p.dns.map(d => d.name))] };
    res.evidence.push(`${tag}.pcap`);
    const seen = new Set();
    for (const d of p.dest) {
      const c = classifyHost(d.host);
      res.requests.push({ t: Math.round(d.first * 1000), host: d.host, url: `${d.proto}://${d.host}:${d.port}`, ip: d.ip, port: d.port, bytes: d.bytes, named: d.named, quic: d.quic, cleartext: d.cleartext, thirdParty: true, tracker: c ? c.category : null, phase: 'before-choice' });
      seen.add(d.host);
    }
    for (const n of p.dns) if (!seen.has(n.name)) { const c = classifyHost(n.name); res.requests.push({ t: Math.round(n.t * 1000), host: n.name, url: `dns://${n.name}`, thirdParty: true, tracker: c ? c.category : null, phase: 'before-choice', dnsOnly: true }); seen.add(n.name); }
    // canary search in UNENCRYPTED http only
    res.canary.hits = [];
    if (res.canary.used || res.canary.contactSeeded) {
      const needles = [String(lat), String(lon), cname.split(' ')[0], cphone, cphone.replace('+', '%2B')];
      for (const h of p.http) { const hay = h.path + ' ' + h.body; const f = needles.find(x => hay.includes(x)); if (f) res.canary.hits.push({ host: h.host, in: 'unencrypted http', what: f === String(lat) || f === String(lon) ? 'fake location' : f === cname.split(' ')[0] ? 'fake contact name' : 'fake contact phone', t: Math.round(h.t * 1000) }); }
    }
    res.http = p.http.map(h => ({ method: h.method, host: h.host, path: h.path }));
    if (!p.packets) res.notes.push('NOT VERIFIED: the network recording was empty (the app may not have used the network, or recording failed).');
  } else res.notes.push('NOT VERIFIED: no network recording file was produced.');
  res.notes.push('NOT VERIFIED: contents of encrypted (HTTPS) connections. Only server names are visible.');
  return res;
}

export function emulatorRoutes(app, { runs, save, newId, DATA }) {
  const EVD = path.join(DATA, 'evidence'); fs.mkdirSync(EVD, { recursive: true });
  app.get('/api/emulator/status', async (req, res) => { try { res.json(await status()); } catch (e) { res.status(500).json({ error: e.message }); } });
  app.post('/api/emulator/start', async (req, res) => {
    try { const r = await startEmulator({ window: req.body?.window !== false }); res.json(r); } catch (e) { res.status(400).json({ error: e.message }); }
  });
  app.post('/api/emulator/stop', async (req, res) => { await adb(['emu', 'kill']); res.json({ ok: true }); });
  app.get('/evidence/:id/:file', (req, res) => {
    const id = req.params.id.replace(/[^\w-]/g, ''), f = path.basename(req.params.file);
    const p = path.join(EVD, id, f); if (!/\.(png|txt|pcap)$/.test(f) || !fs.existsSync(p)) return res.status(404).end();
    res.setHeader('Content-Disposition', f.endsWith('.png') ? 'inline' : 'attachment'); res.setHeader('Content-Type', f.endsWith('.png') ? 'image/png' : 'application/octet-stream'); res.sendFile(p);
  });

  const cleanC = (c = {}, l) => ({ label: String(c.label || l).slice(0, 40), permissions: c.permissions === 'grant' ? 'grant' : 'deny', location: c.location === 'allow' ? 'allow' : 'deny', internet: c.internet === 'off' ? 'off' : 'on' });

  app.post('/api/apk/emulator-run', async (req, res) => {
    try {
      const b = req.body || {};
      if (b.authorized !== true) throw new Error('Please confirm you are allowed to test this app.');
      const st = await status(); if (!st.booted) throw new Error('The emulator is not running yet. Start it first and wait until it says "ready".');
      const src = [...runs.values()].find(r => r.kind === 'apk' && r.id === b.apkRunId); if (!src) throw new Error('Analyse the APK first.');
      const apkPath = path.join(DATA, 'apks', `${src.sha256}.apk`); if (!fs.existsSync(apkPath)) throw new Error('APK file is missing. Upload it again.');
      const seconds = Math.min(Math.max(parseInt(b.seconds) || 30, 10), 120);
      const A = cleanC(b.a, 'Condition A'), B = cleanC(b.b, 'Condition B');
      const meta = { package: src.result.meta.package, permissionsFull: src.result.permissions };
      const id = newId();
      const run = { id, kind: 'apk-dynamic', name: src.name, apkRunId: src.id, sha256: src.sha256, package: meta.package, status: 'running', created: new Date().toISOString(), conditions: { A, B }, seconds, step: 'Starting', progress: { done: 0, total: 2 }, results: { A: [], B: [] }, emulator: { android: st.android, imageTag: st.imageTag, rootable: st.rootable } };
      runs.set(id, run); save(run); res.json({ id });
      (async () => {
        try {
          for (const k of ['A', 'B']) {
            const r = await runCondition({ apkPath, meta, cond: run.conditions[k], outDir: path.join(EVD, id), seconds, tag: k, onStep: s => { run.step = `${k}: ${s}`; save(run); } });
            run.results[k].push(r); run.progress.done++; save(run);
          }
          run.comparison = compare(run.results.A, run.results.B); run.status = 'done'; run.step = 'Finished';
        } catch (e) { run.status = 'failed'; run.error = String(e.message || e); }
        run.finished = new Date().toISOString(); save(run);
      })();
    } catch (e) { res.status(400).json({ error: e.message }); }
  });
}
