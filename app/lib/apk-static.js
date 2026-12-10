// APK Lab (static part): READS the file. It never installs or runs the app.
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { trackerDomains } from './trackers.js';

export const SDK_HOME = process.env.ANDROID_HOME || process.env.ANDROID_SDK_ROOT || path.join(os.homedir(), 'Library/Android/sdk');

export function buildTool(name) {
  const dir = path.join(SDK_HOME, 'build-tools');
  if (!fs.existsSync(dir)) return null;
  const vers = fs.readdirSync(dir).sort((a, b) => b.localeCompare(a, undefined, { numeric: true }));
  for (const v of vers) { const p = path.join(dir, v, name); if (fs.existsSync(p)) return p; }
  return null;
}

function run(cmd, args, { timeout = 60000, maxBuffer = 64 * 1024 * 1024, encoding = 'utf8' } = {}) {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout, maxBuffer, encoding }, (err, stdout, stderr) => resolve({ err, stdout, stderr }));
  });
}

export function sha256File(file) {
  return new Promise((resolve, reject) => {
    const h = crypto.createHash('sha256'); const s = fs.createReadStream(file);
    s.on('data', d => h.update(d)); s.on('end', () => resolve(h.digest('hex'))); s.on('error', reject);
  });
}

const PERMS = {
  'ACCESS_FINE_LOCATION': ['Precise location', 'high'], 'ACCESS_COARSE_LOCATION': ['Approximate location', 'medium'],
  'ACCESS_BACKGROUND_LOCATION': ['Location while the app is closed', 'high'],
  'READ_CONTACTS': ['Read your contacts', 'high'], 'WRITE_CONTACTS': ['Change your contacts', 'medium'], 'GET_ACCOUNTS': ['See accounts on the device', 'medium'],
  'READ_SMS': ['Read text messages', 'high'], 'RECEIVE_SMS': ['Receive text messages', 'high'], 'SEND_SMS': ['Send text messages (may cost money)', 'high'],
  'READ_CALL_LOG': ['Read call history', 'high'], 'READ_PHONE_STATE': ['Phone state and identifiers', 'medium'], 'READ_PHONE_NUMBERS': ['Your phone number', 'high'],
  'CALL_PHONE': ['Make phone calls', 'medium'], 'RECORD_AUDIO': ['Record audio (microphone)', 'high'], 'CAMERA': ['Use the camera', 'high'],
  'READ_CALENDAR': ['Read calendar', 'medium'], 'READ_EXTERNAL_STORAGE': ['Read files and photos', 'medium'], 'WRITE_EXTERNAL_STORAGE': ['Write files', 'low'],
  'READ_MEDIA_IMAGES': ['Read your photos', 'medium'], 'READ_MEDIA_VIDEO': ['Read your videos', 'medium'], 'READ_MEDIA_AUDIO': ['Read your audio files', 'medium'],
  'MANAGE_EXTERNAL_STORAGE': ['Access ALL files on the device', 'high'], 'BODY_SENSORS': ['Body sensors (e.g. heart rate)', 'medium'], 'ACTIVITY_RECOGNITION': ['Physical activity', 'medium'],
  'POST_NOTIFICATIONS': ['Show notifications', 'low'], 'SYSTEM_ALERT_WINDOW': ['Draw over other apps', 'high'], 'REQUEST_INSTALL_PACKAGES': ['Install other apps', 'high'],
  'QUERY_ALL_PACKAGES': ['See every app you have installed', 'medium'], 'BIND_ACCESSIBILITY_SERVICE': ['Accessibility service (can read the screen)', 'high'],
  'READ_PRIVILEGED_PHONE_STATE': ['Privileged phone identifiers', 'high'], 'AD_ID': ['Advertising ID', 'medium'], 'USE_BIOMETRIC': ['Biometrics', 'low'],
  'BLUETOOTH_SCAN': ['Scan nearby Bluetooth devices', 'medium'], 'NEARBY_WIFI_DEVICES': ['Scan nearby Wi-Fi devices', 'medium'], 'INTERNET': ['Use the internet', 'info'],
  'RECEIVE_BOOT_COMPLETED': ['Start automatically at boot', 'low'], 'FOREGROUND_SERVICE': ['Run in the background with a notification', 'low'], 'WAKE_LOCK': ['Keep the phone awake', 'low'],
};
// Permissions that need the user to approve them at runtime (used by the emulator tab)
export const RUNTIME_PERMS = new Set(['ACCESS_FINE_LOCATION','ACCESS_COARSE_LOCATION','ACCESS_BACKGROUND_LOCATION','READ_CONTACTS','WRITE_CONTACTS','GET_ACCOUNTS','READ_SMS','RECEIVE_SMS','SEND_SMS','READ_CALL_LOG','READ_PHONE_STATE','READ_PHONE_NUMBERS','CALL_PHONE','RECORD_AUDIO','CAMERA','READ_CALENDAR','READ_EXTERNAL_STORAGE','WRITE_EXTERNAL_STORAGE','READ_MEDIA_IMAGES','READ_MEDIA_VIDEO','READ_MEDIA_AUDIO','BODY_SENSORS','ACTIVITY_RECOGNITION','POST_NOTIFICATIONS','BLUETOOTH_SCAN','NEARBY_WIFI_DEVICES']);

const SDKS = [
  ['Firebase Analytics', 'analytics', 'Lcom/google/firebase/analytics/'], ['Google Analytics / Measurement', 'analytics', 'Lcom/google/android/gms/measurement/'],
  ['Firebase Crashlytics', 'crash reporting', 'Lcom/google/firebase/crashlytics/'], ['Facebook / Meta SDK', 'social + ads', 'Lcom/facebook/appevents/'],
  ['AppsFlyer', 'attribution', 'Lcom/appsflyer/'], ['Adjust', 'attribution', 'Lcom/adjust/sdk/'], ['Branch', 'attribution', 'Lio/branch/'], ['Kochava', 'attribution', 'Lcom/kochava/'], ['Singular', 'attribution', 'Lcom/singular/'],
  ['Mixpanel', 'analytics', 'Lcom/mixpanel/'], ['Amplitude', 'analytics', 'Lcom/amplitude/'], ['Segment', 'analytics', 'Lcom/segment/analytics/'], ['Flurry', 'analytics', 'Lcom/flurry/'],
  ['Yandex Metrica', 'analytics', 'Lcom/yandex/metrica/'], ['Sentry', 'crash reporting', 'Lio/sentry/'], ['Bugsnag', 'crash reporting', 'Lcom/bugsnag/'],
  ['Google AdMob / Ads', 'advertising', 'Lcom/google/android/gms/ads/'], ['AppLovin', 'advertising', 'Lcom/applovin/'], ['Unity Ads', 'advertising', 'Lcom/unity3d/ads/'], ['ironSource', 'advertising', 'Lcom/ironsource/'],
  ['Vungle / Liftoff', 'advertising', 'Lcom/vungle/'], ['Chartboost', 'advertising', 'Lcom/chartboost/'], ['StartApp', 'advertising', 'Lcom/startapp/'], ['InMobi', 'advertising', 'Lcom/inmobi/'], ['MoPub', 'advertising', 'Lcom/mopub/'],
  ['AdColony', 'advertising', 'Lcom/adcolony/'], ['Fyber', 'advertising', 'Lcom/fyber/'], ['Pangle / ByteDance', 'advertising', 'Lcom/bytedance/'],
  ['OneSignal', 'push / engagement', 'Lcom/onesignal/'], ['Braze', 'push / engagement', 'Lcom/braze/'], ['Braze (Appboy)', 'push / engagement', 'Lcom/appboy/'], ['Batch', 'push / engagement', 'Lcom/batch/android/'],
];

function parseBadging(txt) {
  const get = (re) => { const m = txt.match(re); return m ? m[1] : null; };
  const perms = [...txt.matchAll(/^(?:uses-permission|uses-permission-sdk-23)(?:-sdk-\d+)?: name='([^']+)'/gm)].map(m => m[1]);
  return {
    package: get(/package: name='([^']+)'/), versionCode: get(/versionCode='([^']+)'/), versionName: get(/versionName='([^']*)'/),
    label: get(/application-label:'([^']*)'/), minSdk: get(/^minSdkVersion:'(\d+)'/m) || get(/^sdkVersion:'(\d+)'/m), targetSdk: get(/^targetSdkVersion:'(\d+)'/m),
    launchActivity: get(/launchable-activity: name='([^']+)'/), nativeCode: (get(/^native-code: (.*)$/m) || '').replace(/'/g, '').trim().split(/\s+/).filter(Boolean),
    permissions: [...new Set(perms)],
    features: [...txt.matchAll(/^uses-feature(?:-not-required)?: name='([^']+)'/gm)].map(m => m[1]),
  };
}

function parseManifestTree(txt) {
  const lines = txt.split('\n');
  const comps = []; const app = {}; let cur = null; let curDepth = -1; let inApp = false; let appDepth = -1;
  const bool = v => /0xffffffff|true/.test(v);
  for (const ln of lines) {
    const m = ln.match(/^(\s*)([EA]): (.*)$/); if (!m) continue;
    const depth = m[1].length; const kind = m[2]; const rest = m[3];
    if (kind === 'E') {
      const tag = rest.split(' ')[0];
      if (cur && depth <= curDepth) cur = null;
      if (tag === 'application') { inApp = true; appDepth = depth; }
      else if (['activity', 'activity-alias', 'service', 'receiver', 'provider'].includes(tag)) { cur = { type: tag, name: '', exported: null, hasFilter: false, permission: null }; curDepth = depth; comps.push(cur); }
      else if (tag === 'intent-filter' && cur && depth > curDepth) cur.hasFilter = true;
    } else {
      const am = rest.match(/^(\S+?)\(0x[0-9a-f]+\)=(.*)$/i); if (!am) continue;
      const name = am[1].replace('http://schemas.android.com/apk/res/android:', 'android:'); const val = am[2];
      if (cur && depth === curDepth + 2) {
        if (name === 'android:name') cur.name = (val.match(/"([^"]*)"/) || [])[1] || val;
        if (name === 'android:exported') cur.exported = bool(val);
        if (name === 'android:permission') cur.permission = (val.match(/"([^"]*)"/) || [])[1] || val;
      } else if (inApp && depth === appDepth + 2 && !cur) {
        if (name === 'android:debuggable') app.debuggable = bool(val);
        if (name === 'android:allowBackup') app.allowBackup = bool(val);
        if (name === 'android:usesCleartextTraffic') app.cleartext = bool(val);
        if (name === 'android:networkSecurityConfig') app.hasNetworkSecurityConfig = true;
      }
    }
  }
  return { comps, app };
}

export async function analyzeApk(file) {
  const out = { observed: [], inferred: [], notVerified: [], limits: [] };
  const aapt2 = buildTool('aapt2'); const apksigner = buildTool('apksigner');
  if (!aapt2) throw new Error('Could not find Android build-tools (aapt2). Install Android SDK build-tools.');

  const st = fs.statSync(file);
  const fd = fs.openSync(file, 'r'); const magic = Buffer.alloc(4); fs.readSync(fd, magic, 0, 4, 0); fs.closeSync(fd);
  if (magic.toString('latin1') !== 'PK\x03\x04') throw new Error('This file is not an APK (it is not a ZIP archive).');
  const sha = await sha256File(file);

  const list = await run('unzip', ['-Z1', file], { timeout: 30000 });
  const entries = (list.stdout || '').split('\n').filter(Boolean);
  if (entries.length > 50000) throw new Error('Too many files inside the archive (possible zip bomb).');
  if (!entries.includes('AndroidManifest.xml')) throw new Error('No AndroidManifest.xml found: this is not an APK.');
  const dexFiles = entries.filter(e => /^classes\d*\.dex$/.test(e));
  const libs = [...new Set(entries.filter(e => e.startsWith('lib/')).map(e => e.split('/')[1]))];

  const bad = await run(aapt2, ['dump', 'badging', file]);
  if (bad.err && !bad.stdout) throw new Error('Could not read the APK: ' + String(bad.stderr || bad.err.message).split('\n')[0]);
  const meta = parseBadging(bad.stdout);
  const tree = await run(aapt2, ['dump', 'xmltree', '--file', 'AndroidManifest.xml', file]);
  const mf = parseManifestTree(tree.stdout || '');

  let sig = null;
  if (apksigner) {
    const s = await run(apksigner, ['verify', '--verbose', '--print-certs', file], { timeout: 60000 });
    const t = (s.stdout || '') + (s.stderr || '');
    sig = {
      verified: /^Verifies/m.test(t),
      schemes: ['v1', 'v2', 'v3', 'v3.1', 'v4'].filter(v => new RegExp(`Verified using ${v.replace('.', '\\.')} scheme.*: true`, 'i').test(t)),
      signerCount: (t.match(/Number of signers: (\d+)/) || [])[1] || null,
      sha256: (t.match(/certificate SHA-256 digest: ([0-9a-f]+)/i) || [])[1] || null,
      dn: (t.match(/certificate DN: (.*)/) || [])[1] || null,
      raw: t.split('\n').slice(0, 12).join('\n'),
    };
  }

  // Read class names / hostnames from the compiled code (as plain bytes, never executed)
  let dex = Buffer.alloc(0);
  if (dexFiles.length) {
    const r = await run('unzip', ['-p', file, ...dexFiles], { encoding: 'buffer', maxBuffer: 400 * 1024 * 1024, timeout: 90000 });
    if (r.stdout) dex = r.stdout;
  }
  const sdks = SDKS.filter(([, , pre]) => dex.includes(pre)).map(([name, category]) => ({ name, category }));
  const domains = trackerDomains.filter(d => dex.includes(d));
  const http = [...new Set([...dex.toString('latin1').matchAll(/http:\/\/([a-z0-9][a-z0-9.\-]{3,60}\.[a-z]{2,})/gi)].map(m => m[1].toLowerCase()))]
    .filter(h => !/schemas\.android\.com|w3\.org|xmlpull\.org|apache\.org|ietf\.org|example\.(com|net|org)|localhost|ns\.adobe\.com|logback\.qos\.ch|slf4j\.org|xml\.org|json-schema\.org|purl\.org|schema\.org|openid\.net|java\.sun\.com|xmlsoap\.org|www\.iana\.org/.test(h)).slice(0, 25);

  const perms = meta.permissions.map(p => {
    const short = p.split('.').pop(); const info = PERMS[short];
    return { name: p, short, text: info ? info[0] : null, risk: info ? info[1] : 'unknown', runtime: RUNTIME_PERMS.has(short) };
  });
  const exported = mf.comps.filter(c => c.exported === true || (c.exported === null && c.hasFilter && Number(meta.targetSdk) < 31));

  Object.assign(out, {
    file: { name: path.basename(file), size: st.size, sha256: sha, entries: entries.length, dexFiles: dexFiles.length, nativeLibs: libs },
    meta, permissions: perms, sig, app: mf.app,
    components: { bound: [...new Set(mf.comps.map(c => c.permission).filter(Boolean))], total: mf.comps.length, exported: exported.map(c => ({ type: c.type, name: c.name, explicit: c.exported === true, permission: c.permission })) },
    sdks, trackerDomains: domains, cleartextHosts: http,
  });

  // plain-language findings, each tagged with how sure we are
  const O = (t) => out.observed.push(t), I = (t) => out.inferred.push(t), N = (t) => out.notVerified.push(t);
  O(`File fingerprint (SHA-256): ${sha}`);
  O(`App id "${meta.package}", version ${meta.versionName || '?'} (code ${meta.versionCode || '?'}). Works on Android ${meta.minSdk}+ and was built for Android ${meta.targetSdk}.`);
  O(`It asks for ${perms.length} permission(s) in its manifest; ${perms.filter(p => p.runtime).length} of them need your approval at runtime.`);
  if (mf.app.debuggable) O('The app is marked "debuggable". Release apps normally are not: this makes it easier to inspect and tamper with.');
  if (mf.app.cleartext) O('The manifest allows unencrypted (http) traffic.');
  if (mf.app.allowBackup) O('Backups are allowed (data can be copied out with adb backup on some Android versions).');
  if (sig) O(sig.verified ? `The signature is valid (${sig.schemes.join(', ') || 'scheme unknown'}). Signer certificate SHA-256: ${sig.sha256 || 'n/a'}. Valid does NOT mean trustworthy: it only means the file was not changed after signing.` : 'The signature could NOT be verified.');
  if (exported.length) O(`${exported.length} component(s) can be started by other apps (exported).`);
  if (libs.length) O(`Contains native (non-Java) code for: ${libs.join(', ')}. Native code is harder to inspect.`);
  if (sdks.length) I(`Contains code from known SDK(s): ${sdks.map(s => s.name).join(', ')}. Being bundled does not prove they run or send anything.`);
  if (domains.length) I(`Mentions known tracker domains: ${domains.join(', ')}. The app MAY contact them.`);
  if (http.length) I(`Mentions unencrypted http:// addresses (${http.slice(0, 5).join(', ')}${http.length > 5 ? ', …' : ''}).`);
  N('Which permissions the app really uses, and whether the user would grant them.');
  N('Whether any data actually leaves the device, and where it goes. This needs a runtime test (emulator tab).');
  N('Behaviour hidden by obfuscation, packed/encrypted code, or code downloaded after install.');
  out.limits.push('Static analysis only. An app that looks clean here is NOT proven safe. Names can be hidden (obfuscation) so absence of an SDK is not proof it is missing.');
  return out;
}
