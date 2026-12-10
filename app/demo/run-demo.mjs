// One-command, repeatable demo.   cd app && npm run demo
//   npm run demo              plays the whole demo by itself, with on-screen captions
//   npm run demo -- --step    waits for you to press Enter before each step (talk over it live)
//   npm run demo -- --fast    shorter pauses (for a quick check)
// Starts the Decoy app if it is not running, opens a browser with the Decoy extension already paired,
// and walks through: a fake bank, a fake "verify you are human" box, an honest page, then the Supabase proof.
import { chromium } from 'playwright';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline/promises';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const APP = path.join(HERE, '..');
const EXT = path.join(APP, '..', 'extension');
const PORT = process.env.PORT || '4177';
const BASE = `http://127.0.0.1:${PORT}`;
const STEP = process.argv.includes('--step'), FAST = process.argv.includes('--fast');
const HEADLESS = !!process.env.DEMO_HEADLESS;
const pause = ms => new Promise(r => setTimeout(r, FAST ? Math.min(ms, 700) : ms));
const say = t => console.log('\n\x1b[1m' + t + '\x1b[0m');

// ---- 1. make sure the app is running ----
let server = null;
const up = () => fetch(BASE + '/api/ping', { signal: AbortSignal.timeout(1500) }).then(r => r.ok).catch(() => false);
if (!(await up())) {
  say('Starting the Decoy app…');
  server = spawn('node', ['server.js'], { cwd: APP, stdio: 'ignore', env: { ...process.env, PORT } });
  for (let i = 0; i < 30 && !(await up()); i++) await new Promise(r => setTimeout(r, 1000));
  if (!(await up())) { console.error('The app did not start. Run "npm start" and read the error.'); server.kill(); process.exit(1); }
}
const tokenFile = path.join(APP, 'data', 'keys', 'extension-token');
for (let i = 0; i < 10 && !fs.existsSync(tokenFile); i++) await new Promise(r => setTimeout(r, 500));
const TOKEN = fs.readFileSync(tokenFile, 'utf8').trim();
const info = await (await fetch(BASE + '/api/info')).json();
const scenario = id => info.scenarios.find(s => s.id === id);

// ---- 2. browser with the extension, already paired ----
const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'decoy-demo-'));
const ctx = await chromium.launchPersistentContext(profile, {
  headless: false, viewport: { width: 1280, height: 760 },
  args: [`--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`, ...(HEADLESS ? ['--headless=new'] : [])],
});
const sw = ctx.serviceWorkers()[0] || await ctx.waitForEvent('serviceworker', { timeout: 20000 });
const extId = sw.url().split('/')[2];
await sw.evaluate(([t, b]) => chrome.storage.local.set({ token: t, server: b, consent: true, gate: false, lang: 'en', aiOn: true, aiAuto: true, analyse: true, history: [], verdicts: {} }), [TOKEN, BASE]);
const page = await ctx.newPage();
for (const p of ctx.pages()) if (p !== page) await p.close().catch(() => {});

const caption = async text => { await page.evaluate(t => { let e = document.getElementById('__cap'); if (!e) { e = document.createElement('div'); e.id = '__cap'; e.style.cssText = 'position:fixed;left:50%;top:14px;transform:translateX(-50%);max-width:980px;z-index:99999;background:#000;color:#fff;border:1px solid #444;border-radius:12px;padding:12px 22px;font:600 20px/1.3 system-ui;text-align:center;box-shadow:0 8px 30px #0008'; document.documentElement.appendChild(e); } e.textContent = t; }, text).catch(() => {}); };
const rl = STEP ? readline.createInterface({ input: process.stdin, output: process.stdout }) : null;
const gate = async label => { say('NEXT: ' + label); if (rl) await rl.question('   press Enter to run it… '); };
const popup = async () => {
  await page.goto(`chrome-extension://${extId}/popup.html`);
  await page.evaluate(() => { document.documentElement.style.background = '#0a0a0b'; document.body.style.zoom = '1.5'; document.body.style.margin = '60px auto 0'; document.body.style.width = '380px'; });
};
async function runDemoButton(id, nameRe, say1, sayDone) {
  await gate(say1);
  await popup(); await caption(say1);
  await page.locator('#out').evaluate(e => e.replaceChildren()).catch(() => {});
  await page.getByRole('button', { name: nameRe }).first().click();
  await page.waitForSelector('#out .res', { timeout: 150000 });
  try { await page.waitForSelector('#out .sub:has-text("AI explanation")', { timeout: 25000 }); } catch {}
  await pause(900); await caption(sayDone); await pause(5500);
  await page.mouse.wheel(0, 500); await pause(2200);
}

// ---- 3. the show ----
say('Demo is running. Narration cues are printed here; captions appear on screen.');
await page.setContent(`<body style="margin:0;height:100vh;display:grid;place-items:center;background:#070708;color:#fff;font-family:system-ui;text-align:center"><div><div style="font-size:84px;font-weight:800;letter-spacing:-4px">Decoy</div><div style="font-size:28px;color:#aaa;margin-top:8px">Let the scam rob a fake you.</div></div></body>`);
await pause(3000);

await runDemoButton('phish-bank', /phishing login/i,
  'Fake bank login: a fake you types a fake password.',
  'BLOCK. We saw the fake password leave for a stranger\'s server. Observed, not guessed.');
await runDemoButton('clickfix', /verify you are human|clickfix/i,
  'Fake "verify you are human" box (ClickFix).',
  'BLOCK. The box secretly copied a command to the clipboard and told the user to paste it.');
await runDemoButton('clean', /clean page/i,
  'An honest page. Does Decoy cry wolf?',
  'ALLOW. Nothing bad seen. We never say "safe", only "our checks found nothing".');

await gate('The proof in Supabase');
await page.goto(BASE + '/#/supabase');
await page.waitForSelector('text=signed reports saved', { timeout: 25000 });
await caption('Every check is saved in Supabase Postgres with its signed report.'); await pause(4500);
await page.getByRole('button', { name: /Try to save/ }).click(); await pause(2500);
await caption('The database itself refuses a BLOCK that has no proof.'); await pause(4500);
await page.getByRole('button', { name: /public key/ }).click(); await pause(2500);
await caption('A stranger with only the public key sees nothing (row-level security).'); await pause(4500);
await page.mouse.wheel(0, 700); await pause(2500);
await caption('Storage: the signed report and screenshot sit in a private bucket. Realtime: this feed is live.'); await pause(5000);

await gate('Live Realtime: run one more scan and watch the feed');
await page.mouse.wheel(0, 1200); await caption('Watch the live feed below. A new scan is starting…');
const target = scenario('skimmer')?.url || `http://localhost:${PORT}/lab/skimmer`;
await fetch(BASE + '/api/scan', { method: 'POST', headers: { 'X-Decoy-Token': TOKEN, 'Content-Type': 'application/json' }, body: JSON.stringify({ url: target, authorized: true, cloak: false }) });
try { await page.waitForSelector('text=/BLOCK · link/', { timeout: 60000 }); await caption('It appeared by itself: Supabase Realtime told this page the scan finished.'); console.log('   live feed: message received'); } catch { await caption('(No live message arrived: check SUPABASE_ANON_KEY in app/.env.)'); console.log('   live feed: NO message arrived'); }
await pause(5000);

await gate('Scam registry');
await page.goto(BASE + '/#/scams'); await caption('Every scam is kept with the trick it used and a ready-to-send abuse report.'); await pause(5500);

await page.setContent(`<body style="margin:0;height:100vh;display:grid;place-items:center;background:#070708;color:#fff;font-family:system-ui;text-align:center"><div><div style="font-size:60px;font-weight:800;letter-spacing:-2px">Let the scam rob a fake you.</div><div style="font-size:24px;color:#aaa;margin-top:14px">Links, files and QR codes, tested by a fake you. Signed proof, not guesses.</div></div></body>`);
await pause(6000);
say('Demo finished.');
rl?.close(); await ctx.close(); server?.kill(); fs.rmSync(profile, { recursive: true, force: true });
process.exit(0);
