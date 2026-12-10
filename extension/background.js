// Background worker: right-click menu, download watcher, notifications, gate hand-off.
if (typeof Decoy === 'undefined') importScripts('common.js');
const api = Decoy.api;

async function buildMenus() {
  try { await api.contextMenus.removeAll(); } catch {}
  api.contextMenus.create({ id: 'decoy-link', title: 'Check link with Decoy (safe room)', contexts: ['link'] });
  api.contextMenus.create({ id: 'decoy-media', title: 'Check this file with Decoy', contexts: ['image', 'audio', 'video'] });
}
api.runtime.onInstalled.addListener(() => { buildMenus(); api.runtime.openOptionsPage?.(); });
api.runtime.onStartup?.addListener(buildMenus);

function badge(decision) {
  const m = { BLOCK: ['!', '#D2381F'], WARN: ['?', '#E8A317'] }[decision];
  try { api.action.setBadgeText({ text: m ? m[0] : '' }); if (m) api.action.setBadgeBackgroundColor({ color: m[1] }); } catch {}
}
async function say(id, title, message) {
  const c = await Decoy.cfg(); if (!c.notify) return;
  try { api.notifications.create(id, { type: 'basic', iconUrl: 'icons/128.png', title, message: String(message).slice(0, 220) }); } catch {}
}
const headline = r => `${Decoy.VERDICT[r.decision]?.word || r.decision}: ${r.analysis?.summary || r.reason || Decoy.VERDICT[r.decision]?.plain || ''}`;

async function finish(kind, title, r, extra = {}) {
  await Decoy.remember({ kind, title, decision: r.decision, reason: r.reason, runId: r.runId, ...extra });
  badge(r.decision);
  await say('decoy:' + r.runId, `Decoy · ${title}`.slice(0, 60), headline(r));
}

async function scanLink(url) {
  try {
    await say('decoy:working', 'Decoy is checking the link', url);
    const r = await Decoy.checkLink(url);
    if (r.status === 'failed') throw new Error(r.error || 'The check failed.');
    await finish('link', url.slice(0, 80), r, { url });
  } catch (e) { await say('decoy:err', 'Decoy could not check the link', Decoy.friendly(e)); }
}

async function hasAllSites() { try { return await api.permissions.contains({ origins: ['<all_urls>'] }); } catch { return false; } }
async function checkFileFromUrl(url, name, extra = {}) {
  const c = await Decoy.cfg();
  if (/^(blob|data|file):/i.test(url)) return { error: 'This download has no web address we can re-fetch. Drop the file into the Decoy popup instead.' };
  if (url.startsWith(c.server)) return { skip: true };
  // Best: download with your own cookies (works for logged-in downloads) and send the bytes to the app.
  if (await hasAllSites()) {
    try {
      const res = await fetch(url, { credentials: 'include' });
      if (res.ok) {
        const len = Number(res.headers.get('content-length') || 0); if (len > 200 * 1024 * 1024) return { error: 'File is bigger than 200 MB. Drop it into the Decoy popup.' };
        const blob = await res.blob(); const r = await Decoy.checkFileBlob(blob, name || Decoy.baseName(new URL(url).pathname) || 'download');
        return { r };
      }
    } catch {}
  }
  try { return { r: await Decoy.checkFileUrl(url, name) }; } catch (e) { return { error: Decoy.friendly(e) }; }
}
async function checkMedia(url) {
  try {
    await say('decoy:working', 'Decoy is checking the file', url);
    const out = await checkFileFromUrl(url);
    if (out.error) throw new Error(out.error);
    if (out.r) await finish('file', out.r.title || url.slice(0, 80), out.r, { url });
    if (out.r && out.r.qr && out.r.qr.url) { await say('decoy:working', 'QR code found', 'Decoy is checking where it goes: ' + out.r.qr.url); await scanLink(out.r.qr.url); }
  } catch (e) { await say('decoy:err', 'Decoy could not check the file', Decoy.friendly(e)); }
}

api.contextMenus.onClicked.addListener((info) => {
  if (info.menuItemId === 'decoy-link' && info.linkUrl) scanLink(info.linkUrl);
  if (info.menuItemId === 'decoy-media' && info.srcUrl) checkMedia(info.srcUrl);
});

// ---- downloads ----
const seen = new Set();
api.downloads.onChanged.addListener(async (d) => {
  if (d.state?.current !== 'complete' || seen.has(d.id)) return;
  seen.add(d.id);
  const c = await Decoy.cfg(); if (!c.autoDownloads || !c.token) return;
  const [item] = await api.downloads.search({ id: d.id }); if (!item) return;
  const name = Decoy.baseName(item.filename) || 'download'; const url = item.finalUrl || item.url;
  try {
    const out = await checkFileFromUrl(url, name);
    if (out.skip) return;
    if (out.error) { await Decoy.remember({ kind: 'file', title: name, decision: 'INCONCLUSIVE', reason: out.error, downloadId: d.id, url }); await say('decoy:dl' + d.id, 'Decoy could not check ' + name, out.error); return; }
    await finish('file', name, out.r, { downloadId: d.id, url });
    if (out.r.qr && out.r.qr.url) await scanLink(out.r.qr.url);
  } catch (e) { await say('decoy:err', 'Decoy could not check ' + name, Decoy.friendly(e)); }
});

api.notifications.onClicked.addListener(async (id) => {
  const m = /^decoy:(?!working|err|dl)(.+)$/.exec(id); if (m) api.tabs.create({ url: await Decoy.reportUrl(m[1]) });
  else api.runtime.openOptionsPage?.();
});

// ---- gate hand-off from the page's link clicks ----
api.runtime.onMessage.addListener((msg, sender) => {
  if (msg && msg.type === 'gate' && sender.tab) {
    const gate = api.runtime.getURL('gate.html') + '?u=' + encodeURIComponent(msg.url) + (msg.newTab ? '&nt=1' : '');
    if (msg.newTab) api.tabs.create({ url: gate, openerTabId: sender.tab.id, active: true }); else api.tabs.update(sender.tab.id, { url: gate });
  }
});
