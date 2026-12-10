// Compares condition A vs condition B (each may have several repeat runs).
// Rule: we report DIFFERENCES that were observed. We never say "this proves leaking".
const uniq = a => [...new Set(a)];

function summarize(runs) {
  const n = runs.length;
  const count = (fn) => { const m = new Map(); for (const r of runs) for (const k of uniq(fn(r))) m.set(k, (m.get(k) || 0) + 1); return m; };
  return {
    n,
    hosts: count(r => r.requests.filter(q => !q.blocked).map(q => q.host)),
    thirdHosts: count(r => r.requests.filter(q => !q.blocked && q.thirdParty).map(q => q.host)),
    trackerHosts: count(r => r.requests.filter(q => !q.blocked && q.tracker).map(q => q.host)),
    preChoiceThird: count(r => r.requests.filter(q => !q.blocked && q.thirdParty && q.phase === 'before-choice').map(q => q.host)),
    postChoiceThird: count(r => r.requests.filter(q => !q.blocked && q.thirdParty && q.phase === 'after-choice').map(q => q.host)),
    thirdPaths: count(r => r.requests.filter(q => !q.blocked && q.thirdParty).map(q => { try { const u = new URL(q.url); return u.host + u.pathname; } catch { return q.host; } })),
    cookies: count(r => r.cookies.map(c => `${c.domain} · ${c.name}`)),
    perms: count(r => r.events.map(e => e.kind)),
    canaryHit: runs.filter(r => r.canary?.hits?.length).length,
    canaryUsed: runs.filter(r => r.canary?.used).length,
    reqAvg: Math.round(runs.reduce((s, r) => s + r.requests.filter(q => !q.blocked).length, 0) / Math.max(n, 1)),
    blocked: runs.reduce((s, r) => s + r.requests.filter(q => q.blocked === 'policy').length, 0),
  };
}

function diffMaps(a, b, na, nb) {
  const out = [];
  for (const k of uniq([...a.keys(), ...b.keys()])) {
    const ka = a.get(k) || 0, kb = b.get(k) || 0;
    if (ka === kb && ka === 0) continue;
    if (ka / na === kb / nb) continue;
    out.push({ key: k, a: `${ka}/${na}`, b: `${kb}/${nb}`, onlyA: ka > 0 && kb === 0, onlyB: kb > 0 && ka === 0 });
  }
  return out;
}

export function compare(runsA, runsB) {
  const A = summarize(runsA), B = summarize(runsB);
  const rows = [];
  const add = (title, items, level, why) => { if (items.length) rows.push({ title, level, why, items }); };

  add('Servers contacted only in one condition', diffMaps(A.hosts, B.hosts, A.n, B.n), 'observed', 'Shown as "runs where seen / total runs". Anything not seen in every run may just be random page behaviour (ads, A/B tests).');
  add('Third-party servers that differ', diffMaps(A.thirdHosts, B.thirdHosts, A.n, B.n), 'observed', 'Third-party = a different site than the page you opened.');
  add('Known trackers that differ', diffMaps(A.trackerHosts, B.trackerHosts, A.n, B.n), 'observed', 'Matched against our small starter tracker list.');
  add('Third-party contact BEFORE any consent choice (differs)', diffMaps(A.preChoiceThird, B.preChoiceThird, A.n, B.n), 'observed', 'Before the tool clicked the consent button (or in the first seconds if no click).');
  add('Third-party contact AFTER the consent choice (differs)', diffMaps(A.postChoiceThird, B.postChoiceThird, A.n, B.n), 'observed', 'After the tool clicked the consent button.');
  add('Individual third-party requests (server + path) that differ', diffMaps(A.thirdPaths, B.thirdPaths, A.n, B.n).sort((x, y) => (y.onlyA || y.onlyB) - (x.onlyA || x.onlyB)).slice(0, 40), 'observed', 'More detailed, so also more noisy on real sites (paths can contain random numbers).');
  add('Cookies that differ', diffMaps(A.cookies, B.cookies, A.n, B.n), 'observed', 'Cookie names only. Values are never stored.');
  add('Browser features the page tried to use (differs)', diffMaps(A.perms, B.perms, A.n, B.n), 'observed', 'For example location, notifications, canvas reading, beacons.');

  const verdict = [];
  if (A.canaryUsed || B.canaryUsed) {
    verdict.push({
      level: 'observed',
      text: `Fake location canary: found in outgoing requests in ${A.canaryHit}/${A.canaryUsed || 0} runs of A and ${B.canaryHit}/${B.canaryUsed || 0} runs of B.`,
    });
  }
  verdict.push({ level: 'observed', text: `Average requests per run: A = ${A.reqAvg}, B = ${B.reqAvg}.` });
  if (A.blocked || B.blocked) verdict.push({ level: 'observed', text: `Requests blocked by your policy: A = ${A.blocked}, B = ${B.blocked}.` });
  if (!rows.length) verdict.push({ level: 'inferred', text: 'No differences were found between the two conditions in these runs. This does NOT prove the page behaves the same everywhere: it only means these runs looked alike.' });

  return {
    verdict, rows, runsA: A.n, runsB: B.n,
    caution: 'A difference means "the page behaved differently when we changed the setting". It is a clue, not proof of data leaving or of wrongdoing. Pages also change randomly between visits, so use more runs when something matters.',
  };
}
