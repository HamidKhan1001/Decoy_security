// STARTER list only (small, hand-made). A real product would use a maintained
// list such as DuckDuckGo Tracker Radar or Disconnect (check their licences).
const L = {
  analytics: ['google-analytics.com','googletagmanager.com','analytics.google.com','stats.g.doubleclick.net','hotjar.com','hotjar.io','mixpanel.com','segment.io','segment.com','amplitude.com','heap.io','heapanalytics.com','fullstory.com','clarity.ms','matomo.cloud','chartbeat.com','chartbeat.net','scorecardresearch.com','quantserve.com','newrelic.com','nr-data.net','mouseflow.com','crazyegg.com','app-measurement.com','branch.io','adjust.com','appsflyer.com','kochava.com','singular.net'],
  advertising: ['doubleclick.net','googlesyndication.com','googleadservices.com','adservice.google.com','adnxs.com','criteo.com','criteo.net','taboola.com','outbrain.com','rubiconproject.com','pubmatic.com','openx.net','casalemedia.com','amazon-adsystem.com','adsrvr.org','bidswitch.net','smartadserver.com','3lift.com','moatads.com','demdex.net','everesttech.net','bluekai.com','krxd.net','rlcdn.com','tapad.com','mathtag.com','agkn.com','yieldmo.com','media.net','ads-twitter.com','ads.linkedin.com'],
  social: ['facebook.net','facebook.com','connect.facebook.net','fbcdn.net','twitter.com','platform.twitter.com','linkedin.com','licdn.com','pinterest.com','pinimg.com','tiktok.com','tiktokcdn.com','snapchat.com','sc-static.net','reddit.com','redditstatic.com'],
  fingerprinting_or_identity: ['fingerprintjs.com','fpjs.io','iovation.com','threatmetrix.com','id5-sync.com','liveramp.com','permutive.com'],
};
const map = new Map();
map.set('localhost', 'demo-tracker'); // only used by the built-in DEMO site
for (const [cat, list] of Object.entries(L)) for (const d of list) map.set(d, cat);

export function classifyHost(host) {
  host = host.toLowerCase();
  if (map.has(host)) return { category: map.get(host), matched: host };
  const parts = host.split('.');
  for (let i = 0; i < parts.length - 1; i++) {
    const cand = parts.slice(i).join('.');
    if (map.has(cand)) return { category: map.get(cand), matched: cand };
  }
  return null;
}
export const TRACKER_LIST_NOTE = 'Starter list of ~85 well-known tracker domains. Not complete: an unlisted domain is NOT proof it is harmless.';
export const trackerCount = map.size;

export const trackerDomains = [...map.keys()].filter(d => d !== 'localhost' && d.length > 6);
