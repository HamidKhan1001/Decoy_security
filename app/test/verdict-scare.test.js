import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluate } from '../lib/verdict.js';

// A minimal "profile" as the scanner would produce it. Only the fields the scareware rule reads.
const profile = (finalUrl, text) => ({
  profile: 'desktop', label: 'Desktop', finalUrl, text, loaded: true, status: 200,
  events: [{ kind: 'listener', detail: 'beforeunload' }], stats: {}, requests: [], forms: [], baits: [], redirects: [], downloads: [], leaks: [], placed: [], partyDomains: [], errors: [], hiddenIframes: [], pwOutsideForm: false, humanCheck: null, tls: null,
});
const run = (finalUrl, text) => evaluate({ link: { signals: [] }, dnsInfo: {}, profiles: [profile(finalUrl, text)], cloak: false });
const rules = v => (v?.findings || []).map(f => f.rule);

test('"Microsoft support" text on microsoft.com alone is not scareware', () => {
  const v = run('https://www.microsoft.com/en-us/', 'Contact Microsoft support for help with your account');
  assert.ok(!rules(v).includes('SCAREWARE'));
});

test('the same words on an unknown site, plus a back-button trap, still warn', () => {
  const v = run('https://totally-unknown-site.example/', 'Your computer is infected. Call now. Microsoft support');
  assert.ok(rules(v).includes('SCAREWARE'));
});
