import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeLink } from '../lib/linkintel.js';
import { registrable } from '../lib/domain.js';

const ids = u => analyzeLink(u).signals.map(s => s.id);

test('registrable domain handles two-part suffixes', () => {
  assert.equal(registrable('www.bbc.co.uk'), 'bbc.co.uk');
  assert.equal(registrable('a.b.example.com'), 'example.com');
  assert.equal(registrable('8.8.8.8'), '8.8.8.8');
});

test('flags a bank name inside a different domain', () => {
  const r = analyzeLink('https://paypal.secure-login.example.top/verify');
  assert.equal(r.lookalike?.brand, 'paypal');
  assert.ok(ids('https://paypal.secure-login.example.top/verify').includes('LI-LOOKALIKE'));
});

test('catches letter swaps (0 for o, rn for m)', () => {
  assert.equal(analyzeLink('https://paypa1.com/').lookalike?.brand, 'paypal');
  assert.equal(analyzeLink('https://rnicrosoft.com/').lookalike?.brand, 'microsoft');
});

test('the real brand domain is not flagged', () => {
  assert.equal(analyzeLink('https://www.paypal.com/signin').lookalike, null);
  assert.equal(analyzeLink('https://accounts.google.com/').lookalike, null);
});

test('flags "name@" tricks, bare IPs, http and shorteners', () => {
  assert.ok(ids('https://google.com@evil.example/').includes('LI-USERINFO'));
  assert.ok(ids('http://203.0.113.9/login').includes('LI-IP-HOST'));
  assert.ok(ids('http://example.com/').includes('LI-HTTP'));
  assert.ok(ids('https://bit.ly/abc').includes('LI-SHORT'));
});

test('a plain honest link has no signals', () => {
  assert.deepEqual(ids('https://example.com/about'), []);
});
