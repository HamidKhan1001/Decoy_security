import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { makeBaits, makeNeedles, findBait } from '../lib/baits.js';

test('every scan gets different bait values', () => {
  const a = makeBaits(), b = makeBaits();
  const pw = x => x.list.find(i => i.key === 'password').value;
  assert.notEqual(pw(a), pw(b));
});

test('the fake card number passes the Luhn check', () => {
  const card = makeBaits().list.find(i => i.key === 'card').value;
  let sum = 0;
  [...card].reverse().forEach((c, i) => { let d = +c; if (i % 2) { d *= 2; if (d > 9) d -= 9; } sum += d; });
  assert.equal(card.length, 16);
  assert.equal(sum % 10, 0);
});

test('finds a leaked value in plain text, URL, base64, hex and hashes', () => {
  const baits = makeBaits().list; const secret = baits.find(i => i.key === 'password');
  const forms = {
    plain: `p=${secret.value}`,
    base64: Buffer.from(secret.value).toString('base64'),
    hex: Buffer.from(secret.value).toString('hex'),
    sha256: crypto.createHash('sha256').update(secret.value).digest('hex'),
    md5: crypto.createHash('md5').update(secret.value).digest('hex'),
  };
  for (const [name, hay] of Object.entries(forms)) {
    const hits = findBait(hay, baits);
    assert.ok(hits.some(h => h.key === 'password'), `missed the ${name} form`);
  }
});

test('does not report bait that is not in the traffic', () => {
  const baits = makeBaits().list;
  assert.deepEqual(findBait('GET /index.html?utm=abc123 HTTP/1.1', baits), []);
  assert.deepEqual(findBait('', baits), []);
});

test('a very short value is never searched for as plain text', () => {
  const plain = makeNeedles(['abc']).filter(n => n.enc === 'plain text' || n.enc === 'base64');
  assert.deepEqual(plain, []);
});
