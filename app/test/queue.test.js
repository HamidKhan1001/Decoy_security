import test from 'node:test';
import assert from 'node:assert/strict';
import { limiter } from '../lib/queue.js';

const sleep = ms => new Promise(r => setTimeout(r, ms));

test('never runs more than n jobs at once', async () => {
  const run = limiter(2); let now = 0, peak = 0;
  const job = async () => { now++; peak = Math.max(peak, now); await sleep(20); now--; };
  await Promise.all(Array.from({ length: 6 }, () => run(job)));
  assert.equal(peak, 2);
});

test('runs waiting jobs in first-in-first-out order', async () => {
  const run = limiter(1); const order = [];
  await Promise.all([1, 2, 3, 4].map(n => run(async () => { await sleep(5); order.push(n); })));
  assert.deepEqual(order, [1, 2, 3, 4]);
});

test('a failing job does not block the ones behind it', async () => {
  const run = limiter(1);
  const bad = run(async () => { throw new Error('boom'); });
  const good = run(async () => 'ok');
  await assert.rejects(bad, /boom/);
  assert.equal(await good, 'ok');
});

test('reports how many are running and waiting', async () => {
  const run = limiter(1);
  const a = run(() => sleep(30)); run(() => sleep(1)); run(() => sleep(1));
  assert.equal(run.active(), 1);
  assert.equal(run.waiting(), 2);
  await a;
});
