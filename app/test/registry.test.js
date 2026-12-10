import test from 'node:test';
import assert from 'node:assert/strict';
import { listScams, tally, toCsv } from '../lib/registry.js';

const run = (id, decision, url, rules, created) => [id, {
  id, kind: 'scan', url, decision, created,
  report: { verdict: { reason: `reason ${id}` }, findings: rules.map(rule => ({ rule, severity: 'block', title: rule })) },
}];
const runs = new Map([
  run('a', 'BLOCK', 'http://x.test/a', ['CLICKFIX'], '2026-12-10T10:00:00Z'),
  run('b', 'ALLOW', 'http://y.test/b', [], '2026-12-10T11:00:00Z'),
  run('c', 'WARN', 'http://z.test/c', ['CLICKFIX', 'CLIP-COMMAND'], '2026-12-10T12:00:00Z'),
]);

test('only BLOCK and WARN runs are kept, newest first', () => {
  const list = listScams(runs);
  assert.deepEqual(list.map(s => s.id), ['c', 'a']);
});

test('tally counts each technique and sorts by count', () => {
  const t = tally(listScams(runs));
  assert.equal(t[0].count, 2);
  assert.equal(t.length, 2);
});

test('CSV has a header and escapes quotes', () => {
  const list = listScams(runs); list[0].reason = 'said "hello"';
  const csv = toCsv(list).split('\n');
  assert.match(csv[0], /^when,type,verdict,target/);
  assert.ok(csv[1].includes('"said ""hello"""'));
  assert.equal(csv.length, 3);
});
