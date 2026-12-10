import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { canonical, chainTimeline, verifyChain, sign, verify } from '../lib/report.js';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'decoy-test-'));
const build = () => {
  const timeline = chainTimeline([{ t: 1, what: 'opened page' }, { t: 2, what: 'typed bait' }, { t: 3, what: 'request to stranger' }]);
  const report = { id: 'r1', verdict: { decision: 'BLOCK' }, timeline };
  report.integrity = sign(report, dir);
  return report;
};

test('canonical JSON ignores key order and undefined values', () => {
  assert.equal(canonical({ b: 1, a: [2, { d: 1, c: undefined }] }), canonical({ a: [2, { d: 1 }], b: 1 }));
});

test('a fresh report verifies', () => {
  const v = verify(build());
  assert.deepEqual(v, { hashMatches: true, signatureValid: true, timelineChain: true });
});

test('changing a verdict after signing is detected', () => {
  const r = build(); r.verdict.decision = 'ALLOW';
  const v = verify(r);
  assert.equal(v.hashMatches, false);
  assert.equal(v.signatureValid, false);
});

test('editing the timeline breaks the hash chain', () => {
  const r = build();
  r.timeline.entries[1].what = 'nothing happened';
  assert.equal(verifyChain(r.timeline.entries), false);
});

test('removing a timeline entry breaks the hash chain', () => {
  const { entries } = chainTimeline([{ a: 1 }, { a: 2 }, { a: 3 }]);
  assert.equal(verifyChain([entries[0], entries[2]]), false);
});

test('a report with no signature is reported as an error, not a pass', () => {
  assert.ok(verify({ verdict: {} }).error);
});
