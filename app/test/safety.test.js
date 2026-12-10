import test from 'node:test';
import assert from 'node:assert/strict';
import { isPrivateIp } from '../lib/safety.js';

test('blocks home-network and loopback IPv4 addresses', () => {
  for (const ip of ['127.0.0.1', '10.1.2.3', '192.168.0.10', '172.16.5.5', '172.31.255.1', '169.254.169.254', '0.0.0.0', '100.64.0.1'])
    assert.equal(isPrivateIp(ip), true, ip);
});

test('allows ordinary public IPv4 addresses', () => {
  for (const ip of ['8.8.8.8', '1.1.1.1', '93.184.216.34', '172.32.0.1', '172.15.0.1'])
    assert.equal(isPrivateIp(ip), false, ip);
});

test('blocks private and mapped IPv6 addresses', () => {
  for (const ip of ['::1', '::', 'fd00::1', 'fe80::1', '::ffff:127.0.0.1'])
    assert.equal(isPrivateIp(ip), true, ip);
});

test('anything that is not an IP is treated as private (fail closed)', () => {
  assert.equal(isPrivateIp('not-an-ip'), true);
});
