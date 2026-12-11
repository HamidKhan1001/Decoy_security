import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const EXT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'extension');
const manifest = JSON.parse(fs.readFileSync(path.join(EXT, 'manifest.json'), 'utf8'));
const exists = f => fs.existsSync(path.join(EXT, f));

test('manifest is Manifest V3 with a name and version', () => {
  assert.equal(manifest.manifest_version, 3);
  assert.ok(manifest.name && manifest.version);
});

test('every file the manifest points to exists', () => {
  const files = [manifest.background?.service_worker, manifest.action?.default_popup, manifest.options_page, manifest.options_ui?.page,
    ...Object.values(manifest.icons || {}), ...Object.values(manifest.action?.default_icon || {}),
    ...(manifest.content_scripts || []).flatMap(c => [...(c.js || []), ...(c.css || [])])].filter(Boolean);
  assert.ok(files.length >= 4);
  for (const f of files) assert.ok(exists(f), 'missing ' + f);
});

test('the extension asks only for permissions it needs (no all-sites history or cookies)', () => {
  const perms = manifest.permissions || [];
  for (const bad of ['history', 'cookies', 'webRequestBlocking', 'debugger', 'management']) assert.ok(!perms.includes(bad), 'unexpected permission ' + bad);
});

test('no API key or token is shipped inside the extension', () => {
  const leak = /(sk-[A-Za-z0-9]{20,}|eyJhbGciOi[A-Za-z0-9._-]{30,}|service_role)/;
  for (const f of fs.readdirSync(EXT).filter(f => /\.(js|html|json|css)$/.test(f))) assert.ok(!leak.test(fs.readFileSync(path.join(EXT, f), 'utf8')), 'secret-like text in ' + f);
});
