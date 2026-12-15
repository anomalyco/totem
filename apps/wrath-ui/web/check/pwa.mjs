// node web/check/pwa.mjs <built web directory>
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { runInNewContext } from 'node:vm';

const dir = resolve(process.argv[2]);
const file = name => readFileSync(join(dir, name));
const manifest = JSON.parse(file('manifest.webmanifest'));
assert.equal(manifest.display, 'standalone');
for (const size of [192, 512]) {
  const icon = manifest.icons.find(i => i.sizes === size + 'x' + size);
  assert.equal(file(icon.src).readUInt32BE(16), size);
  assert.equal(file(icon.src).readUInt32BE(20), size);
}

const origin = 'https://hub.invalid';
const scope = origin + '/';
const listeners = {};
const stored = new Map();
const cache = {
  put: async (key, response) => stored.set(key.url || key, response),
  match: async key => stored.get(key.url || key),
};
let online = true;
let version = 'initial';
const context = {
  URL, Request,
  self: { registration: { scope }, location: { origin }, addEventListener: (k, fn) => listeners[k] = fn },
  caches: { open: async () => cache },
  fetch: async request => {
    if (!online) throw new Error('offline');
    const path = new URL(request.url || request).pathname.slice(1);
    file(path || 'index.html');
    return { type: 'basic', status: 200, headers: new Headers(), version, clone() { return this; } };
  },
};
runInNewContext(file('sw.js').toString(), context);
const pending = [];
const waitUntil = work => pending.push(work);
listeners.install({ waitUntil });
await Promise.all(pending);
for (const name of readdirSync(dir, { recursive: true, withFileTypes: true })) {
  if (name.isFile() && name.name !== 'sw.js' && /\.(js|ttf|wasm|webmanifest)$/.test(name.name)) {
    const path = join(name.parentPath, name.name).slice(dir.length + 1);
    assert(stored.has(scope + path), 'missing offline asset: ' + path);
  }
}
for (const [url, init] of [
  ['v1/devices/abc/snapshot'], ['v1/statistics', { method: 'POST' }], ['app.js?token=secret'],
  ['app.js', { headers: { Authorization: 'Bearer test' } }], ['https://other.invalid/app.js'],
]) {
  listeners.fetch({ request: new Request(new URL(url, scope), init), waitUntil,
    respondWith: () => assert.fail('intercepted ' + url) });
}
function load() {
  let reply;
  listeners.fetch({ request: new Request(scope), waitUntil, respondWith: p => reply = p });
  return reply;
}
version = 'updated';
assert.equal((await load()).version, version);
await Promise.all(pending);
online = false;
assert.equal((await load()).version, version);
console.log('Install assets, API exclusion, network refresh and offline fallback passed');
