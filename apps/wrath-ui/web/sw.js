// build.sh supplies the exact public files for this build, including wasm-bindgen imports.
const prefix = 'wrath-shell:' + self.registration.scope + ':';
const cacheName = prefix + version;
const shell = new Set(files.map(path => new URL(path, self.registration.scope).href));

function cacheable(response) {
  return response.status === 200 && !response.redirected && response.type === 'basic' &&
    !/no-store|private/i.test(response.headers.get('Cache-Control') || '');
}

self.addEventListener('install', event => {
  event.waitUntil(caches.open(cacheName).then(cache => Promise.all([...shell].map(async url => {
    const response = await fetch(new Request(url, { redirect: 'error', credentials: 'omit' }));
    if (!cacheable(response)) throw new Error('Public shell unavailable');
    await cache.put(url, response);
  }))).then(() => self.skipWaiting()));
});

self.addEventListener('activate', event => {
  event.waitUntil(caches.keys().then(keys => Promise.all(keys
    .filter(key => key.startsWith(prefix) && key !== cacheName)
    .map(key => caches.delete(key)))).then(() => self.clients.claim()));
});

self.addEventListener('fetch', event => {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== 'GET' || url.origin !== self.location.origin ||
      url.pathname.startsWith('/v1/') || request.headers.has('Authorization') ||
      !shell.has(url.href)) return;

  event.respondWith((async () => {
    try {
      const response = await fetch(request, { redirect: 'error' });
      if (cacheable(response)) {
        const copy = response.clone();
        event.waitUntil(caches.open(cacheName).then(cache => cache.put(url.href, copy)).catch(() => {}));
      }
      return response;
    } catch (error) {
      const cached = await caches.open(cacheName).then(cache => cache.match(url.href));
      if (cached) return cached;
      throw error;
    }
  })());
});
