// جمعيتي — Service Worker (PWA + Offline App Shell + Device Notifications)
const CACHE_NAME = 'jamiyya-shell-v6.10';
const APP_SHELL = ['./', './index.html', './manifest.json', './admin.html'];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then((cache) => Promise.all(APP_SHELL.map((url) => cache.add(url).catch(() => {}))))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;

  const url = new URL(req.url);
  const isApi = url.hostname.endsWith('workers.dev') || url.pathname.startsWith('/api/');
  if (isApi) return;

  // Same-origin HTML pages: network-first, fall back to cache when offline
  if (url.origin === self.location.origin &&
      (req.mode === 'navigate' || url.pathname.endsWith('.html') || url.pathname.endsWith('/'))) {
    event.respondWith(
      fetch(req).then((res) => {
        if (res && res.ok) {
          const copy = res.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(req, copy));
        }
        return res;
      }).catch(() => caches.match(req).then((cached) => cached || caches.match('./index.html')))
    );
    return;
  }

  // Static assets (same-origin + CDN like Tailwind/Lucide/fonts): cache-first, refresh in background
  event.respondWith(
    caches.match(req).then((cached) => {
      const network = fetch(req).then((res) => {
        if (res && res.ok) {
          const copy = res.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(req, copy));
        }
        return res;
      }).catch(() => cached);
      return cached || network;
    })
  );
});

// Web Push: notification arrives even when the app is closed
self.addEventListener('push', (event) => {
  let data = {};
  try {
    data = event.data ? event.data.json() : {};
  } catch (e) {
    data = { body: event.data ? event.data.text() : '' };
  }
  const title = (data && data.title) || 'جمعيتي';
  const body = (data && data.body) || 'في تحديث جديد على جمعيتك';
  const url = (data && data.data && data.data.url) || './index.html';
  event.waitUntil(
    self.registration.showNotification(title, {
      body,
      dir: 'rtl',
      lang: 'ar',
      tag: 'jamiyya-update',
      renotify: true,
      data: { url },
    })
  );
});

self.addEventListener('notificationclick', (event) => {
  const target = (event.notification.data && event.notification.data.url) || './index.html';
  event.notification.close();
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clients) => {
      for (const client of clients) {
        if ('focus' in client && client.url && client.url.split('?')[0] === target.split('?')[0]) {
          return client.focus();
        }
      }
      if ('focus' in client && target === './index.html') return client.focus();
      if (self.clients.openWindow) return self.clients.openWindow(target);
    })
  );
});
