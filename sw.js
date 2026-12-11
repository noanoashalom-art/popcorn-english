/* Popcorn English · service worker: only shows lock-screen words (no caching, so the app is always fresh) */
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('push', e => {
  let d = {}; try { d = e.data ? e.data.json() : {}; } catch (_) { d = { title: 'Popcorn English', body: e.data ? e.data.text() : '' }; }
  e.waitUntil(self.registration.showNotification(d.title || 'Popcorn English', { body: d.body || '', icon: 'icon-192.png', badge: 'icon-192.png', tag: 'popcorn-word', renotify: true, lang: 'en', data: { url: d.url || './' } }));
});
self.addEventListener('notificationclick', e => {
  e.notification.close();
  const url = new URL((e.notification.data && e.notification.data.url) || './', self.registration.scope).href;
  e.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(ws => {
    for (const w of ws) if ('focus' in w) { if (w.navigate) w.navigate(url); return w.focus(); }
    return self.clients.openWindow(url);
  }));
});
