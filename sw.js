/* Popcorn English · lock-screen words were removed: this worker only cleans itself up */
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil((async () => {
  try { const s = await self.registration.pushManager.getSubscription(); if (s) await s.unsubscribe(); } catch (_) {}
  await self.registration.unregister();
})()));
