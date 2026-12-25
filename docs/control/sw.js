// Shows a notification that the hub sent to this browser, and opens the page when it is pressed.
// Safari shows them by itself. Nothing is kept for use without a connection.
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));
self.addEventListener("push", e => {
  let n = {};
  try { n = e.data.json().notification || {}; } catch (_) {}
  e.waitUntil(self.registration.showNotification(n.title || "Lynx Control", {body: n.body || "", tag: n.tag, icon: "icon-192.png"}));
});
self.addEventListener("notificationclick", e => {
  e.notification.close();
  e.waitUntil(self.clients.matchAll({type: "window", includeUncontrolled: true}).then(all => {
    const open = all.find(c => c.url.startsWith(self.registration.scope));
    return open ? open.focus() : self.clients.openWindow(self.registration.scope);
  }));
});
