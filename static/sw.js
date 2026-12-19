// ScamWatcher dashboard service worker: shows phone alerts.
// It caches nothing, so the dashboard is always loaded fresh (and still asks
// you to sign in).

self.addEventListener("install", function () { self.skipWaiting(); });
self.addEventListener("activate", function (event) { event.waitUntil(self.clients.claim()); });

self.addEventListener("push", function (event) {
    var data = {};
    try { data = event.data ? event.data.json() : {}; } catch (e) {}
    var title = data.title || "ScamWatcher";
    event.waitUntil(self.registration.showNotification(title, {
        body: data.body || "A submission needs you.",
        tag: data.tag || "sw",
        icon: "/static/icon-192.png",
        badge: "/static/icon-192.png",
        data: { url: data.url || "/" }
    }));
});

self.addEventListener("notificationclick", function (event) {
    event.notification.close();
    var path = (event.notification.data && event.notification.data.url) || "/";
    // Only ever open a page of this dashboard.
    if (path.charAt(0) !== "/" || path.charAt(1) === "/") path = "/";
    var target = new URL(path, self.location.origin).href;
    event.waitUntil(self.clients.matchAll({ type: "window", includeUncontrolled: true }).then(function (list) {
        for (var i = 0; i < list.length; i++) {
            if (list[i].url.indexOf(self.location.origin) === 0 && "focus" in list[i]) {
                list[i].navigate(target);
                return list[i].focus();
            }
        }
        return self.clients.openWindow(target);
    }));
});
