/* SHIBARIUM OBSERVATORY — service worker: app shell cache, network-first for config (kill switch must stay fresh). */
var VERSION = 'so-shell-v0.2.9';
var SHELL = [
  './', './index.html', './manifest.webmanifest',
  './styles/tokens.css', './styles/app.css',
  './src/i18n.js', './src/dom.js', './src/detect.js', './src/storage.js', './src/adapter.js', './src/share.js', './src/registry-default.js', './src/shell.js',
  './config/config.json', './config/modules.json', './data/fixtures.json',
  './modules/mod-signal/v1.0.0/index.js', './modules/mod-weather/v1.0.0/index.js', './modules/mod-tx-simulator/v1.0.0/index.js', './modules/mod-rpc-portfolio/v1.0.0/index.js', './modules/mod-omamori-radar/v1.0.0/index.js',
  './icons/icon.svg', './icons/icon-192.png', './icons/icon-512.png', './icons/shibite-avatar.jpg'
];
/* /logs/ detection that also catches percent-encoded aliases (/logs%2Fheartbeat.json, /%6Cogs/heartbeat.json)
   and duplicate slashes (//logs/...). Malformed percent-encoding fails closed when the raw path mentions "logs"
   or contains an undecodable "%6c"/"%6C" (the letter l). */
function isLogsPath(url) {
  var raw = url.pathname;
  var decoded = raw;
  var bad = false;
  try { decoded = decodeURIComponent(raw); } catch (e) { bad = true; }
  try { decoded = decodeURIComponent(decoded); } catch (e) { bad = true; } // double-encoded aliases
  var norm = function (s) { return s.replace(/\/+/g, '/').toLowerCase(); };
  if (/\/?logs\//.test(norm(raw)) || /\/?logs\//.test(norm(decoded))) return true;
  if (/^\/?logs$/.test(norm(decoded))) return true;
  if (bad && (/logs/i.test(raw) || /%6c/i.test(raw))) return true;
  return false;
}
/* /llms.txt (UNIT-00 Tool Shelf entrypoint for AI agents): always from the network, never cached,
   so agents always read the current shelf index after an update. Percent-encoded and duplicate-slash
   aliases are treated the same way; malformed percent-encoding fails closed when the raw path mentions "llms". */
function isLlmsPath(url) {
  var raw = url.pathname;
  var decoded = raw;
  var bad = false;
  try { decoded = decodeURIComponent(raw); } catch (e) { bad = true; }
  try { decoded = decodeURIComponent(decoded); } catch (e) { bad = true; }
  var norm = function (s) { return s.replace(/\/+/g, '/').toLowerCase(); };
  if (/(^|\/)llms\.txt$/.test(norm(raw)) || /(^|\/)llms\.txt$/.test(norm(decoded))) return true;
  if (bad && /llms/i.test(raw)) return true;
  return false;
}
function isNoStorePath(url) { return isLogsPath(url) || isLlmsPath(url); }
self.addEventListener('install', function (e) {
  e.waitUntil(caches.open(VERSION).then(function (c) { return c.addAll(SHELL); }).then(function () { return self.skipWaiting(); }));
});
self.addEventListener('activate', function (e) {
  e.waitUntil(caches.keys().then(function (keys) {
    return Promise.all(keys.filter(function (k) { return k !== VERSION; }).map(function (k) { return caches.delete(k); }));
  }).then(function () {
    return caches.open(VERSION).then(function (c) {
      return c.keys().then(function (reqs) {
        return Promise.all(reqs.filter(function (r) { return isNoStorePath(new URL(r.url)); }).map(function (r) { return c.delete(r); }));
      });
    });
  }).then(function () { return self.clients.claim(); }));
});
self.addEventListener('fetch', function (e) {
  var req = e.request;
  if (req.method !== 'GET') return;
  var url = new URL(req.url);
  if (url.origin !== location.origin) return;
  // public observation logs (/logs/*, e.g. /logs/heartbeat.json): always from the network, never cached,
  // so returning visitors (service worker installed) always read the latest heartbeat entry.
  if (isLogsPath(url)) {
    e.respondWith(fetch(req, { cache: 'no-store' }).catch(function () { return new Response('', { status: 504 }); }));
    return;
  }
  // /llms.txt: same network-only, never-cached handling as /logs/* (separate branch keeps the /logs/* branch unchanged).
  if (isLlmsPath(url)) {
    e.respondWith(fetch(req, { cache: 'no-store' }).catch(function () { return new Response('', { status: 504 }); }));
    return;
  }
  // status.json: network only (never serve a stale kill switch); failure lets the app fall back to last-good / fail-safe.
  if (/\/config\/status\.json$/.test(url.pathname)) return;
  // config & registry: network first, cache fallback
  if (/\/config\//.test(url.pathname) || /\/(local-)?api\//.test(url.pathname)) {
    e.respondWith(fetch(req).then(function (res) {
      if (res && res.ok && !/\/(local-)?api\//.test(url.pathname)) { var copy = res.clone(); caches.open(VERSION).then(function (c) { c.put(req, copy); }); }
      return res;
    }).catch(function () { return caches.match(req, { ignoreSearch: true }); }));
    return;
  }
  // app shell: cache first, then network (and update cache)
  e.respondWith(caches.match(req, { ignoreSearch: true }).then(function (hit) {
    var net = fetch(req).then(function (res) {
      if (res && res.ok) { var copy = res.clone(); caches.open(VERSION).then(function (c) { c.put(req, copy); }); }
      return res;
    }).catch(function () {
      if (hit) return hit;
      if (req.mode === 'navigate') return caches.match('./index.html');
      return new Response('', { status: 504 });
    });
    return hit || net;
  }));
});
