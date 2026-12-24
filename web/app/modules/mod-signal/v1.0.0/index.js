/* mod-signal v1.0.0 — live status card, upper half: 4-state Shiba Inu HUD (inline SVG radar, left) +
   "Shibarium live status" title, status line and one-line headline (right), split 1 : 1.618 (golden ratio).
   The HUD colour, radar drift speed and ripple pulse follow the real live status (green / amber / red / gray).
   The lower half (metrics, updated time, X share) is rendered by mod-weather; CSS joins both halves into one card. */
(function (root) {
  'use strict';
  root.SOModules = root.SOModules || {};
  var HEAD_KEY = { green: 'v2HeadGreen', amber: 'v2HeadAmber', red: 'v2HeadRed', gray: 'v2HeadGray' };
  var SUB_KEY = { green: 'v2SubGreen', amber: 'v2SubAmber', red: 'v2SubRed', gray: 'v2SubGray' };
  /* Static HUD markup from the finalized design sample (shiba_radar.svg.html). STATE is replaced by the live level. */
  var HUD_SVG = '<svg class="shiba-radar" data-state="STATE" viewBox="0 0 160 160" aria-hidden="true" focusable="false"><defs><radialGradient id="shiba-aura-STATE" cx="50%" cy="50%" r="50%"><stop offset="0%" stop-opacity="0.62"/><stop offset="38%" stop-opacity="0.40"/><stop offset="68%" stop-opacity="0.14"/><stop offset="100%" stop-opacity="0"/></radialGradient><filter id="shiba-bloom-STATE" x="-20%" y="-20%" width="140%" height="140%"><feGaussianBlur stdDeviation="1.6"/></filter><radialGradient id="shiba-rec-STATE" cx="50%" cy="50%" r="50%"><stop offset="0%" stop-color="#F43F5E" stop-opacity="0.75"/><stop offset="55%" stop-color="#F43F5E" stop-opacity="0.30"/><stop offset="100%" stop-color="#F43F5E" stop-opacity="0"/></radialGradient></defs><circle class="shiba-radar__aura" cx="80" cy="80" r="60.0" fill="url(#shiba-aura-STATE)"/><g class="shiba-radar__wave shiba-radar__wave--a"><circle class="shiba-radar__wave-halo" cx="80" cy="80" r="47.50"/><circle class="shiba-radar__wave-line" cx="80" cy="80" r="47.50"/></g><g class="shiba-radar__wave shiba-radar__wave--b"><circle class="shiba-radar__wave-halo" cx="80" cy="80" r="47.50"/><circle class="shiba-radar__wave-line" cx="80" cy="80" r="47.50"/></g><circle class="shiba-radar__inner" cx="80" cy="80" r="34.87"/><path class="shiba-radar__cross" d="M116.35 80.00H131.19M43.65 80.00H28.81M80.00 116.35V131.19M80.00 43.65V28.81"/><g class="shiba-radar__ticks"><path class="shiba-radar__tick" d="M119.91 83.49L118.06 83.33 M119.46 86.96L117.63 86.64 M118.70 90.37L116.91 89.89 M117.65 93.70L115.91 93.07 M116.31 96.93L114.63 96.15 M112.82 102.98L111.30 101.92 M110.69 105.75L109.27 104.56 M108.33 108.33L107.02 107.02 M105.75 110.69L104.56 109.27 M102.98 112.82L101.92 111.30 M96.93 116.31L96.15 114.63 M93.70 117.65L93.07 115.91 M90.37 118.70L89.89 116.91 M86.96 119.46L86.64 117.63 M83.49 119.91L83.33 118.06 M76.51 119.91L76.67 118.06 M73.04 119.46L73.36 117.63 M69.63 118.70L70.11 116.91 M66.30 117.65L66.93 115.91 M63.07 116.31L63.85 114.63 M57.02 112.82L58.08 111.30 M54.25 110.69L55.44 109.27 M51.67 108.33L52.98 107.02 M49.31 105.75L50.73 104.56 M47.18 102.98L48.70 101.92 M43.69 96.93L45.37 96.15 M42.35 93.70L44.09 93.07 M41.30 90.37L43.09 89.89 M40.54 86.96L42.37 86.64 M40.09 83.49L41.94 83.33 M40.09 76.51L41.94 76.67 M40.54 73.04L42.37 73.36 M41.30 69.63L43.09 70.11 M42.35 66.30L44.09 66.93 M43.69 63.07L45.37 63.85 M47.18 57.02L48.70 58.08 M49.31 54.25L50.73 55.44 M51.67 51.67L52.98 52.98 M54.25 49.31L55.44 50.73 M57.02 47.18L58.08 48.70 M63.07 43.69L63.85 45.37 M66.30 42.35L66.93 44.09 M69.63 41.30L70.11 43.09 M73.04 40.54L73.36 42.37 M76.51 40.09L76.67 41.94 M83.49 40.09L83.33 41.94 M86.96 40.54L86.64 42.37 M90.37 41.30L89.89 43.09 M93.70 42.35L93.07 44.09 M96.93 43.69L96.15 45.37 M102.98 47.18L101.92 48.70 M105.75 49.31L104.56 50.73 M108.33 51.67L107.02 52.98 M110.69 54.25L109.27 55.44 M112.82 57.02L111.30 58.08 M116.31 63.07L114.63 63.85 M117.65 66.30L115.91 66.93 M118.70 69.63L116.91 70.11 M119.46 73.04L117.63 73.36 M119.91 76.51L118.06 76.67"/><path class="shiba-radar__tick shiba-radar__tick--major" d="M120.06 80.00L116.73 80.00 M114.70 100.03L111.81 98.36 M100.03 114.70L98.36 111.81 M80.00 120.06L80.00 116.73 M59.97 114.70L61.64 111.81 M45.30 100.03L48.19 98.36 M39.94 80.00L43.27 80.00 M45.30 59.97L48.19 61.64 M59.97 45.30L61.64 48.19 M80.00 39.94L80.00 43.27 M100.03 45.30L98.36 48.19 M114.70 59.97L111.81 61.64"/></g><g class="shiba-radar__outer"><path class="shiba-radar__bloom" d="M125.55 86.40A46.00 46.00 0 0 1 68.87 124.63 M51.68 116.25A46.00 46.00 0 0 1 46.91 48.05 M62.77 37.35A46.00 46.00 0 0 1 124.22 67.32" filter="url(#shiba-bloom-STATE)"/><path class="shiba-radar__arcs" d="M125.55 86.40A46.00 46.00 0 0 1 68.87 124.63 M51.68 116.25A46.00 46.00 0 0 1 46.91 48.05 M62.77 37.35A46.00 46.00 0 0 1 124.22 67.32"/></g><g class="shiba-radar__comet"><circle cx="80.00" cy="30.66" r="1.10" opacity="0.95"/><circle cx="77.78" cy="30.71" r="1.10" opacity="0.88"/><circle cx="75.57" cy="30.86" r="1.10" opacity="0.81"/><circle cx="73.36" cy="31.11" r="1.10" opacity="0.75"/><circle cx="71.17" cy="31.46" r="1.10" opacity="0.68"/><circle cx="68.99" cy="31.90" r="1.10" opacity="0.61"/><circle cx="66.84" cy="32.45" r="1.10" opacity="0.54"/><circle cx="64.71" cy="33.09" r="1.10" opacity="0.47"/><circle cx="62.62" cy="33.82" r="1.10" opacity="0.41"/><circle cx="60.56" cy="34.65" r="1.10" opacity="0.34"/><circle cx="58.54" cy="35.57" r="1.10" opacity="0.27"/><circle cx="56.56" cy="36.58" r="1.10" opacity="0.20"/><circle cx="54.63" cy="37.68" r="1.10" opacity="0.14"/><circle cx="52.76" cy="38.87" r="1.10" opacity="0.07"/></g><path class="shiba-radar__dog" transform="translate(80.00 81.48) scale(2.1876) translate(-32.086 -31.943)" fill-rule="evenodd" d="M40.1 17c-.1-.1-.2-.1-.5 .2c-.3 .2-1.1 1.5-1.3 1.4c-.3 0-.1-1.4-.2-1.7c-.1-.4-.1-.3-.2-.4c-.1-.1 0-.3-.3 0c-.2 .3-.9 1.2-1.2 1.7c-.3 .5-.3 .8-.6 1.2c-.3 .4-.8 .6-1.1 1.2c-.4 .5-.7 1.1-1 2.1c-.3 1-.5 2.8-.9 3.9c-.3 1-.8 1.6-1.3 2.4c-.5 .8-1.3 1.5-1.9 2.2c-.5 .8-.8 1-1.5 2.3c-.7 1.2-2.2 4.3-2.7 5.2c-.4 .9 0 .2-.1 .1c-.2-.1-.4-.4-.6-.5c-.3-.2-.5-.3-.8-.4c-.4-.1-.9-.2-1.3-.1c-.5 .1-1.1 .2-1.6 .5c-.6 .3-1.2 .8-1.5 1.3c-.4 .5-.5 1.2-.6 1.7c-.1 .4-.1 .5 0 .8c0 .3 .3 .9 .3 1.1c.1 .3-.2 0-.1 .3c.1 .2 .4 .8 .7 1.2c.4 .4 1 .9 1.4 1.1c.4 .3 .5 .3 .9 .4c.3 .1 .7 .2 1.1 .2c.3 0 .7 0 1.1-.1c.3 0 .8-.3 .9-.2c.2 .1 0 .6 .1 .9c.1 .2-.8 .4 .6 .5c1.4 .1 6.5 0 7.9 0c1.4-.1 .4-.2 .5-.3c0-.1 .1-.1 .1-.3c0-.2-.1-.6-.3-.8c-.1-.2-.3-.4-.6-.5c-.3-.1-1.3 0-1.4-.2c0-.2 .8-.7 1.1-1.1c.3-.4 .6-.9 .8-1.4c.2-.4 .3-.8 .3-1.2c0-.4-.3-.8-.1-1.2c.2-.4 .9-1.4 1.3-1.1c.3 .3 .4 2 .6 2.7c.1 .7-.1 .8 .2 1.7c.2 .8 .9 2.7 1.2 3.3c.3 .6 .1 .3 .6 .4c.4 0 1.6 .1 2.1 0c.4-.1 .5-.3 .6-.5c.1-.2 .1-.3 0-.5c0-.1-.2-.4-.3-.6c-.1-.1-.2-.2-.4-.3c-.2-.1-.6-.2-.8-.2c-.2-.1-.1-.1-.2-.3c-.1-.3-.2-.7-.2-1.3c-.1-.6-.2-1.1-.1-2.3c.1-1.2 .2-3.5 .5-4.7c.3-1.1 .9-1.3 1.2-2.1c.3-.7 .5-1.8 .6-2.3c.1-.5 .1-.6 .1-.9c-.1-.4-.3-.5-.4-1.4c-.1-.8 0-3 0-3.7c0-.7 .1-.4 .2-.6c.1-.1 .1-.2 .4-.3c.4-.1 1.4-.2 1.8-.3c.4 0 .5-.1 .7-.2c.2-.2 .5-.5 .7-.8c.2-.3 .4-.8 .5-1c.1-.3 .5-.3 0-.6c-.5-.3-2.3-.8-2.8-1c-.6-.2-.2 0-.3-.2c-.2-.3-.3-.9-.5-1.1c-.2-.3-.3-.4-.5-.5c-.3-.2-.9-.2-1.1-.6c-.1-.4 .2-1.3 .3-1.7c0-.4 0-.5-.1-.5zM23.2 41.3c.2-.1 .4-.1 .6 0c.3 0 .6 0 .6 .4c.1 .4-.1 1.6-.3 1.8c-.2 .3-.7-.1-.9-.2c-.3-.2-.5-.4-.6-.7c0-.2-.1-.5 0-.7c.1-.3 .4-.5 .6-.6z"/><g class="shiba-radar__rec"><circle class="shiba-radar__rec-halo" cx="114.13" cy="45.87" r="5.10" fill="url(#shiba-rec-STATE)"/><circle class="shiba-radar__rec-dot" cx="114.13" cy="45.87" r="2.23"/><circle class="shiba-radar__rec-core" cx="114.13" cy="45.87" r="0.74"/></g></svg>';
  /* SVG allow-list: only the shapes/gradients/filters the HUD uses; no style, href, script or event attributes. */
  var SVG_NS = 'http://www.w3.org/2000/svg';
  var HUD_TAGS = { svg: 1, defs: 1, radialGradient: 1, filter: 1, feGaussianBlur: 1, stop: 1, circle: 1, g: 1, path: 1 };
  var HUD_ATTRS = { 'class': 1, 'data-state': 1, viewBox: 1, 'aria-hidden': 1, focusable: 1, id: 1, cx: 1, cy: 1, r: 1, fill: 1, stroke: 1, offset: 1, 'stop-opacity': 1, 'stop-color': 1, x: 1, y: 1, width: 1, height: 1, stdDeviation: 1, d: 1, filter: 1, transform: 1, 'fill-rule': 1, opacity: 1 };
  function importNode(src) {
    if (!HUD_TAGS[src.localName]) return null;
    var el = document.createElementNS(SVG_NS, src.localName);
    for (var i = 0; i < src.attributes.length; i++) {
      var a = src.attributes[i];
      if (!HUD_ATTRS[a.name] || /^on/i.test(a.name)) continue;
      if (/url\(/i.test(a.value) && !/^url\(#[A-Za-z0-9_-]+\)$/.test(a.value)) continue; // only local fragment references
      el.setAttribute(a.name, a.value);
    }
    for (var c = src.firstChild; c; c = c.nextSibling) if (c.nodeType === 1) { var k = importNode(c); if (k) el.appendChild(k); }
    return el;
  }
  function hud(lv) {
    var markup = HUD_SVG.split('STATE').join(lv);
    var parsed = new DOMParser().parseFromString(markup, 'image/svg+xml');
    var rootEl = parsed.documentElement;
    if (!rootEl || rootEl.localName !== 'svg' || parsed.getElementsByTagName('parsererror').length) return document.createElement('span');
    return importNode(rootEl);
  }
  root.SOModules['mod-signal'] = {
    id: 'mod-signal', version: '1.0.0',
    mount: function (el, ctx) {
      var lv = ctx.level(ctx.heartbeat && ctx.heartbeat.data ? ctx.heartbeat.data.level : 'UNKNOWN');
      if (!HEAD_KEY[lv]) lv = 'gray';
      var wrap = ctx.h('div', 'verdict mod-signal lv-bg-' + lv + ' sr-head');
      wrap.setAttribute('data-level', lv);
      wrap.setAttribute('role', 'status');
      var zoneRadar = ctx.h('div', 'sr-zone-radar');
      zoneRadar.setAttribute('aria-hidden', 'true');
      zoneRadar.appendChild(hud(lv));
      wrap.appendChild(zoneRadar);
      var lines = ctx.h('div', 'sr-zone-text status-lines');
      lines.appendChild(ctx.h('span', 'eyebrow', ctx.t('v2StatusTitle')));
      lines.appendChild(ctx.h('span', 'l2', ctx.t(SUB_KEY[lv])));
      var sig = ctx.h('div', 'signal');
      sig.appendChild(ctx.h('h1', 'h-hero weather-headline l1', ctx.t(HEAD_KEY[lv])));
      lines.appendChild(sig);
      wrap.appendChild(lines);
      el.appendChild(wrap);
    },
    unmount: function () {}
  };
})(typeof self !== 'undefined' ? self : this);
