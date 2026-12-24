/* SHIBARIUM OBSERVATORY by shib-00 — safe DOM helpers. No innerHTML: static SVG markup is parsed with DOMParser and only SVG elements/attributes are imported. */
(function (root) {
  'use strict';
  var SVG_TAGS = { svg: 1, circle: 1, path: 1, rect: 1, g: 1, line: 1, polyline: 1, polygon: 1, ellipse: 1 };
  var SVG_ATTRS = { width: 1, height: 1, viewBox: 1, fill: 1, stroke: 1, 'stroke-width': 1, 'stroke-linecap': 1, 'stroke-linejoin': 1, opacity: 1, cx: 1, cy: 1, r: 1, d: 1, x: 1, y: 1, rx: 1, ry: 1, points: 1, x1: 1, x2: 1, y1: 1, y2: 1, class: 1, 'aria-hidden': 1, transform: 1 };
  function copyNode(src, doc) {
    var tag = src.localName;
    if (!SVG_TAGS[tag]) return null;
    var el = doc.createElementNS('http://www.w3.org/2000/svg', tag);
    for (var i = 0; i < src.attributes.length; i++) {
      var a = src.attributes[i];
      if (SVG_ATTRS[a.name]) el.setAttribute(a.name, a.value);
    }
    for (var c = src.firstChild; c; c = c.nextSibling) if (c.nodeType === 1) { var k = copyNode(c, doc); if (k) el.appendChild(k); }
    return el;
  }
  function svg(markup) {
    var parsed = new DOMParser().parseFromString(String(markup), 'image/svg+xml');
    var rootEl = parsed.documentElement;
    if (!rootEl || rootEl.localName !== 'svg' || parsed.getElementsByTagName('parsererror').length) return document.createElement('span');
    return copyNode(rootEl, document);
  }
  function setSvg(el, markup) { clear(el); el.appendChild(svg(markup)); return el; }
  function clear(el) { while (el && el.firstChild) el.removeChild(el.firstChild); return el; }
  var api = { svg: svg, setSvg: setSvg, clear: clear };
  root.SODom = api;
})(typeof self !== 'undefined' ? self : this);
