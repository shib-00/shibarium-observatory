/* privacy.html / terms.html: language from ?lang= (ja default). No storage, no network. */
(function () {
  'use strict';
  var q = (location.search.match(/[?&]lang=(ja|en)\b/) || [])[1] || 'ja';
  function apply(l) {
    document.documentElement.lang = l;
    ['ja', 'en'].forEach(function (x) { var s = document.getElementById('doc-' + x); if (s) s.hidden = x !== l; var a = document.getElementById('lang-' + x); if (a) { if (x === l) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current'); } });
    var back = document.getElementById('back'); if (back) { back.href = './?lang=' + l; back.textContent = l === 'ja' ? '← アプリに戻る' : '← Back to the app'; }
    document.title = (document.getElementById('doc-' + l).getAttribute('data-title') || '') + ' | SHIBARIUM OBSERVATORY';
    document.querySelectorAll('.legalnav a[data-page]').forEach(function (a) { a.href = a.getAttribute('data-page') + '?lang=' + l; a.textContent = a.getAttribute('data-' + l); });
  }
  document.querySelectorAll('.langs a').forEach(function (a) { a.addEventListener('click', function (e) { e.preventDefault(); var l = a.getAttribute('data-lang'); history.replaceState(null, '', '?lang=' + l); apply(l); }); });
  apply(q);
})();
