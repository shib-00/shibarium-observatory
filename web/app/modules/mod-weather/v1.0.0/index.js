/* mod-weather v1.0.0 — live status card, lower half: gas estimate + latest block, updated time / source /
   refresh interval, and 1-tap X share. Live data (block number, gas cost) is shown when connected. */
(function (root) {
  'use strict';
  root.SOModules = root.SOModules || {};
  function timeLabel(iso) { var d = new Date(iso); if (isNaN(d.getTime())) return '—'; var p = function (n) { return ('0' + n).slice(-2); }; return p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds()); }
  // Time zone of the displayed local time: abbreviation (JST, PST...) when the browser gives one, else UTC offset.
  function tzLabel(iso) {
    var d = new Date(iso); if (isNaN(d.getTime())) d = new Date();
    try {
      var parts = new Intl.DateTimeFormat('en-US', { timeZoneName: 'short' }).formatToParts(d);
      for (var i = 0; i < parts.length; i++) if (parts[i].type === 'timeZoneName' && /^[A-Za-z]{2,6}$/.test(parts[i].value)) return parts[i].value;
    } catch (e) { /* fall through to offset */ }
    var off = -d.getTimezoneOffset();
    if (off === 540) return 'JST'; // Asia/Tokyo (some browsers report only GMT+9)
    var a = Math.abs(off), p = function (n) { return ('0' + n).slice(-2); };
    return 'UTC' + (off < 0 ? '-' : '+') + p(Math.floor(a / 60)) + ':' + p(a % 60);
  }
  function fmtBlock(n) { return typeof n === 'number' ? String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ',') : ''; }
  var TINT = { green: 'w-green', amber: 'w-amber', red: 'w-red', gray: 'w-slate' };
  root.SOModules['mod-weather'] = {
    id: 'mod-weather', version: '1.0.0',
    mount: function (el, ctx) {
      var H = ctx.heartbeat || {};
      var hb = H.data || {};
      var isLive = H.live === true;
      var lv = ctx.level(hb.level);
      if (!TINT[lv]) lv = 'gray';
      var gasKey = hb.gas === 'high' ? 'gasHigh' : hb.gas === 'mid' ? 'gasMid' : hb.gas === 'low' ? 'gasLow' : 'gasUnknown';
      var safeKey = lv === 'green' ? 'safeGood' : lv === 'amber' ? 'safeCaution' : lv === 'red' ? 'safeBad' : 'lv_gray';
      var card = ctx.h('div', 'weather mod-weather ' + TINT[lv]);
      card.setAttribute('data-level', lv);

      // observed date + LIVE / cached tag (kept; shown on the right of the latest-block row, or in the footer when offline)
      var d = ctx.h('span', 'd');
      if (isLive) {
        var live = H.source === 'live' && !H.stale;
        var tag = ctx.h('span', 'livetag' + (live ? '' : ' stale'), live ? ctx.t('liveTag') : ctx.t('cachedTag'));
        tag.id = 'weather-live';
        tag.setAttribute('data-live', live ? 'true' : 'false');
        d.appendChild(tag);
      }
      var dl = H.observedAt ? ctx.dateLabel(H.observedAt) : '—';
      d.appendChild(ctx.h('span', 'dt', dl));

      var metrics = ctx.h('div', 'metrics');
      function metric(k, v, small, smallId) {
        var m = ctx.h('div', 'metric');
        m.appendChild(ctx.h('span', 'k', k));
        var vv = ctx.h('span', 'v', v);
        var sm = null;
        if (small) { sm = document.createElement('small'); sm.textContent = small; }
        if (smallId && sm) sm.id = smallId;
        if (sm) vv.appendChild(sm);
        m.appendChild(vv); return m;
      }
      // left: gas estimate (live: gwei value + level word and cost; offline: level word)
      var gm;
      if (isLive && typeof hb.gwei === 'number') gm = metric(ctx.t('gas'), hb.gwei + ' ' + ctx.t('v2GasUnit'), ctx.t(gasKey) + (hb.gasBone ? ' · ' + hb.gasBone : ''));
      else gm = metric(ctx.t('gas'), ctx.t(gasKey), hb.gasBone || '');
      var gsm = gm.querySelector('.v small'); if (gsm) gsm.id = 'weather-gas'; else gm.querySelector('.v').id = 'weather-gas';
      metrics.appendChild(gm);
      // right: latest block (live) or anomaly check (offline fixture). #weather-block wraps label + value.
      var bm;
      if (isLive) {
        bm = metric(ctx.t(ctx.lang === 'en' ? 'v2BlockEn' : 'v2Block'), typeof hb.blockNumber === 'number' ? '#' + fmtBlock(hb.blockNumber) : ctx.t('v2BlockNa'), '');
        // .wlive / #weather-block hooks kept for the existing live-weather checks (display: contents, no box of its own)
        var hook = ctx.h('span', 'wlive');
        hook.id = 'weather-block';
        while (bm.firstChild) hook.appendChild(bm.firstChild);
        bm.appendChild(hook);
        bm.querySelector('.v').classList.add('bv');
      } else {
        bm = metric(ctx.t('safety'), ctx.t(safeKey), '');
      }
      metrics.appendChild(bm);
      card.appendChild(metrics);
      var shareText = ctx.share.weatherText(ctx.lang, { gas: ctx.t(gasKey), safety: ctx.t(safeKey) }, dl);
      var allowed = ctx.canExternal('mod-weather');
      var btn = ctx.h('button', 'share');
      btn.type = 'button';
      btn.id = 'weather-share';
      btn.appendChild(document.createTextNode(allowed ? ctx.t('share') : ctx.t('shareBlocked')));
      btn.setAttribute('data-share-text', shareText);
      if (!allowed) { btn.setAttribute('aria-disabled', 'true'); btn.disabled = true; }
      btn.addEventListener('click', function () {
        if (!ctx.canExternal('mod-weather')) return;
        ctx.openShare(shareText);
      });

      var foot = ctx.h('div', 'weather-foot');
      if (isLive) {
        var src = ctx.h('div', 'wsrc'); src.id = 'weather-src';
        var upd = ctx.h('span', 'u');
        upd.appendChild(ctx.h('span', 'k', ctx.t('wUpdated') + ' '));
        var tv = ctx.h('span', 'v', H.observedAt ? timeLabel(H.observedAt) : '—'); tv.id = 'weather-updated';
        upd.appendChild(tv);
        if (H.observedAt) { var tz = ctx.h('span', 'tz', tzLabel(H.observedAt)); tz.id = 'weather-tz'; upd.appendChild(tz); }
        src.appendChild(upd);
        src.appendChild(d); // observed date + LIVE / cached tag
        var so = ctx.h('span', 's', ctx.t('wSource')); so.id = 'weather-source';
        src.appendChild(so);
        var iv = ctx.h('span', 'i', ctx.t('wInterval').replace('{n}', String(Math.round((ctx.weatherRefreshMs || 20000) / 1000)))); iv.id = 'weather-interval';
        src.appendChild(iv);
        foot.appendChild(src);
      } else {
        foot.appendChild(d);
      }
      foot.appendChild(btn);
      card.appendChild(foot);
      el.appendChild(card);
    },
    unmount: function () {}
  };
})(typeof self !== 'undefined' ? self : this);
