/* mod-omamori-radar v1.0.0 — read-only contract address check ("paste an address, see danger signs"). Step 2. */
(function (root) {
  'use strict';
  // Public contracts / well-known public burn address only (not related to any user).
  var TRY = [
    ['om-try-wbone', 'omTryWbone', '0xc76f4c819d820369fb2d7c1531ab3bb18e6fe8d8'],
    ['om-try-vebone', 'omTryVebone', '0xc474445b9406d24271d2ed3dc719cff731033f5d'],
    ['om-try-dead', 'omTryDead', '0x000000000000000000000000000000000000dead']
  ];
  function shortAddr(a) { return typeof a === 'string' && a.length === 42 ? a.slice(0, 6) + '…' + a.slice(-4) : ''; }
  root.SOModules = root.SOModules || {};
  root.SOModules['mod-omamori-radar'] = {
    id: 'mod-omamori-radar', version: '1.0.0',
    mount: function (el, ctx) {
      var h = ctx.h;
      var wrap = h('div', 'om');
      wrap.id = 'omamori';
      wrap.appendChild(h('p', 'pfdesc', ctx.t('omDesc')));
      var field = h('div', 'field');
      var input = document.createElement('input'); input.maxLength = 4096; /* input length cap (API limit 4096 chars) */
      input.type = 'text'; input.id = 'om-input';
      input.setAttribute('autocomplete', 'off'); input.setAttribute('autocapitalize', 'off'); input.setAttribute('spellcheck', 'false');
      input.placeholder = ctx.t('omPlaceholder');
      input.setAttribute('aria-label', ctx.t('omPlaceholder'));
      field.appendChild(input);
      wrap.appendChild(field);
      var msg = h('p', 'detect'); msg.id = 'om-msg'; msg.setAttribute('aria-live', 'polite');
      wrap.appendChild(msg);
      var btn = h('button', 'cta', ctx.t('omBtn')); btn.type = 'button'; btn.id = 'om-run';
      wrap.appendChild(btn);
      wrap.appendChild(h('p', 'om-trylbl', ctx.t('omTry')));
      var tries = h('div', 'om-tries');
      var tryBtns = TRY.map(function (x) {
        var b = h('button', 'btn om-try', ctx.t(x[1])); b.type = 'button'; b.id = x[0];
        b.setAttribute('data-address', x[2]);
        b.addEventListener('click', function () { input.value = x[2]; run(x[2]); });
        tries.appendChild(b);
        return b;
      });
      wrap.appendChild(tries);
      var out = h('div', 'om-out'); out.id = 'om-out'; out.setAttribute('aria-live', 'polite');
      wrap.appendChild(out);
      wrap.appendChild(h('p', 'disc', ctx.t('omLimit')));
      wrap.appendChild(h('p', 'disc', ctx.t('disc')));
      el.appendChild(wrap);

      var seq = 0;
      function stopped() { return ctx.moduleState && ctx.moduleState() !== 'ok'; }
      function busy(b) { btn.disabled = b; tryBtns.forEach(function (x) { x.disabled = b; }); }
      function run(addr) {
        if (stopped()) return;
        var my = ++seq;
        SODom.clear(out);
        msg.className = 'detect'; msg.textContent = ctx.t('omLoading');
        busy(true);
        var t0 = (root.performance && performance.now) ? performance.now() : 0;
        ctx.scan(addr).then(function (r) {
          if (my !== seq) return;
          busy(false);
          if (stopped()) return;
          SODom.clear(out);
          root.__SO_LAST_SCAN_MS = ((root.performance && performance.now) ? performance.now() : 0) - t0;
          msg.textContent = '';
          out.appendChild(ctx.renderScan(r, addr));
        }, function () {
          if (my !== seq) return;
          busy(false);
          msg.className = 'detect err'; msg.textContent = ctx.t('omFail');
        });
      }
      var secretStop = false;
      function submit() {
        var v = input.value.trim();
        var d = ctx.detect(v);
        if (d.kind === 'secret') { input.value = ''; secretStop = true; msg.className = 'detect err'; msg.textContent = ctx.t('dSecret'); if (ctx.revealWarning) ctx.revealWarning(msg); return; }
        if (!v && secretStop) { msg.className = 'detect err'; msg.textContent = ctx.t('dSecret'); if (ctx.revealWarning) ctx.revealWarning(msg); return; }
        if (!/^0x[0-9a-fA-F]{40}$/.test(v)) { msg.className = 'detect err'; msg.textContent = ctx.t('omBad'); return; }
        run(v);
      }
      input.addEventListener('input', function () {
        if (ctx.detect(input.value).kind === 'secret') { input.value = ''; secretStop = true; msg.className = 'detect err'; msg.textContent = ctx.t('dSecret'); if (ctx.revealWarning) ctx.revealWarning(msg); }
        else { secretStop = false; msg.className = 'detect'; msg.textContent = ''; }
      });
      input.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.keyCode === 13) { e.preventDefault(); submit(); } });
      btn.addEventListener('click', submit);
    },
    unmount: function () {}
  };
})(typeof self !== 'undefined' ? self : this);
