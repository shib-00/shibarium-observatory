/* mod-rpc-portfolio v1.0.0 — read-only balances & recent token history for any public address (Step 1). */
(function (root) {
  'use strict';
  root.SOModules = root.SOModules || {};
  var SAMPLE = '0x000000000000000000000000000000000000dEaD'; // well-known public burn address (not related to any user)
  function fmtBlock(n) { return typeof n === 'number' ? String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ',') : '—'; }
  function amt(v) {
    if (typeof v !== 'string') return '—';
    var m = v.match(/^(\d+)(\.\d{0,4})?/);
    if (!m) return '—';
    var f = (m[2] || '').replace(/0+$/, '').replace(/\.$/, '');
    return m[1].replace(/\B(?=(\d{3})+(?!\d))/g, ',') + f;
  }
  function shortAddr(a) { return typeof a === 'string' && a.length === 42 ? a.slice(0, 6) + '…' + a.slice(-4) : ''; }
  root.SOModules['mod-rpc-portfolio'] = {
    id: 'mod-rpc-portfolio', version: '1.0.0',
    mount: function (el, ctx) {
      var h = ctx.h;
      var wrap = h('div', 'pf');
      wrap.id = 'portfolio';
      wrap.appendChild(h('p', 'pfdesc', ctx.t('pfDesc')));
      var field = h('div', 'field');
      var input = document.createElement('input'); input.maxLength = 4096; /* input length cap (API limit 4096 chars) */
      input.type = 'text'; input.id = 'pf-input';
      input.setAttribute('autocomplete', 'off'); input.setAttribute('autocapitalize', 'off'); input.setAttribute('spellcheck', 'false');
      input.placeholder = ctx.t('pfPlaceholder');
      input.setAttribute('aria-label', ctx.t('pfPlaceholder'));
      field.appendChild(input);
      wrap.appendChild(field);
      var msg = h('p', 'detect'); msg.id = 'pf-msg'; msg.setAttribute('aria-live', 'polite');
      wrap.appendChild(msg);
      var btn = h('button', 'cta', ctx.t('pfBtn')); btn.type = 'button'; btn.id = 'pf-run';
      wrap.appendChild(btn);
      var smp = h('button', 'btn pf-sample', ctx.t('pfSample')); smp.type = 'button'; smp.id = 'pf-sample';
      wrap.appendChild(smp);
      var out = h('div', 'pf-out'); out.id = 'pf-out'; out.setAttribute('aria-live', 'polite');
      wrap.appendChild(out);
      wrap.appendChild(h('p', 'disc', ctx.t('disc')));
      el.appendChild(wrap);

      function stopped() { return ctx.moduleState && ctx.moduleState() !== 'ok'; }
      function run(addr) {
        if (stopped()) return;
        SODom.clear(out);
        msg.className = 'detect'; msg.textContent = ctx.t('pfLoading');
        btn.disabled = true; smp.disabled = true;
        var t0 = (root.performance && performance.now) ? performance.now() : 0;
        ctx.portfolio(addr).then(function (r) {
          btn.disabled = false; smp.disabled = false;
          if (stopped()) return;
          SODom.clear(out);
          if (!r || r.ok !== true) { msg.className = 'detect err'; msg.textContent = r && r.code === 'INVALID_ADDRESS' ? ctx.t('pfBad') : ctx.t('pfFail'); return; }
          msg.textContent = '';
          root.__SO_LAST_PORTFOLIO_MS = ((root.performance && performance.now) ? performance.now() : 0) - t0;
          var sum = h('div', 'res pf-sum');
          sum.setAttribute('data-kind', 'portfolio');
          var rh = h('div', 'rh'); rh.appendChild(h('span', 'rk', shortAddr(r.address))); rh.appendChild(h('span', 'badge', ctx.t('sourceLive'))); sum.appendChild(rh);
          var row = h('div', 'pf-bone');
          row.appendChild(h('span', 'k', ctx.t('pfBone')));
          var v = h('span', 'v', amt(r.bone)); v.id = 'pf-bone'; v.appendChild(h('small', '', ' BONE'));
          row.appendChild(v);
          sum.appendChild(row);
          var meta = ctx.t('blockLbl') + ' ' + fmtBlock(r.blockNumber) + (r.txCount !== null ? ' ・ ' + ctx.t('pfNonce') + ' ' + fmtBlock(r.txCount) : '') + (r.observedAt ? ' ・ ' + ctx.t('observedAt') + ' ' + ctx.dateLabel(r.observedAt) : '');
          sum.appendChild(h('div', 'rm', meta));
          out.appendChild(sum);

          var tk = h('div', 'res'); tk.id = 'pf-tokens';
          tk.appendChild(h('div', 'rk', ctx.t('pfTokens')));
          var ul = h('ul', 'pf-list');
          (r.tokens || []).forEach(function (t) {
            var li = h('li', 'pf-row');
            li.appendChild(h('span', 'n', t.symbol || shortAddr(t.address)));
            li.appendChild(h('span', 'b', amt(t.balance)));
            ul.appendChild(li);
          });
          tk.appendChild(ul);
          out.appendChild(tk);

          var ac = h('div', 'res'); ac.id = 'pf-activity';
          ac.appendChild(h('div', 'rk', ctx.t('pfActivity')));
          if (!Array.isArray(r.activity)) {
            var nf = h('p', 'rm', ctx.t('pfNoActivity')); nf.id = 'pf-activity-fail';
            ac.appendChild(nf);
            var why = h('p', 'rm', ctx.t('pfFailWhy') + ctx.t('pfNoActivityWhy')); why.id = 'pf-activity-why';
            ac.appendChild(why);
            var acts = h('div', 'pf-acts');
            var rb = h('button', 'btn pf-retry', ctx.t('pfRetry')); rb.type = 'button'; rb.id = 'pf-retry';
            rb.addEventListener('click', function () { run(r.address); });
            acts.appendChild(rb);
            if (/^0x[0-9a-fA-F]{40}$/.test(r.address || '')) {
              var ex = document.createElement('a');
              ex.className = 'btn pf-explorer'; ex.id = 'pf-explorer';
              ex.href = 'https://www.shibariumscan.io/address/' + r.address;
              ex.target = '_blank'; ex.rel = 'noopener noreferrer';
              ex.textContent = ctx.t('pfExplorer');
              acts.appendChild(ex);
            }
            ac.appendChild(acts);
          }
          else if (!r.activity.length) ac.appendChild(h('p', 'rm', ctx.t('pfEmpty')));
          else {
            var ul2 = h('ul', 'pf-list');
            r.activity.forEach(function (it) {
              var li = h('li', 'pf-row');
              var dir = it.direction === 'in' ? ctx.t('pfIn') : it.direction === 'out' ? ctx.t('pfOut') : ctx.t('pfOther');
              li.appendChild(h('span', 'n', dir + ' · ' + (it.tokenSymbol || shortAddr(it.tokenAddress) || '')));
              li.appendChild(h('span', 'b', '#' + fmtBlock(it.blockNumber)));
              ul2.appendChild(li);
            });
            ac.appendChild(ul2);
          }
          out.appendChild(ac);
        });
      }
      var secretStop = false;
      function submit() {
        var v = input.value.trim();
        if (!v && secretStop) { msg.className = 'detect err'; msg.textContent = ctx.t('pfSecret'); return; } // stopped: keep the secret warning
        var d = ctx.detect(v);
        if (d.kind === 'secret') { input.value = ''; msg.className = 'detect err'; msg.textContent = ctx.t('pfSecret'); if (ctx.revealWarning) ctx.revealWarning(msg); return; }
        if (!/^0x[0-9a-fA-F]{40}$/.test(v)) { msg.className = 'detect err'; msg.textContent = ctx.t('pfBad'); return; }
        run(v);
      }
      input.addEventListener('input', function () {
        if (ctx.detect(input.value).kind === 'secret') { secretStop = true; input.value = ''; msg.className = 'detect err'; msg.textContent = ctx.t('pfSecret'); if (ctx.revealWarning) ctx.revealWarning(msg); }
        else { secretStop = false; msg.className = 'detect'; msg.textContent = ''; }
      });
      input.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.keyCode === 13) { e.preventDefault(); submit(); } });
      btn.addEventListener('click', submit);
      smp.addEventListener('click', function () { input.value = SAMPLE; run(SAMPLE); });
    },
    unmount: function () {}
  };
})(typeof self !== 'undefined' ? self : this);
