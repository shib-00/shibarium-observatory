/* mod-tx-simulator v1.0.0 — Bodyguard + safety check behind ONE auto-detecting input, plus "10-second sample" */
(function (root) {
  'use strict';
  root.SOModules = root.SOModules || {};
  root.SOModules['mod-tx-simulator'] = {
    id: 'mod-tx-simulator', version: '1.0.0',
    mount: function (el, ctx) {
      var h = ctx.h;
      // Colour-dot class per level. Not the first letter: 'amber' -> 'y', 'gray' -> 'u' (CSS: .g/.y/.r/.u).
      var card = h('div', 'guard mod-tx-simulator');
      var head = h('div', 'ghead');
      var ht = h('h2', 'h-section', ctx.t('v2Check')); ht.id = 'ck-title';
      head.appendChild(ht);
      card.appendChild(head);
      // v1.0.5 first-look summary: 3 lines (what it is / what it never does / what the colours mean), directly above the input.
      var dsc = h('div', 'desc about3'); dsc.id = 'about3';
      // The 4-colour legend now lives once in the always-visible first-look card, so it is not repeated here.
      [['about1', 'a1'], ['about2', 'a2']].forEach(function (x) {
        var line = h('p', x[1]);
        line.textContent = ctx.t(x[0]);
        dsc.appendChild(line);
      });
      card.appendChild(dsc);

      var field = h('div', 'field');
      SODom.setSvg(field, '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round" aria-hidden="true"><rect x="5" y="4" width="14" height="17" rx="2"/><path d="M9 4V2.5h6V4"/></svg>');
      var input = document.createElement('input'); /* main input: no maxlength (calldata can be long); API caps at 4096 chars */
      input.type = 'text'; input.id = 'check-input';
      input.setAttribute('autocomplete', 'off'); input.setAttribute('autocapitalize', 'off'); input.setAttribute('spellcheck', 'false');
      input.placeholder = ctx.t('placeholder');
      input.setAttribute('aria-label', ctx.t('inputLabel'));
      field.appendChild(input);
      card.appendChild(field);

      var det = h('div', 'detect');
      det.id = 'detect-hint'; det.setAttribute('aria-live', 'polite');
      card.appendChild(det);

      var samples = h('div', 'samples');
      samples.setAttribute('role', 'group');
      var sl = h('span', 'lbl', ctx.t('v2SampleLbl')); sl.id = 'smp-lbl'; samples.appendChild(sl); samples.setAttribute('aria-labelledby', 'smp-lbl');
      var chosen = ctx.sampleChoice();
      ['green', 'amber', 'red'].forEach(function (k) {
        var c = h('button', 'chip');
        c.type = 'button'; c.id = 'sample-' + k; c.setAttribute('data-sample', k);
        c.appendChild(document.createTextNode(ctx.t('s_' + k)));
        c.setAttribute('aria-pressed', chosen === k ? 'true' : 'false');
        c.addEventListener('click', function () {
          if (!ctx.canRun()) return;
          ctx.setSampleChoice(k);
          ctx.runSample(k, c);
        });
        samples.appendChild(c);
      });
      card.appendChild(samples);

      var cta = h('button', 'cta');
      cta.type = 'button'; cta.id = 'cta-sample';
      function refreshCta() {
        cta.textContent = ctx.t('v2Cta');
        cta.className = 'cta';
      }
      function showDetect() {
        var d = ctx.detect(input.value);
        det.className = 'detect';
        if (d.kind === 'empty') det.textContent = '';
        else if (d.kind === 'secret') { det.className = 'detect err'; det.textContent = ctx.t('dSecret'); }
        else if (d.kind === 'invalid') { det.className = 'detect err'; det.textContent = ctx.t('dInvalid'); }
        else det.textContent = ctx.t({ address: 'dAddress', url: 'dUrl', txhash: 'dTxHash', calldata: 'dCalldata', json: 'dJson' }[d.kind]);
        refreshCta();
      }
      var secretStop = false;
      input.addEventListener('input', function () {
        var d = ctx.detect(input.value);
        if (d.kind === 'secret') {
          // never keep secret-like input; clear it and keep the warning visible
          secretStop = true;
          input.value = '';
          det.className = 'detect err'; det.textContent = ctx.t('dSecret');
          refreshCta();
          if (ctx.revealWarning) ctx.revealWarning(det);
          return;
        }
        secretStop = false;
        showDetect();
      });
      function submit() {
        if (!ctx.canRun()) return;
        var v = input.value.trim();
        if (!v && secretStop) { det.className = 'detect err'; det.textContent = ctx.t('dSecret'); input.focus(); return; } // stopped: never fall through to a sample result
        if (!v) { ctx.runSample(ctx.sampleChoice(), cta); return; }
        var d = ctx.detect(v);
        if (d.kind === 'secret') { input.value = ''; showDetect(); return; }
        if (d.kind === 'invalid' || d.kind === 'empty') { det.className = 'detect err'; det.textContent = ctx.t('dInvalid'); input.focus(); return; }
        ctx.runInput(v, d, cta);
      }
      input.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.keyCode === 13) { e.preventDefault(); submit(); } });
      cta.addEventListener('click', submit);
      refreshCta();
      if (!ctx.canRun()) {
        [input, cta].concat([].slice.call(samples.querySelectorAll('button'))).forEach(function (x) { x.disabled = true; });
      }
      card.appendChild(cta);
      card.appendChild(h('p', 'note', ctx.t('disc')));
      el.appendChild(card);
    },
    unmount: function () {}
  };
})(typeof self !== 'undefined' ? self : this);
