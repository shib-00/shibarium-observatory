/* SHIBARIUM OBSERVATORY — X share text builder. Never includes full addresses, amounts of users, or personal data. */
(function (root) {
  'use strict';
  var BRAND = 'SHIBARIUM OBSERVATORY';
  function weatherText(lang, w, dateLabel) {
    var t = root.SOI18n ? root.SOI18n.t : require('./i18n.js').t;
    var lines;
    if (lang === 'en') {
      lines = [BRAND + ' | ' + t('en', 'weatherShareHead') + (dateLabel ? ' ' + dateLabel : ''),
        'Gas: ' + w.gas + ' / Anomaly check: ' + w.safety,
        t('en', 'disc')];
    } else {
      lines = [BRAND + '｜' + t('ja', 'weatherShareHead') + (dateLabel ? ' ' + dateLabel : ''),
        'ガス代目安：' + w.gas + ' ／ 異常の有無：' + w.safety,
        '※自動観測結果であり、安全保証や投資助言ではありません。'];
    }
    return lines.join('\n');
  }
  function blockedText(lang, dateLabel, finding) {
    var lines;
    if (lang === 'en') lines = [BRAND + ' | Blocked a dangerous transaction' + (dateLabel ? ' (' + dateLabel + ')' : ''), 'Detected: ' + finding, 'Automated observation only. Not a safety guarantee or investment advice.'];
    else lines = [BRAND + '｜危険な取引をブロックしました' + (dateLabel ? '（' + dateLabel + '）' : ''), '検出内容：' + finding, '※自動観測結果であり、安全保証や投資助言ではありません。'];
    return lines.join('\n');
  }
  var ALLOWED_BASES = ['https://x.com/intent/post', 'https://twitter.com/intent/tweet'];
  function isAllowedShareBase(b) { return ALLOWED_BASES.indexOf(b) >= 0; }
  function intentUrl(base, text) { return (isAllowedShareBase(base) ? base : ALLOWED_BASES[0]) + '?text=' + encodeURIComponent(String(text == null ? '' : text)); }
  function isSafeShareUrl(u) { return typeof u === 'string' && ALLOWED_BASES.some(function (b) { return u.indexOf(b + '?text=') === 0; }); }
  var api = { weatherText: weatherText, blockedText: blockedText, intentUrl: intentUrl, isAllowedShareBase: isAllowedShareBase, isSafeShareUrl: isSafeShareUrl };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.SOShare = api;
})(typeof self !== 'undefined' ? self : this);
