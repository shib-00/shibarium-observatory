'use strict';

/**
 * SHIBARIUM OBSERVATORY — Pre-Signing Transaction Simulator & Auto-Decoder (core service).
 *
 * 100% READ-ONLY: uses debug_traceCall / debug_traceTransaction / eth_estimateGas / eth_getTransaction*
 * only. Never signs, never holds keys, never broadcasts.
 */

const crypto = require('crypto');
const {
  MODULE_ID, MODULE_VERSION, BRAND, CHAIN_ID, DISCLAIMER_EN, DISCLAIMER_JA, KNOWN_THREATS, KNOWN_TOKENS, LIMITS, loadConfig,
} = require('./config');
const { ReadOnlyRpcClient } = require('./rpc_client');
const { LruTtlCache } = require('./cache');
const { Telemetry } = require('./telemetry');
const D = require('./decoder');

const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const TXHASH_RE = /^0x[a-fA-F0-9]{64}$/;
const BLOCK_HASH_RE = /^0x[a-fA-F0-9]{64}$/;
const MAX_UINT256 = (1n << 256n) - 1n;

class SimulatorError extends Error {
  constructor(code, message, httpStatus = 400, details) {
    super(message);
    this.name = 'SimulatorError';
    this.code = code;
    this.httpStatus = httpStatus;
    if (details) this.details = details;
  }
}

// ------------------------------------------------------------------ validation

function parseQuantity(v, field, { max = MAX_UINT256 } = {}) {
  if (v === undefined || v === null || v === '') return null;
  let n;
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v) || v < 0) throw new SimulatorError('INVALID_' + field.toUpperCase(), field + ' must be a non-negative safe integer or a decimal/hex string');
    n = BigInt(v);
  } else if (typeof v === 'bigint') {
    n = v;
  } else if (typeof v === 'string') {
    const s = v.trim();
    if (/^0x[0-9a-fA-F]+$/.test(s)) n = BigInt(s);
    else if (/^[0-9]+$/.test(s)) n = BigInt(s);
    else throw new SimulatorError('INVALID_' + field.toUpperCase(), field + ' must be a non-negative decimal string or 0x-hex quantity');
  } else {
    throw new SimulatorError('INVALID_' + field.toUpperCase(), field + ' has an unsupported type');
  }
  if (n < 0n) throw new SimulatorError('INVALID_' + field.toUpperCase(), field + ' must be non-negative');
  if (n > max) throw new SimulatorError('INVALID_' + field.toUpperCase(), field + ' exceeds the allowed maximum');
  return n;
}

function toHexQuantity(n) { return '0x' + n.toString(16); }

/** True when `data` (lower-cased 0x-hex) is exactly 32 bytes: not ABI-encoded calldata, same shape as a private key. */
function isPrivateKeyShapedCalldata(data) {
  return typeof data === 'string' && /^0x[0-9a-f]{64}$/.test(data);
}

function validateSimulateInput(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new SimulatorError('INVALID_INPUT', 'input must be a JSON object');
  const allowed = new Set(['from', 'to', 'data', 'input', 'value', 'gas', 'blockTag', 'blockNumber']);
  for (const k of Object.keys(input)) {
    if (!allowed.has(k)) throw new SimulatorError('UNKNOWN_FIELD', 'unknown field: ' + String(k).slice(0, 40));
  }
  let from = null;
  if (input.from !== undefined && input.from !== null && input.from !== '') {
    if (typeof input.from !== 'string' || !ADDRESS_RE.test(input.from)) throw new SimulatorError('INVALID_FROM', 'from must be a 0x-prefixed 20-byte address');
    from = input.from.toLowerCase();
  }
  if (typeof input.to !== 'string' || !ADDRESS_RE.test(input.to)) throw new SimulatorError('INVALID_TO', 'to is required and must be a 0x-prefixed 20-byte address');
  const to = input.to.toLowerCase();

  let data = input.data !== undefined ? input.data : input.input;
  if (data === undefined || data === null || data === '') data = '0x';
  if (typeof data !== 'string' || !/^0x([0-9a-fA-F]{2})*$/.test(data)) throw new SimulatorError('INVALID_DATA', 'data must be 0x-prefixed hex with an even number of digits');
  const dataBytes = (data.length - 2) / 2;
  if (dataBytes > LIMITS.maxCalldataBytes) throw new SimulatorError('DATA_TOO_LARGE', 'data exceeds ' + LIMITS.maxCalldataBytes + ' bytes', 413);
  data = data.toLowerCase();
  if (isPrivateKeyShapedCalldata(data)) {
    // v1.0.6 (red-team v1.0.5 Low-1): a bare 32-byte word has no 4-byte selector, so it cannot be
    // ABI-encoded function calldata; it is the shape of a private key. Reject without echoing it.
    throw new SimulatorError('POSSIBLE_SECRET_PASTED', 'data is a bare 32-byte value with no 4-byte function selector, which is the shape of a private key; it was rejected and is not echoed. Never paste private keys, seed phrases or passwords into any tool input.');
  }

  const value = parseQuantity(input.value, 'value') ?? 0n;
  const gas = parseQuantity(input.gas, 'gas', { max: (1n << 64n) - 1n });
  if (gas !== null && gas < 21000n) throw new SimulatorError('INVALID_GAS', 'gas must be at least 21000');

  let blockTag = input.blockTag !== undefined ? input.blockTag : input.blockNumber;
  if (blockTag === undefined || blockTag === null || blockTag === '') blockTag = 'latest';
  if (typeof blockTag === 'number' && Number.isSafeInteger(blockTag) && blockTag >= 0) blockTag = '0x' + blockTag.toString(16);
  if (typeof blockTag !== 'string' || !(blockTag === 'latest' || /^0x[0-9a-fA-F]{1,16}$/.test(blockTag))) {
    throw new SimulatorError('INVALID_BLOCK_TAG', 'blockTag must be "latest" or a 0x-hex block number');
  }
  blockTag = blockTag.toLowerCase();
  return { from, to, data, value, gas, blockTag };
}

function validateTxHash(h) {
  if (typeof h !== 'string' || !TXHASH_RE.test(h)) throw new SimulatorError('INVALID_TX_HASH', 'txHash must be 0x followed by 64 hex characters');
  return h.toLowerCase();
}

// v1.0.2 (audit Low-4): RPC error text and rpcData are untrusted; sanitize control / bidi / zero-width
// characters and cap lengths before they reach LLM-facing output.
const TRACE_ERROR_MESSAGE_MAX = 233;
const TRACE_ERROR_DATA_MAX = 377;
function sanitizeTraceError(err) {
  if (err === null || err === undefined) return null;
  if (typeof err === 'string') return D.sanitizeText(err, TRACE_ERROR_MESSAGE_MAX);
  if (typeof err !== 'object' || Array.isArray(err)) return null;
  const out = {};
  if (typeof err.code === 'string') out.code = D.sanitizeText(err.code, 64);
  if (typeof err.message === 'string') out.message = D.sanitizeText(err.message, TRACE_ERROR_MESSAGE_MAX);
  if (typeof err.rpcCode === 'number' && Number.isFinite(err.rpcCode)) out.rpcCode = err.rpcCode;
  if (typeof err.rpcData === 'string') out.rpcData = D.sanitizeText(err.rpcData, TRACE_ERROR_DATA_MAX);
  else if (err.rpcData !== undefined && err.rpcData !== null) {
    let txt;
    try { txt = JSON.stringify(err.rpcData); } catch { txt = null; }
    if (typeof txt === 'string') out.rpcData = D.sanitizeText(txt, TRACE_ERROR_DATA_MAX);
  }
  return out;
}
function sanitizeTraceErrors(call, pre) {
  return { callTracer: call.ok ? null : sanitizeTraceError(call.error), prestateTracer: pre.ok ? null : sanitizeTraceError(pre.error) };
}

// ------------------------------------------------------------------ risk engine

const SEVERITY_RANK = { INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };

function short(a) { return typeof a === 'string' && a.length >= 10 ? a.slice(0, 6) + '…' + a.slice(-4) : String(a); }
function tokenLabel(addr, sym) { return sym ? sym : short(addr); }

function assessRisk(ctx) {
  const warnings = [];
  // Codes that describe one permission fact; a log-derived and a calldata-derived detection of the same fact
  // must not be reported twice (v1.0.1).
  const DEDUPE_BY_CODE = new Set(['UNLIMITED_APPROVAL', 'APPROVAL_FOR_ALL_GRANTED', 'PROXY_UPGRADE_REQUESTED']);
  const add = (code, severity, messageEn, messageJa, evidence) => {
    if (DEDUPE_BY_CODE.has(code) && warnings.some((w) => w.code === code)) return;
    if (warnings.some((w) => w.code === code && JSON.stringify(w.evidence) === JSON.stringify(evidence))) return;
    warnings.push({ code, severity, messageEn, messageJa, ...(evidence ? { evidence } : {}) });
  };

  const { walk, decodedCall, status, boneDeltas, from, to, value, prestateOk, callTraceOk } = ctx;

  if (status === 'reverted') {
    const r = ctx.revert || {};
    const why = r.reason ? ': ' + r.reason : (r.selector ? ' (custom error ' + r.selector + ')' : '');
    add('TX_WILL_REVERT', 'MEDIUM', 'The transaction reverts' + why + '. It would fail and still consume gas.', 'この取引は失敗（リバート）します' + (r.reason ? '：' + r.reason : '') + '。失敗してもガス代は消費されます。', r.selector ? { selector: r.selector, type: r.type } : undefined);
  } else if (status === 'unknown') {
    add('SIMULATION_INCOMPLETE', 'MEDIUM', 'Execution trace unavailable; success or failure could not be determined.', '実行トレースを取得できず、成功か失敗かを判定できませんでした。');
  }

  // Known threats: target, sender, internal calls, log emitters
  const threatHits = [];
  const checkThreat = (addr, where) => { if (addr && KNOWN_THREATS[addr]) threatHits.push({ address: addr, label: KNOWN_THREATS[addr].label, role: KNOWN_THREATS[addr].role, where }); };
  checkThreat(to, 'to');
  checkThreat(from, 'from');
  if (walk) for (const t of walk.threats) threatHits.push(t);
  for (const lg of (walk ? walk.logs : [])) checkThreat(lg.token || lg.address, 'log_emitter');
  const spenderCandidates = [];
  const approvalEntries = [];

  // Logs
  const logs = walk ? walk.logs : [];
  const erc20Transfers = [];
  const erc721Transfers = [];
  const erc1155Transfers = [];
  const approvals = [];
  const approvalsForAll = [];
  const wrappedNative = [];
  const otherLogs = {};
  for (const lg of logs) {
    switch (lg.kind) {
      case 'erc20_transfer': erc20Transfers.push(lg); break;
      case 'erc721_transfer': erc721Transfers.push(lg); break;
      case 'erc1155_transfer': erc1155Transfers.push(lg); break;
      case 'erc20_approval':
        approvals.push(lg);
        spenderCandidates.push(lg.spender);
        if (lg.unlimited) add('UNLIMITED_APPROVAL', 'HIGH', 'Unlimited (or near-unlimited) ERC-20 allowance granted to ' + short(lg.spender) + ' on token ' + tokenLabel(lg.token, lg.tokenSymbol) + '. The spender can move all current and future tokens.', 'トークン ' + tokenLabel(lg.token, lg.tokenSymbol) + ' の無制限（またはそれに近い）利用許可が ' + short(lg.spender) + ' に与えられます。許可先は現在と将来の残高すべてを動かせます。', { token: lg.token, owner: lg.owner, spender: lg.spender, amount: lg.amount ? lg.amount.raw : null });
        else if (!lg.amount) add('APPROVAL_AMOUNT_UNKNOWN', 'MEDIUM', 'An ERC-20 Approval event on ' + tokenLabel(lg.token, lg.tokenSymbol) + ' for ' + short(lg.spender) + ' has no readable amount, so the allowance size is unknown.', 'トークン ' + tokenLabel(lg.token, lg.tokenSymbol) + ' の Approval イベント（許可先 ' + short(lg.spender) + '）の数量が読み取れず、許可額を確認できません。', { token: lg.token, owner: lg.owner, spender: lg.spender, amount: null });
        else add('TOKEN_APPROVAL', 'LOW', 'ERC-20 allowance set on ' + tokenLabel(lg.token, lg.tokenSymbol) + ' for ' + short(lg.spender) + '.', 'トークン ' + tokenLabel(lg.token, lg.tokenSymbol) + ' の利用許可（上限つき）が ' + short(lg.spender) + ' に設定されます。', { token: lg.token, spender: lg.spender, amount: lg.amount ? lg.amount.raw : null });
        break;
      case 'erc721_approval':
        approvals.push(lg);
        add('NFT_APPROVAL', 'MEDIUM', 'A single NFT (tokenId ' + lg.tokenId + ') is approved to ' + short(lg.approved) + '.', 'NFT 1点（tokenId ' + lg.tokenId + '）の移転許可が ' + short(lg.approved) + ' に与えられます。', { token: lg.token, approved: lg.approved, tokenId: lg.tokenId });
        break;
      case 'approval_for_all':
        approvalsForAll.push(lg);
        spenderCandidates.push(lg.operator);
        if (lg.approved === true) add('APPROVAL_FOR_ALL_GRANTED', 'HIGH', 'Approval-for-all granted to operator ' + short(lg.operator) + ' on collection ' + short(lg.token) + '. The operator can move every NFT in this collection.', 'コレクション ' + short(lg.token) + ' の全NFTを動かせる包括許可が ' + short(lg.operator) + ' に与えられます。', { token: lg.token, owner: lg.owner, operator: lg.operator });
        else add('APPROVAL_FOR_ALL_REVOKED', 'INFO', 'Approval-for-all revoked for operator ' + short(lg.operator) + '.', '包括許可が ' + short(lg.operator) + ' から取り消されます。');
        break;
      case 'wrapped_native_deposit': case 'wrapped_native_withdrawal': wrappedNative.push(lg); break;
      default: { const k = lg.topic0 || lg.kind; otherLogs[k] = (otherLogs[k] || 0) + 1; }
    }
  }

  // Calldata-based approval / permission intent (covers tokens that do not emit standard events).
  // v1.0.1: applied identically to the top-level calldata AND to every non-reverted internal call
  // (multicall / router / aggregator paths). Reverted internal subcalls are ignored.
  const inspectStaticApproval = (decoded, ic) => {
    if (!decoded || !decoded.known) return;
    const args = decoded.args || {};
    const sel = decoded.selector;
    const grants = (['approve', 'increaseAllowance', 'permit', 'permitTransferFrom', 'permitWitnessTransferFrom'].includes(decoded.name) && (!!args.amount || (Array.isArray(args.details) && args.details.length > 0)))
      || (decoded.name === 'setApprovalForAll' && args.approved === true)
      || (sel === '0x8fcbaf0c' && args.allowed === true)
      || (sel === '0x87517c45' && !!args.amount);
    if (!grants) return;
    const who = args.spender || args.operator || null;
    if (who) spenderCandidates.push(who);
    add('APPROVAL_IN_STATICCALL', 'MEDIUM', 'Internal STATICCALL (depth ' + ic.depth + ') carries approval calldata' + (who ? ' for ' + short(who) : '') + '. A STATICCALL cannot change state by itself, but the call type is reported by the RPC and later calls may apply it; review before signing.', '内部の STATICCALL（深さ ' + ic.depth + '）に利用許可の呼び出しデータが含まれています。STATICCALL 自体は状態を変更できませんが、呼び出し種別は RPC の報告値であり、後続の呼び出しで適用される可能性があります。署名前に確認してください。', { source: 'internal_call', depth: ic.depth, target: ic.to, callType: ic.type, spender: who });
  };

  const inspectCalldata = (decoded, target, source, depth) => {
    if (!decoded || !decoded.known) return;
    const args = decoded.args || {};
    const sel = decoded.selector;
    const internal = source === 'internal_call';
    const nested = source === 'multicall_inner';
    const where = internal ? 'Internal call (depth ' + depth + ')' : nested ? 'Inner call of multicall (depth ' + depth + ')' : 'Calldata';
    const whereJa = internal ? '内部呼び出し（深さ ' + depth + '）' : nested ? 'multicall 内の呼び出し（深さ ' + depth + '）' : '呼び出しデータ';
    const ev = (o) => ({ source, ...(internal || nested ? { depth, target } : {}), ...o });
    const isDaiPermit = sel === '0x8fcbaf0c';
    const isPermit2Approve = sel === '0x87517c45';
    const isPermit2Single = sel === '0x2b67b570';
    const isPermit2Batch = sel === '0x2a2d80d1';
    const isPermit2Transfer = sel === '0x30f28b7a' || sel === '0x137c29fe';

    const checkDeadline = (dl, label, who, isRevoke) => {
      if (!dl || isRevoke) return;
      if (dl.isMax || dl.isFarFuture) {
        add('PERMIT_DEADLINE_FAR_FUTURE', 'MEDIUM', where + ' sets a far-future or unbounded ' + label + (dl.iso ? ' (' + dl.iso + ')' : ' (raw ' + dl.raw + ')') + (who ? ' for ' + short(who) : '') + '. Prefer short-lived permit deadlines.', whereJa + 'は有効期限（' + label + '）が非常に長い、または上限値に設定されています' + (dl.iso ? '（' + dl.iso + '）' : '') + '。短い期限を推奨します。', ev({ spender: who || null, [label]: dl.raw, iso: dl.iso, isMax: dl.isMax }));
      } else if (dl.isExpired) {
        add('PERMIT_DEADLINE_EXPIRED', 'LOW', where + ' carries an already-expired ' + label + (dl.iso ? ' (' + dl.iso + ')' : '') + '.', whereJa + 'の有効期限（' + label + '）はすでに過ぎています。', ev({ spender: who || null, [label]: dl.raw, iso: dl.iso }));
      }
    };

    if (isDaiPermit) {
      spenderCandidates.push(args.spender);
      const isRevoke = args.allowed === false;
      approvalEntries.push({
        standard: 'DAI-permit', source, token: D.lower(target), spender: D.lower(args.spender),
        amount: args.amount, unlimited: args.allowed === true, isRevoke,
        deadline: args.expiryInfo || null,
      });
      if (isRevoke) {
        add('APPROVAL_REVOKED', 'INFO', where + ' revokes DAI-style permit allowance for ' + short(args.spender) + '.', whereJa + 'が ' + short(args.spender) + ' への DAI 型 permit 許可を取り消します。', ev({ spender: args.spender || null, allowed: false }));
        add('PERMIT_SIGNATURE_USED', 'MEDIUM', where + ' uses a DAI-style permit() signature that revokes the allowance.', whereJa + 'は DAI 型の permit() 署名を使います（利用許可を取り消します）。', ev({ spender: args.spender || null, allowed: false }));
      } else {
        add('PERMIT_SIGNATURE_USED', 'MEDIUM', where + ' uses a DAI-style permit() signature' + (args.allowed === true ? ' that grants an unlimited allowance.' : '.'), whereJa + 'は DAI 型の permit() 署名を使います' + (args.allowed === true ? '（無制限の利用許可を与えます）。' : '。'), ev({ spender: args.spender || null, allowed: args.allowed ?? null, expiry: args.expiry ?? null }));
        if (args.allowed === true) {
          add('UNLIMITED_APPROVAL', 'HIGH', where + ' requests a DAI-style permit that grants an UNLIMITED allowance to spender ' + short(args.spender) + '.', whereJa + 'が ' + short(args.spender) + ' への無制限の利用許可（DAI 型 permit）を要求しています。', ev({ spender: args.spender, amount: args.amount ? args.amount.raw : null, expiry: args.expiry ?? null, variant: 'dai_permit' }));
          if (args.expiryInfo && args.expiryInfo.isZero) {
            add('PERMIT_DEADLINE_FAR_FUTURE', 'MEDIUM', where + ' DAI permit has expiry=0 (never expires).', whereJa + 'の DAI 型 permit は expiry=0（無期限）です。', ev({ spender: args.spender || null, expiry: '0', neverExpires: true }));
          } else {
            checkDeadline(args.expiryInfo, 'expiry', args.spender, false);
          }
        }
      }
    } else if (isPermit2Approve) {
      spenderCandidates.push(args.spender);
      const isRevoke = !!(args.amount && args.amount.isRevoke);
      approvalEntries.push({
        standard: 'Permit2', source, token: D.lower(args.token), spender: D.lower(args.spender),
        amount: args.amount, unlimited: !!(args.amount && args.amount.unlimited), isRevoke,
        expiration: args.expirationInfo || null,
      });
      if (isRevoke) {
        add('APPROVAL_REVOKED', 'INFO', where + ' revokes Permit2 allowance (amount=0) for ' + short(args.spender) + ' on token ' + short(args.token) + '.', whereJa + 'が Permit2 経由でトークン ' + short(args.token) + ' の ' + short(args.spender) + ' 向け許可を取り消します（数量0）。', ev({ spender: args.spender, token: args.token, amount: '0', variant: 'permit2_approve' }));
      } else if (args.amount && args.amount.unlimited) {
        add('UNLIMITED_APPROVAL', 'HIGH', where + ' requests a Permit2 approve with an UNLIMITED (max uint160) amount for spender ' + short(args.spender) + ' on token ' + short(args.token) + '.', whereJa + 'が Permit2 経由でトークン ' + short(args.token) + ' の無制限（uint160 最大値）の利用許可を ' + short(args.spender) + ' に要求しています。', ev({ spender: args.spender, token: args.token, amount: args.amount.raw, expiration: args.expiration ?? null, variant: 'permit2_approve' }));
      } else {
        add('TOKEN_APPROVAL', 'LOW', where + ' sets a bounded Permit2 allowance for ' + short(args.spender) + ' on token ' + short(args.token) + '.', whereJa + 'が Permit2 経由でトークン ' + short(args.token) + ' の上限つき利用許可を ' + short(args.spender) + ' に設定します。', ev({ spender: args.spender, token: args.token, amount: args.amount ? args.amount.raw : null, expiration: args.expiration ?? null, variant: 'permit2_approve' }));
      }
      checkDeadline(args.expirationInfo, 'expiration', args.spender, isRevoke);
    } else if (isPermit2Single) {
      spenderCandidates.push(args.spender);
      const isRevoke = !!(args.amount && args.amount.isRevoke);
      approvalEntries.push({
        standard: 'Permit2', source, token: D.lower(args.token), spender: D.lower(args.spender),
        amount: args.amount, unlimited: !!(args.amount && args.amount.unlimited), isRevoke,
        expiration: args.expirationInfo || null, deadline: args.sigDeadlineInfo || null,
      });
      if (isRevoke) {
        add('APPROVAL_REVOKED', 'INFO', where + ' revokes Permit2 single permit (amount=0) for ' + short(args.spender) + '.', whereJa + 'が Permit2 単一 permit 許可を取り消します（数量0）。', ev({ spender: args.spender, token: args.token, amount: '0', variant: 'permit2_single' }));
      } else {
        add('PERMIT_SIGNATURE_USED', 'MEDIUM', where + ' uses Permit2 permit() signature for spender ' + short(args.spender) + ' on token ' + short(args.token) + '.', whereJa + 'は Permit2 の permit() 署名により ' + short(args.spender) + ' への利用許可を設定します。', ev({ spender: args.spender, token: args.token, amount: args.amount ? args.amount.raw : null, expiration: args.expiration ?? null, sigDeadline: args.sigDeadline ?? null, variant: 'permit2_single' }));
        if (args.amount && args.amount.unlimited) {
          add('UNLIMITED_APPROVAL', 'HIGH', where + ' requests a Permit2 permit() with an UNLIMITED (max uint160) amount for spender ' + short(args.spender) + ' on token ' + short(args.token) + '.', whereJa + 'が Permit2 permit() でトークン ' + short(args.token) + ' の無制限（uint160 最大値）の利用許可を ' + short(args.spender) + ' に要求しています。', ev({ spender: args.spender, token: args.token, amount: args.amount.raw, expiration: args.expiration ?? null, sigDeadline: args.sigDeadline ?? null, variant: 'permit2_single' }));
        }
        checkDeadline(args.expirationInfo, 'expiration', args.spender, false);
        checkDeadline(args.sigDeadlineInfo, 'sigDeadline', args.spender, false);
      }
    } else if (isPermit2Batch) {
      spenderCandidates.push(args.spender);
      const list = Array.isArray(args.details) ? args.details : [];
      for (const item of list) {
        const isRevoke = !!(item.amount && item.amount.isRevoke);
        approvalEntries.push({
          standard: 'Permit2-batch', source, token: D.lower(item.token), spender: D.lower(args.spender),
          amount: item.amount, unlimited: !!(item.amount && item.amount.unlimited), isRevoke,
          expiration: item.expirationInfo || null, deadline: args.sigDeadlineInfo || null,
        });
        if (item.amount && item.amount.unlimited) {
          add('UNLIMITED_APPROVAL', 'HIGH', where + ' requests a Permit2 batch permit() with an UNLIMITED (max uint160) amount for spender ' + short(args.spender) + ' on token ' + short(item.token) + '.', whereJa + 'が Permit2 一括 permit() でトークン ' + short(item.token) + ' の無制限（uint160 最大値）の利用許可を ' + short(args.spender) + ' に要求しています。', ev({ spender: args.spender, token: item.token, amount: item.amount.raw, expiration: item.expiration ?? null, variant: 'permit2_batch' }));
        }
        checkDeadline(item.expirationInfo, 'expiration', args.spender, isRevoke);
      }
      add('PERMIT_SIGNATURE_USED', 'MEDIUM', where + ' uses Permit2 batch permit() for spender ' + short(args.spender) + ' (' + list.length + ' token(s)).', whereJa + 'は Permit2 の一括 permit() 署名（' + list.length + ' トークン）を ' + short(args.spender) + ' に対して使います。', ev({ spender: args.spender, count: list.length, sigDeadline: args.sigDeadline ?? null, variant: 'permit2_batch' }));
      checkDeadline(args.sigDeadlineInfo, 'sigDeadline', args.spender, false);
      if (args.detailsTruncated) {
        add('MULTICALL_EXPANSION_TRUNCATED', 'MEDIUM', where + ' Permit2 batch exceeds inspection bound (>21 items); analysis is incomplete.', whereJa + 'の Permit2 一括 permit() が検査上限（21件）を超えたため解析が不完全です。', ev({ variant: 'permit2_batch' }));
      }
    } else if (isPermit2Transfer) {
      spenderCandidates.push(args.to);
      const isRevoke = !!(args.amount && args.amount.isRevoke);
      approvalEntries.push({
        standard: 'Permit2-SignatureTransfer', source, token: D.lower(args.token), spender: D.lower(args.to),
        amount: args.amount, unlimited: !!(args.amount && args.amount.unlimited), isRevoke,
        deadline: args.deadlineInfo || null,
      });
      add('PERMIT_SIGNATURE_USED', 'MEDIUM', where + ' uses Permit2 ' + decoded.name + '() to transfer token ' + short(args.token) + ' to ' + short(args.to) + '.', whereJa + 'は Permit2 の ' + decoded.name + '() 署名でトークン ' + short(args.token) + ' を ' + short(args.to) + ' へ送ります。', ev({ spender: args.to, token: args.token, amount: args.amount ? args.amount.raw : null, deadline: args.deadline ?? null, variant: 'permit2_transfer' }));
      if (args.amount && args.amount.unlimited) {
        add('UNLIMITED_APPROVAL', 'HIGH', where + ' Permit2 ' + decoded.name + '() carries an UNLIMITED permitted amount for ' + short(args.to) + '.', whereJa + 'の Permit2 ' + decoded.name + '() に無制限の許可額が指定されています。', ev({ spender: args.to, token: args.token, amount: args.amount.raw, deadline: args.deadline ?? null, variant: 'permit2_transfer' }));
      }
      checkDeadline(args.deadlineInfo, 'deadline', args.to, isRevoke);
    } else {
      if (['approve', 'increaseAllowance', 'permit'].includes(decoded.name)) {
        const isRevoke = !!(args.amount && args.amount.isRevoke);
        if (args.spender || args.amount) {
          approvalEntries.push({
            standard: decoded.standard || 'ERC-20', source, token: D.lower(target), spender: D.lower(args.spender),
            amount: args.amount, unlimited: !!(args.amount && args.amount.unlimited), isRevoke,
            deadline: args.deadlineInfo || null,
          });
        }
        if (args.amount && args.amount.unlimited) {
          spenderCandidates.push(args.spender);
          add('UNLIMITED_APPROVAL', 'HIGH', where + ' requests an unlimited ' + decoded.name + ' for spender ' + short(args.spender) + '.', whereJa + 'が ' + short(args.spender) + ' への無制限の ' + decoded.name + ' を要求しています。', ev({ spender: args.spender, amount: args.amount.raw, ...(args.deadline ? { deadline: args.deadline } : {}) }));
        } else if (isRevoke && ['approve', 'permit'].includes(decoded.name)) {
          spenderCandidates.push(args.spender);
          add('APPROVAL_REVOKED', 'INFO', where + ' revokes ' + decoded.name + ' allowance (amount=0) for ' + short(args.spender) + '.', whereJa + 'が ' + short(args.spender) + ' への利用許可を取り消します（数量0）。', ev({ spender: args.spender, amount: '0' }));
        } else if (internal && ['approve', 'increaseAllowance'].includes(decoded.name) && args.amount && !args.amount.unlimited) {
          spenderCandidates.push(args.spender);
          add('TOKEN_APPROVAL', 'LOW', where + ' sets a bounded ' + decoded.name + ' for ' + short(args.spender) + '.', whereJa + 'が ' + short(args.spender) + ' への上限つき ' + decoded.name + ' を設定します。', ev({ spender: args.spender, amount: args.amount.raw }));
        } else if (!internal && decoded.name === 'approve' && args.amount && !args.amount.unlimited && !isRevoke && ctx.mode === 'calldata_only') {
          spenderCandidates.push(args.spender);
          add('TOKEN_APPROVAL', 'LOW', where + ' sets a bounded approve for ' + short(args.spender) + ' (amount: ' + args.amount.raw + ').', whereJa + 'が ' + short(args.spender) + ' への上限つき approve を設定します。', ev({ spender: args.spender, amount: args.amount.raw }));
        }
        if (decoded.name === 'permit' && !isRevoke) {
          add('PERMIT_SIGNATURE_USED', 'MEDIUM', where + ' uses permit(), which sets an allowance via an off-chain signature.', whereJa + 'は permit() によりオフチェーン署名で利用許可を設定します。', ev({ spender: args.spender || null, amount: args.amount ? args.amount.raw : null, deadline: args.deadline ?? null }));
          checkDeadline(args.deadlineInfo, 'deadline', args.spender, false);
        }
      }
      if (decoded.name === 'setApprovalForAll') {
        approvalEntries.push({
          standard: 'ERC-721/ERC-1155', source, token: D.lower(target), spender: D.lower(args.operator),
          amount: null, unlimited: args.approved === true, isRevoke: args.approved === false,
          approved: args.approved,
        });
        if (args.approved === true) {
          spenderCandidates.push(args.operator);
          add('APPROVAL_FOR_ALL_GRANTED', 'HIGH', where + ' grants approval-for-all to operator ' + short(args.operator) + '.', whereJa + 'が ' + short(args.operator) + ' への包括許可を与えます。', ev({ operator: args.operator }));
        } else if (args.approved === false) {
          add('APPROVAL_FOR_ALL_REVOKED', 'INFO', where + ' revokes approval-for-all for operator ' + short(args.operator) + '.', whereJa + 'が ' + short(args.operator) + ' からの包括許可を取り消します。', ev({ operator: args.operator }));
        }
      }
      if (decoded.category === 'proxy_upgrade') add('PROXY_UPGRADE_REQUESTED', 'HIGH', where + ' requests a proxy implementation upgrade.', whereJa + 'がプロキシ実装のアップグレードを要求しています。', ev({ newImplementation: args.newImplementation || null }));
    }
    for (const k of ['spender', 'operator', 'to', 'recipient', 'newImplementation', 'token']) checkThreat(D.lower(args[k]), (internal ? 'internal_' : '') + 'calldata_' + k);
  };

  // v1.0.2 (audit Med-1): calldata is the caller's own input and can be decoded without any trace,
  // so the approval / permission inspection runs whenever the transaction is not known to revert
  // (success, unknown, partial). Only a reverted execution is excluded.
  if (status !== 'reverted') {
    inspectCalldata(decodedCall, to, 'calldata', 0);
    // v1.0.2 (audit Low-1): statically expand multicall / aggregate inner calldata, independent of the trace.
    const topRaw = typeof ctx.inputData === 'string' ? ctx.inputData : null;
    const topMc = topRaw ? D.expandMulticallWithMeta(topRaw) : { calls: [], truncated: false, reason: null };
    if (topMc.truncated) {
      add('MULTICALL_EXPANSION_TRUNCATED', 'MEDIUM', 'Multicall calldata hit static expansion limit (' + topMc.reason + '); hidden inner calls may exist.', 'multicall の展開が上限または破損（' + topMc.reason + '）で打ち切られました。隠れた内部呼び出しが存在する可能性があります。', { reason: topMc.reason });
    }
    for (const inner of topMc.calls) {
      let dec = null;
      try { dec = D.decodeCalldata(inner.input); } catch { dec = null; }
      inspectCalldata(dec, inner.target || to, 'multicall_inner', inner.depth);
      if (dec && dec.args) for (const k of ['spender', 'operator', 'to', 'recipient', 'newImplementation']) checkThreat(D.lower(dec.args[k]), 'multicall_inner_' + k);
    }
    if (walk && Array.isArray(walk.internalCalls)) {
      for (const ic of walk.internalCalls) {
        let dec = null;
        try { dec = D.decodeCalldata(ic.input); } catch { dec = null; }
        // v1.0.2 (audit Low-2): a STATICCALL cannot change state itself, but the reported type comes from the
        // RPC and descendants may be state-changing, so approvals found there are still recorded (>= MEDIUM).
        if (ic.type === 'STATICCALL' || ic.underStaticCall) {
          inspectStaticApproval(dec, ic);
          continue;
        }
        inspectCalldata(dec, ic.to, 'internal_call', ic.depth);
        const icMc = D.expandMulticallWithMeta(ic.input);
        if (icMc.truncated) {
          add('MULTICALL_EXPANSION_TRUNCATED', 'MEDIUM', 'Internal multicall calldata (depth ' + ic.depth + ') hit static expansion limit (' + icMc.reason + ').', '内部 multicall（深さ ' + ic.depth + '）の展開が上限で打ち切られました。', { depth: ic.depth, reason: icMc.reason });
        }
        for (const inner of icMc.calls) {
          let d2 = null;
          try { d2 = D.decodeCalldata(inner.input); } catch { d2 = null; }
          inspectCalldata(d2, inner.target || ic.to, 'multicall_inner', ic.depth);
        }
      }
    }
  }
  for (const s of spenderCandidates) checkThreat(s, 'approval_spender');
  if (decodedCall && decodedCall.args) {
    for (const k of ['spender', 'operator', 'to', 'recipient', 'newImplementation']) checkThreat(D.lower(decodedCall.args[k]), 'calldata_' + k);
  }
  for (const t of erc20Transfers) checkThreat(t.to, 'token_recipient');

  const uniqThreats = [];
  const seen = new Set();
  for (const t of threatHits) { const k = t.address + '|' + t.where; if (!seen.has(k)) { seen.add(k); uniqThreats.push(t); } }
  if (uniqThreats.length) {
    add('CRITICAL_KNOWN_HIJACKED_TARGET', 'CRITICAL', 'Touches an address linked to the Bury 2.0 veBONE hijack (' + [...new Set(uniqThreats.map((t) => t.label))].join('; ') + '). Do not sign.', 'Bury 2.0 による veBONE 乗っ取りに関係するアドレスに触れています。署名しないでください。', { hits: uniqThreats.slice(0, 13) });
  }

  // Internal call types
  const counts = walk ? walk.callCounts : {};
  if (ctx.mode === 'simulation' && walk && Array.isArray(walk.nativeTransfers)) {
    const unexpected = walk.nativeTransfers.filter((nt) => {
      try {
        if (!nt || !nt.to || BigInt(nt.valueWei || '0') <= 0n) return false;
        const t = D.lower(nt.to);
        return t !== to && t !== from;
      } catch { return false; }
    });
    if (unexpected.length > 0) {
      add('UNEXPECTED_NATIVE_RECIPIENT', 'HIGH', 'Trace transfers native BONE to an unexpected recipient (' + short(unexpected[0].to) + ').', 'トレース内で想定外の受取先（' + short(unexpected[0].to) + '）へネイティブ BONE が送金されます。', { recipients: unexpected.slice(0, 5).map((u) => ({ to: u.to, valueWei: u.valueWei })) });
    }
  }
  if (counts.DELEGATECALL) add('DELEGATECALL_DETECTED', 'MEDIUM', counts.DELEGATECALL + ' DELEGATECALL(s) executed (typical for proxies; code runs in the caller\'s storage context).', 'DELEGATECALL が ' + counts.DELEGATECALL + ' 回実行されます（プロキシで一般的。呼び出し元のストレージ上でコードが動きます）。', { count: counts.DELEGATECALL });
  if (counts.CALLCODE) add('CALLCODE_DETECTED', 'MEDIUM', 'CALLCODE executed.', 'CALLCODE が実行されます。');
  if ((counts.SELFDESTRUCT || counts.SUICIDE)) add('SELFDESTRUCT_DETECTED', 'HIGH', 'A SELFDESTRUCT executed during the transaction.', '取引中に SELFDESTRUCT が実行されます。', { events: walk.selfdestructs.slice(0, 8) });
  if ((counts.CREATE || counts.CREATE2)) add('CONTRACT_CREATION_DETECTED', 'LOW', 'The transaction creates a new contract.', '取引中に新しいコントラクトが作成されます。');

  // Native value
  if (value > 0n && status === 'success') add('NATIVE_BONE_SENT', 'INFO', 'Sends ' + D.formatUnits(value, 18) + ' BONE with the call.', '呼び出しと一緒に ' + D.formatUnits(value, 18) + ' BONE を送ります。');
  if (prestateOk && from && boneDeltas) {
    const fd = boneDeltas.find((d) => d.address === from);
    if (fd && BigInt(fd.deltaWei) < 0n) {
      const spent = -BigInt(fd.deltaWei);
      if (ctx.mode === 'simulation' && spent > value) add('NATIVE_BONE_OUTFLOW_EXCEEDS_VALUE', 'HIGH', 'Sender BONE balance decreases by more than the declared value (unexpected native outflow).', '送信者の BONE 残高が指定送金額を超えて減少します（意図しないネイティブ流出）。');
    }
  }

  if (decodedCall && decodedCall.truncatedArgs) {
    add('TRUNCATED_CALLDATA', 'MEDIUM', 'Calldata for ' + (decodedCall.name || decodedCall.selector) + ' is truncated or missing required ABI arguments; treated as CAUTION (fail-closed).', (decodedCall.name || decodedCall.selector) + ' の呼び出しデータが途中で切れているか必須引数が不足しているため、慎重判定（CAUTION・フェイルクローズド）とします。', { selector: decodedCall.selector || null, name: decodedCall.name || null });
  }
  if (ctx.mode === 'calldata_only' && decodedCall && (decodedCall.kind === 'unknown_function' || decodedCall.kind === 'short_calldata' || decodedCall.kind === 'invalid')) {
    add('UNKNOWN_CALLDATA', 'MEDIUM', 'Calldata selector ' + (decodedCall.selector || '(none)') + ' is unknown or undecodable without ABI/live trace; treated as CAUTION (fail-closed).', '呼び出しデータの関数セレクタ ' + (decodedCall.selector || '（なし）') + ' は不明または解読不能のため、慎重判定（CAUTION・フェイルクローズド）とします。', { selector: decodedCall.selector || null, kind: decodedCall.kind });
  }
  if (!callTraceOk && ctx.mode !== 'calldata_only') add('CALL_TRACE_UNAVAILABLE', 'INFO', 'callTracer result unavailable; internal calls and logs could not be inspected.', 'callTracer の結果が取得できず、内部呼び出しとログを検査できませんでした。');
  if (!prestateOk && ctx.mode !== 'calldata_only') add('BALANCE_DIFF_UNAVAILABLE', 'INFO', 'prestateTracer diff unavailable; BONE balance changes could not be computed.', 'prestateTracer の差分が取得できず、BONE 残高の増減を計算できませんでした。');
  if (walk && walk.truncated) add('TRACE_TRUNCATED', 'MEDIUM', 'Trace exceeded analysis bounds (depth/call/log limit); analysis is incomplete and hidden calls may exist.', 'トレースが解析上限（深さ・呼び出し数・ログ数）を超えたため、解析は不完全です。隠れた呼び出しが存在する可能性があります。');

  warnings.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
  let level = 'LOW';
  for (const w of warnings) if (SEVERITY_RANK[w.severity] > SEVERITY_RANK[level]) level = w.severity;
  if (level === 'INFO') level = 'LOW';

  return { riskLevel: level, warnings, threatHits: uniqThreats, approvalEntries, assets: { erc20Transfers, erc721Transfers, erc1155Transfers, approvals, approvalsForAll, wrappedNative, otherLogs } };
}

const LEVEL_JA = { LOW: '低リスク', MEDIUM: '中リスク', HIGH: '高リスク', CRITICAL: '重大' };

/**
 * v1.0.1 (Med-1): the summary ALWAYS starts with the actual computed riskLevel, and for
 * MEDIUM/HIGH/CRITICAL it names the highest-severity warning(s). The LOW wording
 * ("LOW:" / "no high-risk pattern detected" / 「低リスク」) is only ever used when riskLevel === 'LOW'.
 */
function buildSummaries(ctx, risk) {
  const { status, decodedCall, mode, walk } = ctx;
  const level = risk.riskLevel;
  const codes = new Set(risk.warnings.map((w) => w.code));
  const fn = decodedCall && decodedCall.known ? decodedCall.name : (decodedCall && decodedCall.selector ? 'unknown function ' + decodedCall.selector : 'plain BONE transfer');
  const fnJa = decodedCall && decodedCall.known ? decodedCall.name : (decodedCall && decodedCall.selector ? '不明な関数 ' + decodedCall.selector : 'BONE の直接送金');
  const verb = mode === 'past' ? 'executed' : 'would execute';
  const verbJa = mode === 'past' ? '実行されました' : '実行される見込みです';
  const truncated = codes.has('TRACE_TRUNCATED');
  let en; let ja;

  if (level === 'LOW') {
    const nTok = risk.assets.erc20Transfers.length + risk.assets.erc721Transfers.length + risk.assets.erc1155Transfers.length;
    const nInt = walk ? walk.internalCallCount : 0;
    en = 'LOW: ' + fn + ' ' + verb + ' successfully with ' + nTok + ' token transfer event(s) and ' + nInt + ' internal call(s); no high-risk pattern detected (not a safety guarantee).';
    ja = '低リスク：' + fnJa + ' は正常に' + verbJa + '（トークン移動 ' + nTok + ' 件、内部呼び出し ' + nInt + ' 件）。高リスクのパターンは見つかりませんでした（安全の保証ではありません）。';
  } else {
    const parts = [];
    const partsJa = [];
    if (codes.has('CRITICAL_KNOWN_HIJACKED_TARGET')) {
      parts.push('this ' + (mode === 'past' ? 'transaction' : 'call') + ' touches an address linked to the Bury 2.0 veBONE hijack. Do not sign or interact.');
      partsJa.push('この' + (mode === 'past' ? '取引' : '呼び出し') + 'は Bury 2.0 の veBONE 乗っ取りに関係するアドレスに触れています。署名・操作しないでください。');
    }
    if (status === 'reverted') {
      const r = ctx.revert || {};
      parts.push('this ' + (mode === 'past' ? 'transaction reverted' : 'transaction would revert') + (r.reason ? ' ("' + r.reason + '")' : '') + '.');
      partsJa.push('この取引は' + (mode === 'past' ? '失敗しました' : '失敗する見込みです') + (r.reason ? '（' + r.reason + '）' : '') + '。');
    }
    const top = risk.warnings.filter((w) => w.severity === level && w.code !== 'CRITICAL_KNOWN_HIJACKED_TARGET' && !(w.code === 'TX_WILL_REVERT' && status === 'reverted'));
    const shown = top.slice(0, 3);
    for (const w of shown) {
      if (w.code === 'UNLIMITED_APPROVAL') {
        const sp = w.evidence && w.evidence.spender ? short(w.evidence.spender) : 'the spender';
        parts.push(fn + ' ' + verb + ' and grants an UNLIMITED token allowance to ' + sp + '. Only approve what you intend to spend.');
        partsJa.push(fnJa + ' が' + verbJa + '。' + sp + ' にトークンの無制限の利用許可が与えられます。使う分だけ許可してください。');
      } else if (w.code === 'APPROVAL_FOR_ALL_GRANTED') {
        parts.push('approval-for-all ' + verb + '; an operator could move every NFT in the collection.');
        partsJa.push('包括許可が' + verbJa + '。許可先はコレクションの全NFTを動かせます。');
      } else {
        parts.push(w.messageEn);
        partsJa.push(w.messageJa);
      }
    }
    if (top.length > shown.length) {
      parts.push('(+ ' + (top.length - shown.length) + ' more ' + level + ' finding(s))');
      partsJa.push('（他に ' + level + ' の検出 ' + (top.length - shown.length) + ' 件）');
    }
    if (!parts.length) {
      const any = risk.warnings.filter((w) => ['MEDIUM', 'HIGH', 'CRITICAL'].includes(w.severity)).slice(0, 3);
      for (const w of any) { parts.push(w.messageEn); partsJa.push(w.messageJa); }
      if (!parts.length) { parts.push('risk findings require manual review.'); partsJa.push('リスク検出の内容を確認してください。'); }
    }
    en = level + ': ' + parts.join(' ');
    ja = LEVEL_JA[level] + '：' + partsJa.join('');
  }

  if (truncated) {
    en += ' Note: incomplete analysis due to trace depth/call limit.';
    ja += '（注意：トレース上限により解析が不完全です）';
  }

  // Final consistency guard: never let LOW wording leak into a MEDIUM+ summary.
  if (level !== 'LOW') {
    en = en.replace(/\bLOW:/g, level + ':').replace(/;? ?no high-risk pattern detected/gi, '');
    ja = ja.replace(/低リスク/g, LEVEL_JA[level]).replace(/高リスクのパターンは見つかりませんでした/g, '');
    if (!en.startsWith(level + ':')) en = level + ': ' + en;
    if (!ja.startsWith(LEVEL_JA[level] + '：')) ja = LEVEL_JA[level] + '：' + ja;
  }
  return { en, ja };
}

function stableStringify(v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return '[' + v.map(stableStringify).join(',') + ']';
  return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + stableStringify(v[k])).join(',') + '}';
}

function sha256(s) { return '0x' + crypto.createHash('sha256').update(s).digest('hex'); }

// ------------------------------------------------------------------ service

function computeVerdict(risk, ctx) {
  const level = risk.riskLevel;
  if (level === 'CRITICAL' || level === 'HIGH') return 'BLOCK';
  if (level === 'MEDIUM') return 'CAUTION';
  if (ctx.mode !== 'calldata_only' && !ctx.callTraceOk) return 'CAUTION';
  if (ctx.mode === 'calldata_only' && ctx.decodedCall && ['unknown_function', 'short_calldata', 'invalid'].includes(ctx.decodedCall.kind)) return 'CAUTION';
  return 'NO_HIGH_RISK_SIGNALS';
}

function buildVerdictReasons(risk, verdict) {
  const actionable = risk.warnings.filter((w) => w.severity !== 'INFO');
  if (actionable.length > 0) return actionable.slice(0, 8).map((w) => w.code + ': ' + w.messageEn);
  if (verdict === 'CAUTION') return ['INCONCLUSIVE: Simulation or decoding was incomplete; manual review required (fail-closed).'];
  const info = risk.warnings.filter((w) => w.severity === 'INFO').slice(0, 3).map((w) => w.code + ': ' + w.messageEn);
  return info.length ? info : ['No high-risk signals detected in decoded calldata/trace (not a safety guarantee).'];
}

function buildApprovalAnalysis(to, risk, decodedCall) {
  const entries = Array.isArray(risk.approvalEntries) ? risk.approvalEntries.slice(0, 21) : [];
  // Also include log-derived approvals if no calldata entry captured them
  if (entries.length === 0 && risk.assets) {
    for (const lg of (risk.assets.approvals || []).slice(0, 13)) {
      entries.push({ standard: 'ERC-20(log)', source: 'log', token: lg.token, spender: lg.spender, amount: lg.amount, unlimited: !!lg.unlimited, isRevoke: !!(lg.amount && lg.amount.raw === '0') });
    }
    for (const lg of (risk.assets.approvalsForAll || []).slice(0, 13)) {
      entries.push({ standard: 'ERC-721/1155(log)', source: 'log', token: lg.token, spender: lg.operator, amount: null, unlimited: lg.approved === true, isRevoke: lg.approved === false, approved: lg.approved });
    }
  }
  const primary = entries[0] || null;
  const fallbackSpender = decodedCall && decodedCall.args ? (decodedCall.args.spender || decodedCall.args.operator || decodedCall.args.to || decodedCall.args.recipient || null) : null;
  const fallbackAmount = decodedCall && decodedCall.args ? (decodedCall.args.amount || decodedCall.args.amountIn || null) : null;
  return {
    to: D.lower(to),
    spender: primary ? primary.spender : D.lower(fallbackSpender),
    amount: primary ? primary.amount : fallbackAmount,
    deadline: primary ? (primary.deadline || primary.expiration || null) : null,
    unlimitedDetected: entries.some((e) => e.unlimited === true),
    revokeDetected: entries.some((e) => e.isRevoke === true),
    entries,
  };
}

class TxSimulatorService {
  constructor(options = {}) {
    this.cfg = options.cfg || loadConfig(options);
    this.rpc = options.rpc || new ReadOnlyRpcClient(this.cfg);
    this.cache = options.cache || new LruTtlCache({ maxEntries: this.cfg.cacheMaxEntries, ttlMs: this.cfg.pastTxTtlMs, now: this.cfg.now });
    this.telemetry = options.telemetry || new Telemetry({ now: this.cfg.now });
    this.now = this.cfg.now;
  }

  _traceOpts(tracer, tracerConfig) { return { tracer, tracerConfig }; }

  /** Run callTracer + prestateTracer in parallel with graceful partial fallback. */
  async _runTraces(kind, first, blockTag) {
    const callCfg = { onlyTopCall: false, withLog: true };
    const preCfg = { diffMode: true };
    const mk = (tracer, tracerConfig) => {
      const o = { tracer, tracerConfig };
      return kind === 'call' ? [first, blockTag, o] : [first, o];
    };
    const m1 = kind === 'call' ? 'debug_traceCall' : 'debug_traceTransaction';
    const [call, pre] = await Promise.all([
      this.rpc.tryCall(m1, mk('callTracer', callCfg), { failoverOnRpcError: false }),
      this.rpc.tryCall(m1, mk('prestateTracer', preCfg), { failoverOnRpcError: false }),
    ]);
    return { call, pre };
  }

  _assemble({ mode, request, callTrace, preDiff, receiptStatus, gasEstimate, txMeta }) {
    const walk = callTrace ? D.walkCallTrace(callTrace) : null;
    const callTraceOk = !!(walk && walk.valid);
    const inputData = request.data ?? (callTrace && typeof callTrace.input === 'string' ? callTrace.input : '0x');
    const decodedCall = D.decodeCalldata(inputData);

    let status = 'unknown';
    if (receiptStatus === true) status = 'success';
    else if (receiptStatus === false) status = 'reverted';
    else if (callTraceOk) status = walk.topLevel && walk.topLevel.error ? 'reverted' : 'success';

    let revert = null;
    if (status === 'reverted') {
      if (callTraceOk && walk.topLevel) revert = D.decodeRevertData(walk.topLevel.output, walk.topLevel.revertReason);
      else revert = { type: 'unknown', selector: null, reason: null };
      if (callTraceOk && walk.topLevel && walk.topLevel.error && !revert.topLevelError) revert.topLevelError = walk.topLevel.error;
    }

    const from = request.from || (callTraceOk && walk.topLevel ? walk.topLevel.from : null) || (txMeta && txMeta.from) || null;
    const to = request.to || (callTraceOk && walk.topLevel ? walk.topLevel.to : null) || (txMeta && txMeta.to) || null;
    const pre = preDiff ? D.parsePrestateDiff(preDiff, { from, to }) : { valid: false, deltas: [] };
    const prestateOk = !!pre.valid;

    const value = request.value ?? (callTraceOk && walk.topLevel ? BigInt(walk.topLevel.valueWei) : 0n);
    const risk = assessRisk({ mode, walk, decodedCall, inputData, status, revert, boneDeltas: pre.deltas, from, to, value, prestateOk, callTraceOk });
    const summary = buildSummaries({ mode, status, decodedCall, revert, walk }, risk);

    const availability = {
      callTracer: callTraceOk,
      prestateTracer: prestateOk,
      partial: !(callTraceOk && prestateOk),
    };

    const logs = walk ? walk.logs : [];
    const verdict = computeVerdict(risk, { mode, callTraceOk, decodedCall });
    const verdictReasons = buildVerdictReasons(risk, verdict);
    const approvalAnalysis = buildApprovalAnalysis(request.to, risk, decodedCall);
    const expectedBalanceDelta = {
      nativeBone: pre.deltas,
      erc20Transfers: risk.assets.erc20Transfers,
      nftTransfers: [...risk.assets.erc721Transfers, ...risk.assets.erc1155Transfers],
    };
    return {
      status,
      success: status === 'success' ? true : status === 'reverted' ? false : null,
      verdict,
      verdictReasons,
      to: request.to,
      spender: approvalAnalysis.spender,
      amount: approvalAnalysis.amount,
      deadline: approvalAnalysis.deadline,
      approvalAnalysis,
      expectedBalanceDelta,
      revert,
      decodedCall,
      riskLevel: risk.riskLevel,
      warnings: risk.warnings,
      knownThreatHits: risk.threatHits,
      summary,
      assets: {
        erc20Transfers: risk.assets.erc20Transfers,
        nftTransfers: [...risk.assets.erc721Transfers, ...risk.assets.erc1155Transfers],
        approvals: risk.assets.approvals,
        approvalsForAll: risk.assets.approvalsForAll,
        wrappedNative: risk.assets.wrappedNative,
        otherLogCounts: risk.assets.otherLogs,
        totalLogsDecoded: logs.length,
      },
      nativeBone: {
        valueSentWei: value.toString(),
        valueSentBone: D.formatUnits(value, 18),
        balanceDeltas: pre.deltas,
        changedAccounts: pre.totalChanged ?? 0,
        includesGasFee: mode === 'past',
        source: prestateOk ? 'prestateTracer(diffMode)' : null,
      },
      internalCalls: walk ? {
        count: walk.internalCallCount,
        byType: walk.callCounts,
        maxDepth: walk.maxDepthSeen,
        truncated: walk.truncated,
        revertedFrames: walk.revertedFrames,
        createdContracts: walk.createdContracts.slice(0, 21),
        selfdestructs: walk.selfdestructs.slice(0, 21),
        nativeTransfers: walk.nativeTransfers,
        list: walk.calls,
      } : null,
      gas: {
        traceGasUsed: callTraceOk && walk.topLevel ? walk.topLevel.gasUsed : null,
        estimatedGas: gasEstimate ?? null,
        receiptGasUsed: txMeta && txMeta.gasUsed ? txMeta.gasUsed : null,
      },
      availability,
    };
  }

  async simulateTransaction(input, meta = {}) {
    const started = this.now();
    const transport = meta.transport || 'direct';
    let req;
    try {
      req = validateSimulateInput(input);
    } catch (e) {
      this.telemetry.record({ operation: 'simulate', transport, latencyMs: this.now() - started, ok: false, errorCode: e.code });
      throw e;
    }
    try {
      const callObj = { to: req.to, data: req.data, value: toHexQuantity(req.value) };
      if (req.from) callObj.from = req.from;
      if (req.gas !== null) callObj.gas = toHexQuantity(req.gas);

      const blockPromise = this.rpc.tryCall('eth_blockNumber', []);
      const gasPromise = this.cfg.estimateGas ? this.rpc.tryCall('eth_estimateGas', [callObj, req.blockTag]) : Promise.resolve({ ok: false });
      const [{ call, pre }, blk, gas] = await Promise.all([this._runTraces('call', callObj, req.blockTag), blockPromise, gasPromise]);

      const callTrace = call.ok && call.result && typeof call.result === 'object' ? call.result : null;
      // Some nodes surface a reverted call as a JSON-RPC error with revert data instead of a trace.
      let syntheticRevert = null;
      if (!callTrace && !call.ok && call.error && call.error.code === 'RPC_ERROR' && /revert/i.test(call.error.message || '')) {
        syntheticRevert = D.decodeRevertData(call.error.rpcData, null);
      }
      const preDiff = pre.ok && pre.result && typeof pre.result === 'object' ? pre.result : null;

      if (!callTrace && !preDiff && !syntheticRevert) {
        const err = call.error || pre.error || {};
        throw new SimulatorError(err.code === 'RPC_TIMEOUT' ? 'UPSTREAM_TIMEOUT' : 'UPSTREAM_UNAVAILABLE', 'simulation unavailable: ' + (typeof err.message === 'string' ? D.sanitizeText(err.message, 233) : 'trace failed'), err.code === 'RPC_TIMEOUT' ? 504 : 502);
      }

      const core = this._assemble({
        mode: 'simulation',
        request: req,
        callTrace: callTrace || (syntheticRevert ? { type: 'CALL', from: req.from, to: req.to, input: req.data, error: 'execution reverted', output: call.error.rpcData } : null),
        preDiff,
        gasEstimate: gas.ok && typeof gas.result === 'string' ? D.hexToBigInt(gas.result)?.toString() ?? null : null,
      });
      if (syntheticRevert && core.status !== 'reverted') { core.status = 'reverted'; core.success = false; core.revert = syntheticRevert; }

      const endpointIndex = call.ok ? call.endpointIndex : pre.ok ? pre.endpointIndex : null;
      const result = {
        schemaVersion: '1.0',
        module: MODULE_ID,
        version: MODULE_VERSION,
        brand: BRAND,
        kind: 'pre_signing_simulation',
        readOnly: true,
        chain: { name: 'shibarium', chainId: CHAIN_ID },
        request: { from: req.from, to: req.to, data: req.data, valueWei: req.value.toString(), gas: req.gas === null ? null : req.gas.toString(), blockTag: req.blockTag },
        blockNumber: blk.ok ? D.hexToBigInt(blk.result)?.toString() ?? null : null,
        ...core,
        traceErrors: sanitizeTraceErrors(call, pre),
        rpcEndpoint: endpointIndex === null ? null : (endpointIndex === 0 ? 'primary' : 'backup#' + endpointIndex),
        disclaimer: DISCLAIMER_EN,
        disclaimerJa: DISCLAIMER_JA,
      };
      result.simulationHash = sha256(stableStringify({
        request: result.request, blockNumber: result.blockNumber, status: result.status, revert: result.revert,
        riskLevel: result.riskLevel, warnings: result.warnings.map((w) => w.code), assets: result.assets,
        deltas: result.nativeBone.balanceDeltas, internal: result.internalCalls ? result.internalCalls.byType : null,
      }));
      result.meta = { latencyMs: Math.round((this.now() - started) * 1000) / 1000, simulatedAt: new Date(this.now()).toISOString() };
      this.telemetry.record({ operation: 'simulate', transport, latencyMs: result.meta.latencyMs, ok: true, riskLevel: result.riskLevel, warnings: result.warnings, target: req.to });
      return result;
    } catch (e) {
      const err = e instanceof SimulatorError ? e : new SimulatorError('INTERNAL_ERROR', 'internal error', 500);
      this.telemetry.record({ operation: 'simulate', transport, latencyMs: this.now() - started, ok: false, errorCode: err.code, target: req.to });
      throw err;
    }
  }

  decodeCalldataTransaction(input, meta = {}) {
    const started = this.now();
    const transport = meta.transport || 'direct';
    let req;
    try {
      req = validateSimulateInput(input);
    } catch (e) {
      this.telemetry.record({ operation: 'decode_calldata', transport, latencyMs: this.now() - started, ok: false, errorCode: e.code });
      throw e;
    }
    const decodedCall = D.decodeCalldata(req.data);
    const risk = assessRisk({
      mode: 'calldata_only', walk: null, decodedCall, inputData: req.data,
      status: 'static', revert: null, boneDeltas: [],
      from: req.from, to: req.to, value: req.value,
      prestateOk: false, callTraceOk: false,
    });
    const verdict = computeVerdict(risk, { mode: 'calldata_only', callTraceOk: false, decodedCall });
    const verdictReasons = buildVerdictReasons(risk, verdict);
    const approvalAnalysis = buildApprovalAnalysis(req.to, risk, decodedCall);
    const summary = buildSummaries({ status: 'static', revert: null, decodedCall, mode: 'calldata_only', walk: null }, risk);
    const result = {
      schemaVersion: '1.0',
      module: MODULE_ID,
      version: MODULE_VERSION,
      brand: BRAND,
      kind: 'calldata_triage',
      readOnly: true,
      chain: { name: 'shibarium', chainId: CHAIN_ID },
      request: { from: req.from, to: req.to, data: req.data, valueWei: req.value.toString() },
      verdict,
      verdictReasons,
      riskLevel: risk.riskLevel,
      to: req.to,
      spender: approvalAnalysis.spender,
      amount: approvalAnalysis.amount,
      deadline: approvalAnalysis.deadline,
      approvalAnalysis,
      expectedBalanceDelta: { nativeBone: [], erc20Transfers: [], nftTransfers: [], note: 'Static calldata decoding only; run simulate_shibarium_transaction for live on-chain balance diff.' },
      decodedCall,
      warnings: risk.warnings,
      knownThreatHits: risk.threatHits,
      summary,
      disclaimer: DISCLAIMER_EN,
      disclaimerJa: DISCLAIMER_JA,
      disclaimerObj: { en: DISCLAIMER_EN, ja: DISCLAIMER_JA },
      meta: { latencyMs: Math.round((this.now() - started) * 1000) / 1000, decodedAt: new Date(this.now()).toISOString(), liveRpcUsed: false },
    };
    result.simulationHash = sha256(stableStringify({
      request: result.request, verdict: result.verdict, riskLevel: result.riskLevel,
      warnings: result.warnings.map((w) => w.code), approvalAnalysis: result.approvalAnalysis,
    }));
    this.telemetry.record({ operation: 'decode_calldata', transport, latencyMs: result.meta.latencyMs, ok: true, riskLevel: result.riskLevel, warnings: result.warnings, target: req.to });
    return result;
  }

  async decodePastTransaction(input, meta = {}) {
    const started = this.now();
    const transport = meta.transport || 'direct';
    let txHash;
    try {
      const raw = typeof input === 'string' ? input : input && typeof input === 'object' ? input.txHash : undefined;
      txHash = validateTxHash(raw);
    } catch (e) {
      this.telemetry.record({ operation: 'decode_tx', transport, latencyMs: this.now() - started, ok: false, errorCode: e.code });
      throw e;
    }
    const cached = this.cache.get(txHash);
    if (cached) {
      const latencyMs = Math.round((this.now() - started) * 1000) / 1000;
      this.telemetry.record({ operation: 'decode_tx', transport, latencyMs, ok: true, cacheHit: true, riskLevel: cached.value.riskLevel, target: cached.value.transaction.to });
      return { ...cached.value, meta: { ...cached.value.meta, cacheHit: true, cacheAgeMs: cached.ageMs, latencyMs } };
    }
    try {
      const [txR, rcR] = await Promise.all([
        this.rpc.tryCall('eth_getTransactionByHash', [txHash]),
        this.rpc.tryCall('eth_getTransactionReceipt', [txHash]),
      ]);
      if (!txR.ok) throw new SimulatorError(txR.error.code === 'RPC_TIMEOUT' ? 'UPSTREAM_TIMEOUT' : 'UPSTREAM_UNAVAILABLE', 'could not fetch transaction: ' + txR.error.message, txR.error.code === 'RPC_TIMEOUT' ? 504 : 502);
      const tx = txR.result;
      if (!tx || typeof tx !== 'object') throw new SimulatorError('TX_NOT_FOUND', 'transaction not found', 404);
      const receipt = rcR.ok && rcR.result && typeof rcR.result === 'object' ? rcR.result : null;
      const mined = typeof tx.blockNumber === 'string' && receipt !== null;
      if (!mined) throw new SimulatorError('TX_NOT_MINED', 'transaction is pending or its receipt is unavailable; use simulate instead', 409);

      const { call, pre } = await this._runTraces('tx', txHash);
      const callTrace = call.ok && call.result && typeof call.result === 'object' ? call.result : null;
      const preDiff = pre.ok && pre.result && typeof pre.result === 'object' ? pre.result : null;

      const receiptStatus = receipt.status === '0x1' ? true : receipt.status === '0x0' ? false : null;
      const from = D.isAddr(tx.from) ? tx.from.toLowerCase() : null;
      const to = D.isAddr(tx.to) ? tx.to.toLowerCase() : null;
      const data = typeof tx.input === 'string' && D.isHex(tx.input) ? tx.input.toLowerCase() : '0x';
      const value = D.hexToBigInt(tx.value) ?? 0n;
      const gasUsed = D.hexToBigInt(receipt.gasUsed);

      const core = this._assemble({
        mode: 'past',
        request: { from, to, data, value },
        callTrace,
        preDiff,
        receiptStatus,
        txMeta: { from, to, gasUsed: gasUsed === null ? null : gasUsed.toString() },
      });

      // Receipt logs are authoritative for mined transactions; use them when the call trace is unavailable.
      let receiptLogsUsed = false;
      if (!callTrace && Array.isArray(receipt.logs) && receiptStatus !== false) {
        const fakeRoot = { type: 'CALL', from, to, input: data, value: tx.value, logs: receipt.logs.slice(0, LIMITS.maxLogs) };
        const re = this._assemble({ mode: 'past', request: { from, to, data, value }, callTrace: fakeRoot, preDiff, receiptStatus, txMeta: { from, to, gasUsed: gasUsed !== null ? gasUsed.toString() : null } });
        re.availability.callTracer = false;
        re.availability.partial = true;
        re.internalCalls = null;
        Object.assign(core, re);
        receiptLogsUsed = true;
      }

      const effGasPrice = D.hexToBigInt(receipt.effectiveGasPrice) ?? D.hexToBigInt(tx.gasPrice);
      const fee = gasUsed !== null && effGasPrice !== null ? gasUsed * effGasPrice : null;

      const result = {
        schemaVersion: '1.0',
        module: MODULE_ID,
        version: MODULE_VERSION,
        brand: BRAND,
        kind: 'past_transaction_decode',
        readOnly: true,
        chain: { name: 'shibarium', chainId: CHAIN_ID },
        transaction: {
          hash: txHash,
          from, to,
          contractCreation: tx.to === null || tx.to === undefined,
          nonce: D.hexToBigInt(tx.nonce)?.toString() ?? null,
          valueWei: value.toString(),
          valueBone: D.formatUnits(value, 18),
          inputSelector: data.length >= 10 ? data.slice(0, 10) : null,
          inputBytes: (data.length - 2) / 2,
          blockNumber: D.hexToBigInt(tx.blockNumber)?.toString() ?? null,
          blockHash: typeof tx.blockHash === 'string' && BLOCK_HASH_RE.test(tx.blockHash) ? tx.blockHash.toLowerCase() : null,
          transactionIndex: D.hexToBigInt(tx.transactionIndex)?.toString() ?? null,
          type: D.hexToBigInt(tx.type)?.toString() ?? null,
          receiptStatus: receiptStatus === true ? 'success' : receiptStatus === false ? 'reverted' : 'unknown',
          receiptLogs: Array.isArray(receipt.logs) ? receipt.logs.length : null,
          receiptLogsUsedAsFallback: receiptLogsUsed,
        },
        ...core,
        traceErrors: sanitizeTraceErrors(call, pre),
        disclaimer: 'Decoded from mined on-chain data. Risk flags are heuristic pattern matches; NOT a safety guarantee',
        disclaimerJa: '取り込まれ済みのオンチェーンデータを解読した結果です。リスク表示はパターン照合による目安であり、安全を保証するものではありません',
      };
      result.gas.feeWei = fee === null ? null : fee.toString();
      result.gas.feeBone = fee === null ? null : D.formatUnits(fee, 18);
      result.gas.effectiveGasPriceWei = effGasPrice === null ? null : effGasPrice.toString();
      result.simulationHash = sha256(stableStringify({ txHash, blockHash: result.transaction.blockHash, status: result.status, riskLevel: result.riskLevel, warnings: result.warnings.map((w) => w.code), assets: result.assets, deltas: result.nativeBone.balanceDeltas }));
      result.meta = { latencyMs: Math.round((this.now() - started) * 1000) / 1000, decodedAt: new Date(this.now()).toISOString(), cacheHit: false };

      // Cache only complete decodes (both tracers available) of mined txs.
      if (core.availability.callTracer && core.availability.prestateTracer) this.cache.set(txHash, result);
      this.telemetry.record({ operation: 'decode_tx', transport, latencyMs: result.meta.latencyMs, ok: true, riskLevel: result.riskLevel, warnings: result.warnings, target: to });
      return result;
    } catch (e) {
      const err = e instanceof SimulatorError ? e : new SimulatorError('INTERNAL_ERROR', 'internal error', 500);
      this.telemetry.record({ operation: 'decode_tx', transport, latencyMs: this.now() - started, ok: false, errorCode: err.code });
      throw err;
    }
  }
}

module.exports = { TxSimulatorService, SimulatorError, validateSimulateInput, validateTxHash, isPrivateKeyShapedCalldata, assessRisk, buildSummaries, stableStringify };
