'use strict';

/**
 * ABI / selector / event / revert decoder + bounded call-trace walker + prestate diff parser.
 * Pure functions, zero dependencies. All untrusted RPC output is treated as hostile:
 * types are checked, strings sanitized, and recursion is bounded (depth & node count).
 */

const { KNOWN_THREATS, KNOWN_TOKENS, LIMITS } = require('./config');

const MAX_UINT256 = (1n << 256n) - 1n;
const UNLIMITED_THRESHOLD = 1n << 255n;
const MAX_UINT160 = (1n << 160n) - 1n;
// Permit2 amounts are uint160 (max 2^160-1); treat >= 2^159 as unlimited / near-unlimited.
const PERMIT2_UNLIMITED_THRESHOLD = 1n << 159n;
const MAX_UINT48 = (1n << 48n) - 1n;
const FAR_FUTURE_DEADLINE_SEC = 30 * 24 * 3600;

// ---------------------------------------------------------------- helpers

function isHex(s) { return typeof s === 'string' && /^0x([0-9a-fA-F]{2})*$/.test(s); }
function isAddr(s) { return typeof s === 'string' && /^0x[0-9a-fA-F]{40}$/.test(s); }
function lower(a) { return typeof a === 'string' ? a.toLowerCase() : a; }

function hexToBigInt(h) {
  if (typeof h !== 'string' || !/^0x[0-9a-fA-F]*$/.test(h)) return null;
  if (h === '0x') return 0n;
  try { return BigInt(h); } catch { return null; }
}

/** Strip control chars, bidi overrides, zero-width chars; cap length. */
function sanitizeText(s, max = 233) {
  if (typeof s !== 'string') return null;
  let out = '';
  for (const ch of s) {
    const c = ch.codePointAt(0);
    if (c < 0x20 || (c >= 0x7f && c <= 0x9f)) continue;
    if (c >= 0x200b && c <= 0x200f) continue;
    if (c >= 0x202a && c <= 0x202e) continue;
    if (c >= 0x2066 && c <= 0x2069) continue;
    if (c === 0xfeff) continue;
    out += ch;
    if (out.length >= max) { out += '…'; break; }
  }
  return out;
}

function word(hexNo0x, i) {
  const start = i * 64;
  if (start + 64 > hexNo0x.length) return null;
  return hexNo0x.slice(start, start + 64);
}
function wordBig(hexNo0x, i) { const w = word(hexNo0x, i); return w === null ? null : BigInt('0x' + w); }
function wordAddr(hexNo0x, i) {
  const w = word(hexNo0x, i);
  if (w === null) return null;
  if (!/^0{24}[0-9a-fA-F]{40}$/.test(w)) return '0x' + w.slice(24); // non-canonical padding: still show low 20 bytes
  return '0x' + w.slice(24);
}
function wordBool(hexNo0x, i) { const v = wordBig(hexNo0x, i); return v === null ? null : v !== 0n; }

function readAddressArray(body, offsetBytes) {
  if (offsetBytes === null || offsetBytes % 32 !== 0) return null;
  const base = offsetBytes / 32;
  const len = wordBig(body, base);
  if (len === null || len > 16n) return null;
  const out = [];
  for (let i = 0; i < Number(len); i++) {
    const a = wordAddr(body, base + 1 + i);
    if (a === null) return null;
    out.push(a);
  }
  return out;
}

function topicAddr(t) { return typeof t === 'string' && /^0x[0-9a-fA-F]{64}$/.test(t) ? '0x' + t.slice(26).toLowerCase() : null; }

function formatUnits(v, decimals = 18) {
  if (v === null || v === undefined) return null;
  const neg = v < 0n;
  const a = neg ? -v : v;
  const base = 10n ** BigInt(decimals);
  const whole = a / base;
  let frac = (a % base).toString().padStart(decimals, '0').replace(/0+$/, '');
  if (frac.length > 8) frac = frac.slice(0, 8);
  return (neg ? '-' : '') + whole.toString() + (frac ? '.' + frac : '');
}

function amountInfo(v) {
  if (v === null || v === undefined) return null;
  return { raw: v.toString(), formatted18: formatUnits(v, 18), unlimited: v >= UNLIMITED_THRESHOLD, isRevoke: v === 0n, maxUint256: v === MAX_UINT256 };
}

function permit2AmountInfo(v) {
  if (v === null || v === undefined) return null;
  return { raw: v.toString(), formatted18: formatUnits(v, 18), unlimited: v >= PERMIT2_UNLIMITED_THRESHOLD, isRevoke: v === 0n, maxUint160: v === MAX_UINT160 };
}

function deadlineInfo(v, { maxVal = MAX_UINT256, nowSec = Math.floor(Date.now() / 1000) } = {}) {
  if (v === null || v === undefined) return null;
  if (v === 0n) return { raw: '0', iso: null, isZero: true, isMax: false, isFarFuture: false, isExpired: false };
  const isMax = v >= maxVal;
  if (isMax || v >= (1n << 40n)) {
    return { raw: v.toString(), iso: null, isZero: false, isMax, isFarFuture: true, isExpired: false };
  }
  const num = Number(v);
  let iso = null;
  try { iso = new Date(num * 1000).toISOString(); } catch { iso = null; }
  return {
    raw: v.toString(),
    iso,
    isZero: false,
    isMax: false,
    isFarFuture: (num - nowSec) > FAR_FUTURE_DEADLINE_SEC,
    isExpired: num < nowSec,
  };
}

// ---------------------------------------------------------------- function selectors

const SELECTORS = Object.freeze({
  '0x095ea7b3': { name: 'approve', signature: 'approve(address,uint256)', standard: 'ERC-20/ERC-721', category: 'approval' },
  '0xa9059cbb': { name: 'transfer', signature: 'transfer(address,uint256)', standard: 'ERC-20', category: 'transfer' },
  '0x23b872dd': { name: 'transferFrom', signature: 'transferFrom(address,address,uint256)', standard: 'ERC-20/ERC-721', category: 'transfer' },
  '0x39509351': { name: 'increaseAllowance', signature: 'increaseAllowance(address,uint256)', standard: 'ERC-20', category: 'approval' },
  '0xa457c2d7': { name: 'decreaseAllowance', signature: 'decreaseAllowance(address,uint256)', standard: 'ERC-20', category: 'approval' },
  '0xd505accf': { name: 'permit', signature: 'permit(address,address,uint256,uint256,uint8,bytes32,bytes32)', standard: 'ERC-2612', category: 'approval' },
  '0x8fcbaf0c': { name: 'permit', signature: 'permit(address,address,uint256,uint256,bool,uint8,bytes32,bytes32)', standard: 'DAI-style', category: 'approval' },
  '0x87517c45': { name: 'approve', signature: 'approve(address,address,uint160,uint48)', standard: 'Permit2', category: 'approval' },
  '0x2b67b570': { name: 'permit', signature: 'permit(address,((address,uint160,uint48,uint48),address,uint256),bytes)', standard: 'Permit2', category: 'approval' },
  '0x2a2d80d1': { name: 'permit', signature: 'permit(address,((address,uint160,uint48,uint48)[],address,uint256),bytes)', standard: 'Permit2', category: 'approval' },
  '0x30f28b7a': { name: 'permitTransferFrom', signature: 'permitTransferFrom(((address,uint256),uint256,uint256),(address,uint256),address,bytes)', standard: 'Permit2', category: 'approval' },
  '0x137c29fe': { name: 'permitWitnessTransferFrom', signature: 'permitWitnessTransferFrom(((address,uint256),uint256,uint256),(address,uint256),address,bytes32,string,bytes)', standard: 'Permit2', category: 'approval' },
  '0xa22cb465': { name: 'setApprovalForAll', signature: 'setApprovalForAll(address,bool)', standard: 'ERC-721/ERC-1155', category: 'approval_for_all' },
  '0x42842e0e': { name: 'safeTransferFrom', signature: 'safeTransferFrom(address,address,uint256)', standard: 'ERC-721', category: 'transfer' },
  '0xb88d4fde': { name: 'safeTransferFrom', signature: 'safeTransferFrom(address,address,uint256,bytes)', standard: 'ERC-721', category: 'transfer' },
  '0xf242432a': { name: 'safeTransferFrom', signature: 'safeTransferFrom(address,address,uint256,uint256,bytes)', standard: 'ERC-1155', category: 'transfer' },
  '0x2eb2c2d6': { name: 'safeBatchTransferFrom', signature: 'safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)', standard: 'ERC-1155', category: 'transfer' },
  '0xd0e30db0': { name: 'deposit', signature: 'deposit()', standard: 'WBONE/WETH', category: 'wrap' },
  '0x2e1a7d4d': { name: 'withdraw', signature: 'withdraw(uint256)', standard: 'WBONE/WETH', category: 'unwrap' },
  '0x38ed1739': { name: 'swapExactTokensForTokens', signature: 'swapExactTokensForTokens(uint256,uint256,address[],address,uint256)', standard: 'UniswapV2/ShibaSwap', category: 'swap' },
  '0x7ff36ab5': { name: 'swapExactETHForTokens', signature: 'swapExactETHForTokens(uint256,address[],address,uint256)', standard: 'UniswapV2/ShibaSwap', category: 'swap' },
  '0x18cbafe5': { name: 'swapExactTokensForETH', signature: 'swapExactTokensForETH(uint256,uint256,address[],address,uint256)', standard: 'UniswapV2/ShibaSwap', category: 'swap' },
  '0x8803dbee': { name: 'swapTokensForExactTokens', signature: 'swapTokensForExactTokens(uint256,uint256,address[],address,uint256)', standard: 'UniswapV2/ShibaSwap', category: 'swap' },
  '0xfb3bdb41': { name: 'swapETHForExactTokens', signature: 'swapETHForExactTokens(uint256,address[],address,uint256)', standard: 'UniswapV2/ShibaSwap', category: 'swap' },
  '0x4a25d94a': { name: 'swapTokensForExactETH', signature: 'swapTokensForExactETH(uint256,uint256,address[],address,uint256)', standard: 'UniswapV2/ShibaSwap', category: 'swap' },
  '0x5c11d795': { name: 'swapExactTokensForTokensSupportingFeeOnTransferTokens', signature: 'swapExactTokensForTokensSupportingFeeOnTransferTokens(uint256,uint256,address[],address,uint256)', standard: 'UniswapV2/ShibaSwap', category: 'swap' },
  '0xb6f9de95': { name: 'swapExactETHForTokensSupportingFeeOnTransferTokens', signature: 'swapExactETHForTokensSupportingFeeOnTransferTokens(uint256,address[],address,uint256)', standard: 'UniswapV2/ShibaSwap', category: 'swap' },
  '0x791ac947': { name: 'swapExactTokensForETHSupportingFeeOnTransferTokens', signature: 'swapExactTokensForETHSupportingFeeOnTransferTokens(uint256,uint256,address[],address,uint256)', standard: 'UniswapV2/ShibaSwap', category: 'swap' },
  '0xe8e33700': { name: 'addLiquidity', signature: 'addLiquidity(address,address,uint256,uint256,uint256,uint256,address,uint256)', standard: 'UniswapV2/ShibaSwap', category: 'liquidity' },
  '0xf305d719': { name: 'addLiquidityETH', signature: 'addLiquidityETH(address,uint256,uint256,uint256,address,uint256)', standard: 'UniswapV2/ShibaSwap', category: 'liquidity' },
  '0xbaa2abde': { name: 'removeLiquidity', signature: 'removeLiquidity(address,address,uint256,uint256,uint256,address,uint256)', standard: 'UniswapV2/ShibaSwap', category: 'liquidity' },
  '0x02751cec': { name: 'removeLiquidityETH', signature: 'removeLiquidityETH(address,uint256,uint256,uint256,address,uint256)', standard: 'UniswapV2/ShibaSwap', category: 'liquidity' },
  '0xaf2979eb': { name: 'removeLiquidityETHSupportingFeeOnTransferTokens', signature: 'removeLiquidityETHSupportingFeeOnTransferTokens(address,uint256,uint256,uint256,address,uint256)', standard: 'UniswapV2/ShibaSwap', category: 'liquidity' },
  '0x3659cfe6': { name: 'upgradeTo', signature: 'upgradeTo(address)', standard: 'proxy', category: 'proxy_upgrade' },
  '0x4f1ef286': { name: 'upgradeToAndCall', signature: 'upgradeToAndCall(address,bytes)', standard: 'proxy', category: 'proxy_upgrade' },
  '0xac9650d8': { name: 'multicall', signature: 'multicall(bytes[])', standard: 'multicall', category: 'multicall' },
  '0x5ae401dc': { name: 'multicall', signature: 'multicall(uint256,bytes[])', standard: 'multicall', category: 'multicall' },
  '0x1f0464d1': { name: 'multicall', signature: 'multicall(bytes32,bytes[])', standard: 'multicall', category: 'multicall' },
  '0x252dba42': { name: 'aggregate', signature: 'aggregate((address,bytes)[])', standard: 'multicall', category: 'multicall' },
  '0x82ad56cb': { name: 'aggregate3', signature: 'aggregate3((address,bool,bytes)[])', standard: 'multicall', category: 'multicall' },
  '0x70a08231': { name: 'balanceOf', signature: 'balanceOf(address)', standard: 'ERC-20/ERC-721', category: 'read' },
  '0xdd62ed3e': { name: 'allowance', signature: 'allowance(address,address)', standard: 'ERC-20', category: 'read' },
});

function decodeArgs(selector, body) {
  const a = {};
  const amt = (i) => amountInfo(wordBig(body, i));
  switch (selector) {
    case '0x095ea7b3': case '0x39509351': case '0xa457c2d7':
      a.spender = wordAddr(body, 0); a.amount = amt(1); break;
    case '0xa9059cbb':
      a.to = wordAddr(body, 0); a.amount = amt(1); break;
    case '0x23b872dd':
      a.from = wordAddr(body, 0); a.to = wordAddr(body, 1); a.amountOrTokenId = amt(2); break;
    case '0xd505accf':
      a.owner = wordAddr(body, 0); a.spender = wordAddr(body, 1); a.amount = amt(2);
      { const d = wordBig(body, 3); a.deadline = d === null ? null : d.toString(); a.deadlineInfo = deadlineInfo(d); } break;
    case '0x8fcbaf0c': // DAI-style permit: allowed=true grants an UNLIMITED allowance, allowed=false revokes
      a.owner = wordAddr(body, 0); a.spender = wordAddr(body, 1);
      { const n = wordBig(body, 2); a.nonce = n === null ? null : n.toString(); const e = wordBig(body, 3); a.expiry = e === null ? null : e.toString(); a.expiryInfo = deadlineInfo(e); }
      a.allowed = wordBool(body, 4);
      a.amount = a.allowed === null ? null : (a.allowed ? amountInfo(MAX_UINT256) : amountInfo(0n));
      break;
    case '0x87517c45': // Permit2 approve(token, spender, amount(uint160), expiration(uint48))
      a.token = wordAddr(body, 0); a.spender = wordAddr(body, 1);
      a.amount = permit2AmountInfo(wordBig(body, 2));
      { const x = wordBig(body, 3); a.expiration = x === null ? null : x.toString(); a.expirationInfo = deadlineInfo(x, { maxVal: MAX_UINT48 }); }
      break;
    case '0x2b67b570': // Permit2 permit(owner, PermitSingle((token,amount,expiration,nonce),spender,sigDeadline), signature)
      a.owner = wordAddr(body, 0);
      a.token = wordAddr(body, 1);
      a.amount = permit2AmountInfo(wordBig(body, 2));
      { const x = wordBig(body, 3); a.expiration = x === null ? null : x.toString(); a.expirationInfo = deadlineInfo(x, { maxVal: MAX_UINT48 }); }
      { const n = wordBig(body, 4); a.nonce = n === null ? null : n.toString(); }
      a.spender = wordAddr(body, 5);
      { const sd = wordBig(body, 6); a.sigDeadline = sd === null ? null : sd.toString(); a.sigDeadlineInfo = deadlineInfo(sd); }
      break;
    case '0x2a2d80d1': { // Permit2 permit(owner, PermitBatch((token,amount,expiration,nonce)[],spender,sigDeadline), signature)
      a.owner = wordAddr(body, 0);
      const batchOff = wordBig(body, 1);
      if (batchOff !== null && batchOff % 32n === 0n && batchOff < 65536n) {
        const baseW = Number(batchOff / 32n);
        const detRel = wordBig(body, baseW);
        a.spender = wordAddr(body, baseW + 1);
        const sd = wordBig(body, baseW + 2);
        a.sigDeadline = sd === null ? null : sd.toString();
        a.sigDeadlineInfo = deadlineInfo(sd);
        a.details = [];
        if (detRel !== null && detRel % 32n === 0n && detRel < 65536n) {
          const arrW = baseW + Number(detRel / 32n);
          const len = wordBig(body, arrW);
          const count = len !== null && len <= 21n ? Number(len) : 0;
          if (len !== null && len > 21n) a.detailsTruncated = true;
          for (let i = 0; i < count; i++) {
            const w0 = arrW + 1 + i * 4;
            const tk = wordAddr(body, w0);
            const am = permit2AmountInfo(wordBig(body, w0 + 1));
            const ex = wordBig(body, w0 + 2);
            const nn = wordBig(body, w0 + 3);
            if (!tk && !am) break;
            a.details.push({
              token: tk,
              amount: am,
              expiration: ex === null ? null : ex.toString(),
              expirationInfo: deadlineInfo(ex, { maxVal: MAX_UINT48 }),
              nonce: nn === null ? null : nn.toString(),
            });
          }
        }
      }
      break;
    }
    case '0x30f28b7a': case '0x137c29fe': // Permit2 permitTransferFrom / permitWitnessTransferFrom
      a.token = wordAddr(body, 0);
      a.amount = amt(1);
      { const n = wordBig(body, 2); a.nonce = n === null ? null : n.toString(); }
      { const d = wordBig(body, 3); a.deadline = d === null ? null : d.toString(); a.deadlineInfo = deadlineInfo(d); }
      a.to = wordAddr(body, 4);
      a.spender = a.to;
      a.requestedAmount = amt(5);
      a.owner = wordAddr(body, 6);
      break;
    case '0xa22cb465':
      a.operator = wordAddr(body, 0); a.approved = wordBool(body, 1); break;
    case '0x42842e0e': case '0xb88d4fde':
      a.from = wordAddr(body, 0); a.to = wordAddr(body, 1); { const t = wordBig(body, 2); a.tokenId = t === null ? null : t.toString(); } break;
    case '0xf242432a':
      a.from = wordAddr(body, 0); a.to = wordAddr(body, 1);
      { const t = wordBig(body, 2); a.tokenId = t === null ? null : t.toString(); const n = wordBig(body, 3); a.amount = n === null ? null : n.toString(); } break;
    case '0x2e1a7d4d':
      a.amount = amt(0); break;
    case '0x3659cfe6': case '0x4f1ef286':
      a.newImplementation = wordAddr(body, 0); break;
    case '0x38ed1739': case '0x18cbafe5': case '0x8803dbee': case '0x4a25d94a': case '0x5c11d795': case '0x791ac947':
      a.amountIn = amt(0); a.amountOut = amt(1);
      { const off = wordBig(body, 2); a.path = readAddressArray(body, off === null ? null : Number(off)); a.recipient = wordAddr(body, 3); const d = wordBig(body, 4); a.deadline = d === null ? null : d.toString(); } break;
    case '0x7ff36ab5': case '0xb6f9de95':
      a.amountOutMin = amt(0);
      { const off = wordBig(body, 1); a.path = readAddressArray(body, off === null ? null : Number(off)); a.recipient = wordAddr(body, 2); const d = wordBig(body, 3); a.deadline = d === null ? null : d.toString(); } break;
    case '0xfb3bdb41':
      a.amountOut = amt(0);
      { const off = wordBig(body, 1); a.path = readAddressArray(body, off === null ? null : Number(off)); a.recipient = wordAddr(body, 2); const d = wordBig(body, 3); a.deadline = d === null ? null : d.toString(); } break;
    case '0xe8e33700':
      a.tokenA = wordAddr(body, 0); a.tokenB = wordAddr(body, 1); a.amountADesired = amt(2); a.amountBDesired = amt(3); a.recipient = wordAddr(body, 6); break;
    case '0xf305d719':
      a.token = wordAddr(body, 0); a.amountTokenDesired = amt(1); a.recipient = wordAddr(body, 4); break;
    case '0xbaa2abde':
      a.tokenA = wordAddr(body, 0); a.tokenB = wordAddr(body, 1); a.liquidity = amt(2); a.recipient = wordAddr(body, 5); break;
    case '0x02751cec': case '0xaf2979eb':
      a.token = wordAddr(body, 0); a.liquidity = amt(1); a.recipient = wordAddr(body, 4); break;
    case '0x70a08231':
      a.owner = wordAddr(body, 0); break;
    default:
      return null;
  }
  return a;
}

/**
 * Decode calldata. Returns { kind, selector, name, signature, standard, category, args, known }.
 */
function decodeCalldata(data) {
  if (typeof data !== 'string' || !isHex(data)) return { kind: 'invalid', selector: null, known: false };
  if (data === '0x') return { kind: 'native_transfer_or_receive', selector: null, name: null, known: false };
  const hex = data.slice(2).toLowerCase();
  if (hex.length < 8) return { kind: 'short_calldata', selector: '0x' + hex, known: false };
  const selector = '0x' + hex.slice(0, 8);
  const body = hex.slice(8);
  const meta = SELECTORS[selector];
  if (!meta) return { kind: 'unknown_function', selector, name: null, known: false, calldataBytes: hex.length / 2 };
  let args = null;
  let truncatedArgs = false;
  try { args = decodeArgs(selector, body); } catch { args = null; truncatedArgs = true; }
  if (args && typeof args === 'object') {
    // Check required static words for known approval/transfer/permit selectors so truncated calldata fails closed
    const reqMap = {
      '0x095ea7b3': ['spender', 'amount'],
      '0x39509351': ['spender', 'amount'],
      '0xa457c2d7': ['spender', 'amount'],
      '0xa9059cbb': ['to', 'amount'],
      '0x23b872dd': ['from', 'to', 'amountOrTokenId'],
      '0xa22cb465': ['operator', 'approved'],
      '0xd505accf': ['owner', 'spender', 'amount', 'deadline'],
      '0x8fcbaf0c': ['owner', 'spender', 'expiry', 'allowed'],
      '0x87517c45': ['token', 'spender', 'amount', 'expiration'],
      '0x2b67b570': ['owner', 'token', 'amount', 'expiration', 'spender', 'sigDeadline'],
      '0x30f28b7a': ['token', 'amount', 'deadline', 'to', 'owner'],
      '0x137c29fe': ['token', 'amount', 'deadline', 'to', 'owner'],
      '0x3659cfe6': ['newImplementation'],
      '0x4f1ef286': ['newImplementation'],
    };
    const reqKeys = reqMap[selector];
    if (reqKeys && reqKeys.some((k) => args[k] === null || args[k] === undefined)) truncatedArgs = true;
  }
  return { kind: 'function', selector, name: meta.name, signature: meta.signature, standard: meta.standard, category: meta.category, args, known: true, truncatedArgs, calldataBytes: hex.length / 2 };
}


// ---------------------------------------------------------------- multicall expansion (Low-1)

const MULTICALL_LAYOUT = Object.freeze({
  '0xac9650d8': { arrayWord: 0, tuple: false, callDataWord: 0 }, // multicall(bytes[])
  '0x5ae401dc': { arrayWord: 1, tuple: false, callDataWord: 0 }, // multicall(uint256,bytes[])
  '0x1f0464d1': { arrayWord: 1, tuple: false, callDataWord: 0 }, // multicall(bytes32,bytes[])
  '0x252dba42': { arrayWord: 0, tuple: true, callDataWord: 1 },  // aggregate((address,bytes)[])
  '0x82ad56cb': { arrayWord: 0, tuple: true, callDataWord: 2 },  // aggregate3((address,bool,bytes)[])
});
const MAX_MULTICALL_ITEMS = 21;
const MAX_MULTICALL_DEPTH = 3;
const MAX_MULTICALL_TOTAL = 55;

function byteAt(body, byteOffset) {
  if (!Number.isSafeInteger(byteOffset) || byteOffset < 0 || byteOffset % 32 !== 0) return null;
  return wordBig(body, byteOffset / 32);
}

function readBytesAt(body, byteOffset) {
  const len = byteAt(body, byteOffset);
  if (len === null || len > 32768n) return null;
  const start = (byteOffset + 32) * 2;
  const hexLen = Number(len) * 2;
  if (start + hexLen > body.length) return null;
  return '0x' + body.slice(start, start + hexLen);
}

/**
 * Statically expand the inner calls of multicall / aggregate calldata.
 * Returns [{ target, input, depth }] (bounded), or [] when the calldata is not a supported multicall
 * or is malformed. Never throws.
 */
function expandMulticallWithMeta(data) {
  const out = [];
  let truncated = false;
  let reason = null;
  const markTrunc = (r) => { truncated = true; if (!reason) reason = r; };
  const visit = (call, depth) => {
    if (typeof call !== 'string' || !isHex(call) || call.length < 10) return;
    const layout = MULTICALL_LAYOUT[call.slice(0, 10).toLowerCase()];
    if (!layout) return;
    if (depth > MAX_MULTICALL_DEPTH) { markTrunc('max_depth'); return; }
    if (out.length >= MAX_MULTICALL_TOTAL) { markTrunc('max_total'); return; }
    const body = call.slice(10).toLowerCase();
    try {
      const arrOff = byteAt(body, layout.arrayWord * 32);
      if (arrOff === null) { if (body.length > 0) markTrunc('malformed_offset'); return; }
      const base = Number(arrOff);
      const len = byteAt(body, base);
      if (len === null) { markTrunc('malformed_length'); return; }
      if (len > BigInt(MAX_MULTICALL_ITEMS)) { markTrunc('max_items'); return; }
      const n = Number(len);
      const heads = base + 32;
      for (let i = 0; i < n; i++) {
        if (out.length >= MAX_MULTICALL_TOTAL) { markTrunc('max_total'); return; }
        const rel = byteAt(body, heads + i * 32);
        if (rel === null) { markTrunc('malformed_item'); return; }
        const elemStart = heads + Number(rel);
        let target = null;
        let inner;
        if (layout.tuple) {
          const t = wordAddr(body, elemStart / 32);
          target = typeof t === 'string' ? t.toLowerCase() : null;
          const bOff = byteAt(body, elemStart + layout.callDataWord * 32);
          if (bOff === null) { markTrunc('malformed_tuple'); return; }
          inner = readBytesAt(body, elemStart + Number(bOff));
        } else {
          inner = readBytesAt(body, elemStart);
        }
        if (inner === null) { markTrunc('malformed_bytes'); return; }
        out.push({ target, input: inner.toLowerCase(), depth });
        visit(inner, depth + 1);
      }
    } catch { markTrunc('malformed_exception'); }
  };
  visit(data, 1);
  return { calls: out, truncated, reason };
}

function expandMulticall(data) {
  return expandMulticallWithMeta(data).calls;
}

// ---------------------------------------------------------------- revert decoding

const PANIC_CODES = Object.freeze({
  '0': 'generic compiler panic',
  '1': 'assertion failed (assert)',
  '17': 'arithmetic overflow or underflow',
  '18': 'division or modulo by zero',
  '33': 'invalid enum conversion',
  '34': 'invalid storage byte array encoding',
  '49': 'pop() on empty array',
  '50': 'array index out of bounds',
  '65': 'memory allocation overflow / out of memory',
  '81': 'call to uninitialized internal function',
});

function decodeRevertData(output, tracerReason) {
  const reasonFromTracer = typeof tracerReason === 'string' ? sanitizeText(tracerReason) : null;
  if (typeof output !== 'string' || !isHex(output) || output === '0x') {
    if (reasonFromTracer) return { type: 'Error(string)', selector: '0x08c379a0', reason: reasonFromTracer, source: 'tracer' };
    return { type: 'empty', selector: null, reason: null, description: 'reverted without a reason' };
  }
  const hex = output.slice(2).toLowerCase();
  const selector = '0x' + hex.slice(0, 8);
  const body = hex.slice(8);
  if (selector === '0x08c379a0') {
    let reason = reasonFromTracer;
    if (!reason) {
      try {
        const off = wordBig(body, 0);
        if (off !== null && off === 32n) {
          const len = wordBig(body, 1);
          if (len !== null && len <= 4096n) {
            const bytes = Buffer.from(body.slice(128, 128 + Number(len) * 2), 'hex');
            reason = sanitizeText(bytes.toString('utf8'));
          }
        }
      } catch { reason = null; }
    }
    return { type: 'Error(string)', selector, reason: reason ?? null };
  }
  if (selector === '0x4e487b71') {
    const code = wordBig(body, 0);
    const key = code === null ? null : code.toString();
    return { type: 'Panic(uint256)', selector, panicCode: code === null ? null : '0x' + code.toString(16), panicCodeDecimal: key, reason: key !== null ? (PANIC_CODES[key] || 'unknown panic code') : null };
  }
  return { type: 'custom_or_unknown', selector, reason: null, rawDataPrefix: '0x' + hex.slice(0, 8 + 64 * 2) };
}

// ---------------------------------------------------------------- event logs

const TOPICS = Object.freeze({
  TRANSFER: '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
  APPROVAL: '0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925',
  APPROVAL_FOR_ALL: '0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31',
  WETH_DEPOSIT: '0xe1fffcc4923d04b559f4d29a8bfc6cda04eb5b0d3c460751c2402c5c5cc9109c',
  WETH_WITHDRAWAL: '0x7fcf532c15f0a6db0bd6d0e038bea71d30d808c7d98cb3bf7268a95bf5081b65',
  TRANSFER_SINGLE: '0xc3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62',
  TRANSFER_BATCH: '0x4a39dc06d4c0dbc64b70af90fd698a233a518aa5d07e595d983b8c0526c8f7fb',
});

function dataWord(data, i) {
  if (typeof data !== 'string' || !isHex(data)) return null;
  return wordBig(data.slice(2), i);
}

/** Decode a single log. Returns null for malformed logs. */
function decodeLog(log) {
  if (!log || typeof log !== 'object') return null;
  const address = isAddr(log.address) ? lower(log.address) : null;
  const topics = Array.isArray(log.topics) ? log.topics.filter((t) => typeof t === 'string').map((t) => t.toLowerCase()) : [];
  if (!address || topics.length === 0) return { kind: 'malformed', address };
  const t0 = topics[0];
  const token = KNOWN_TOKENS[address] ? KNOWN_TOKENS[address].symbol : null;
  if (t0 === TOPICS.TRANSFER) {
    const from = topicAddr(topics[1]);
    const to = topicAddr(topics[2]);
    if (topics.length >= 4) {
      const id = topics[3] && /^0x[0-9a-f]{64}$/.test(topics[3]) ? BigInt(topics[3]).toString() : null;
      return { kind: 'erc721_transfer', standard: 'ERC-721', token: address, tokenSymbol: token, from, to, tokenId: id };
    }
    return { kind: 'erc20_transfer', standard: 'ERC-20', token: address, tokenSymbol: token, from, to, amount: amountInfo(dataWord(log.data, 0)) };
  }
  if (t0 === TOPICS.APPROVAL) {
    if (topics.length >= 4) {
      const id = topics[3] && /^0x[0-9a-f]{64}$/.test(topics[3]) ? BigInt(topics[3]).toString() : null;
      return { kind: 'erc721_approval', standard: 'ERC-721', token: address, tokenSymbol: token, owner: topicAddr(topics[1]), approved: topicAddr(topics[2]), tokenId: id };
    }
    const amount = amountInfo(dataWord(log.data, 0));
    return { kind: 'erc20_approval', standard: 'ERC-20', token: address, tokenSymbol: token, owner: topicAddr(topics[1]), spender: topicAddr(topics[2]), amount, unlimited: !!(amount && amount.unlimited) };
  }
  if (t0 === TOPICS.APPROVAL_FOR_ALL) {
    const v = dataWord(log.data, 0);
    const approved = v === null ? null : v !== 0n;
    return { kind: 'approval_for_all', standard: 'ERC-721/ERC-1155', token: address, tokenSymbol: token, owner: topicAddr(topics[1]), operator: topicAddr(topics[2]), approved };
  }
  if (t0 === TOPICS.WETH_DEPOSIT) {
    return { kind: 'wrapped_native_deposit', standard: 'WBONE/WETH', token: address, tokenSymbol: token, account: topicAddr(topics[1]), amount: amountInfo(dataWord(log.data, 0)) };
  }
  if (t0 === TOPICS.WETH_WITHDRAWAL) {
    return { kind: 'wrapped_native_withdrawal', standard: 'WBONE/WETH', token: address, tokenSymbol: token, account: topicAddr(topics[1]), amount: amountInfo(dataWord(log.data, 0)) };
  }
  if (t0 === TOPICS.TRANSFER_SINGLE && topics.length >= 4) {
    const id = dataWord(log.data, 0); const n = dataWord(log.data, 1);
    return { kind: 'erc1155_transfer', standard: 'ERC-1155', token: address, operator: topicAddr(topics[1]), from: topicAddr(topics[2]), to: topicAddr(topics[3]), tokenId: id === null ? null : id.toString(), amount: n === null ? null : n.toString() };
  }
  return { kind: 'other', address, topic0: /^0x[0-9a-f]{64}$/.test(t0) ? t0 : null, topicCount: topics.length };
}

// ---------------------------------------------------------------- call trace walker

const CALL_TYPES = new Set(['CALL', 'DELEGATECALL', 'STATICCALL', 'CALLCODE', 'CREATE', 'CREATE2', 'SELFDESTRUCT', 'SUICIDE']);

/**
 * Walk a callTracer tree iteratively (explicit stack: no JS recursion => no stack overflow).
 * Bounded by maxDepth and maxNodes. Logs inside reverted frames are ignored.
 */
function walkCallTrace(root, opts = {}) {
  const maxDepth = opts.maxDepth ?? LIMITS.maxTraceDepth;
  const maxNodes = opts.maxNodes ?? LIMITS.maxTraceNodes;
  const out = {
    valid: false,
    topLevel: null,
    calls: [],
    callCounts: {},
    logs: [],
    nativeTransfers: [],
    internalCallCount: 0,
    maxDepthSeen: 0,
    truncated: false,
    threats: [],
    internalCalls: [], // every visited non-reverted internal call with input (for calldata-based risk checks)
    revertedInternalCalls: 0,
    createdContracts: [],
    selfdestructs: [],
    revertedFrames: 0,
  };
  if (!root || typeof root !== 'object' || Array.isArray(root)) return out;
  out.valid = true;
  const threatSeen = new Set();
  const noteThreat = (addr, where) => {
    if (!addr) return;
    const t = KNOWN_THREATS[addr];
    if (!t) return;
    const key = addr + ':' + where;
    if (threatSeen.has(key)) return;
    threatSeen.add(key);
    out.threats.push({ address: addr, label: t.label, role: t.role, where });
  };

  const stack = [{ node: root, depth: 0, parentReverted: false, parentStatic: false, index: 0 }];
  let nodes = 0;
  while (stack.length) {
    const { node, depth, parentReverted, parentStatic } = stack.pop();
    if (!node || typeof node !== 'object') continue;
    nodes++;
    if (nodes > maxNodes) { out.truncated = true; break; }
    if (depth > out.maxDepthSeen) out.maxDepthSeen = depth;
    const type = typeof node.type === 'string' && CALL_TYPES.has(node.type.toUpperCase()) ? node.type.toUpperCase() : 'UNKNOWN';
    const from = isAddr(node.from) ? lower(node.from) : null;
    const to = isAddr(node.to) ? lower(node.to) : null;
    const value = hexToBigInt(node.value) ?? 0n;
    const reverted = parentReverted || typeof node.error === 'string';
    const underStaticCall = parentStatic; // audit Low-2: descendants of a STATICCALL frame
    if (typeof node.error === 'string') out.revertedFrames++;
    out.callCounts[type] = (out.callCounts[type] || 0) + 1;

    const decoded = type === 'CREATE' || type === 'CREATE2' ? null : decodeCalldata(typeof node.input === 'string' ? node.input : '0x');
    if (depth === 0) {
      out.topLevel = {
        type, from, to,
        valueWei: value.toString(),
        gasUsed: hexToBigInt(node.gasUsed)?.toString() ?? null,
        error: typeof node.error === 'string' ? sanitizeText(node.error) : null,
        revertReason: typeof node.revertReason === 'string' ? sanitizeText(node.revertReason) : null,
        output: typeof node.output === 'string' && isHex(node.output) ? node.output : null,
      };
      noteThreat(to, 'top_level_to');
      noteThreat(from, 'top_level_from');
    } else {
      out.internalCallCount++;
      if (out.calls.length < LIMITS.maxInternalCallsListed) {
        out.calls.push({
          depth, type, from, to,
          selector: decoded ? decoded.selector : null,
          function: decoded && decoded.known ? decoded.name : null,
          valueWei: value.toString(),
          error: typeof node.error === 'string' ? sanitizeText(node.error) : null,
          reverted,
        });
      }
      if (reverted) out.revertedInternalCalls++;
      else if (type !== 'CREATE' && type !== 'CREATE2' && typeof node.input === 'string' && node.input.length >= 10) {
        out.internalCalls.push({ depth, type, from, to, input: node.input, underStaticCall });
      }
      noteThreat(to, 'internal_' + type.toLowerCase() + '_to');
      noteThreat(from, 'internal_' + type.toLowerCase() + '_from');
    }
    if ((type === 'CREATE' || type === 'CREATE2') && to) out.createdContracts.push(to);
    if (type === 'SELFDESTRUCT' || type === 'SUICIDE') out.selfdestructs.push({ contract: from, beneficiary: to, valueWei: value.toString() });

    if (!reverted && value > 0n && (type === 'CALL' || type === 'CREATE' || type === 'CREATE2' || type === 'SELFDESTRUCT' || type === 'SUICIDE' || type === 'CALLCODE')) {
      if (out.nativeTransfers.length < LIMITS.maxInternalCallsListed) {
        out.nativeTransfers.push({ depth, type, from, to, valueWei: value.toString(), valueBone: formatUnits(value, 18) });
      }
    }

    if (!reverted && Array.isArray(node.logs)) {
      for (const lg of node.logs) {
        if (out.logs.length >= LIMITS.maxLogs) { out.truncated = true; break; }
        const d = decodeLog(lg);
        if (d) { d.depth = depth; out.logs.push(d); }
      }
    }

    if (Array.isArray(node.calls) && node.calls.length) {
      if (depth + 1 > maxDepth) { out.truncated = true; continue; }
      for (let i = node.calls.length - 1; i >= 0; i--) {
        stack.push({ node: node.calls[i], depth: depth + 1, parentReverted: reverted, parentStatic: parentStatic || type === 'STATICCALL' });
      }
    }
  }
  return out;
}

// ---------------------------------------------------------------- prestate diff

/**
 * Parse prestateTracer diffMode output into native BONE balance deltas.
 * diffMode semantics (geth): an account present in "pre" but absent in "post" was deleted;
 * a field absent in "post" for an account still present is unchanged.
 */
function parsePrestateDiff(diff, roles = {}) {
  const res = { valid: false, deltas: [], touchedAccounts: 0, storageChanges: 0, nonceChanges: [] };
  if (!diff || typeof diff !== 'object' || Array.isArray(diff)) return res;
  const pre = diff.pre && typeof diff.pre === 'object' ? diff.pre : null;
  const post = diff.post && typeof diff.post === 'object' ? diff.post : null;
  if (!pre && !post) return res;
  res.valid = true;
  const P = pre || {};
  const Q = post || {};
  const accounts = new Set([...Object.keys(P), ...Object.keys(Q)].map(lower).filter(isAddr));
  res.touchedAccounts = accounts.size;
  const from = roles.from ? lower(roles.from) : null;
  const to = roles.to ? lower(roles.to) : null;
  const deltas = [];
  for (const acct of accounts) {
    const a = P[acct] && typeof P[acct] === 'object' ? P[acct] : {};
    const hasPost = Object.prototype.hasOwnProperty.call(Q, acct);
    const b = hasPost && Q[acct] && typeof Q[acct] === 'object' ? Q[acct] : {};
    const preBal = hexToBigInt(a.balance) ?? 0n;
    let postBal;
    if (!hasPost) postBal = 0n; // deleted
    else if (b.balance !== undefined) postBal = hexToBigInt(b.balance) ?? preBal;
    else postBal = preBal;
    if (b.storage && typeof b.storage === 'object') res.storageChanges += Object.keys(b.storage).length;
    if (a.storage && typeof a.storage === 'object' && !b.storage) res.storageChanges += 0;
    if (b.nonce !== undefined && a.nonce !== b.nonce) res.nonceChanges.push({ address: acct, from: a.nonce ?? 0, to: b.nonce });
    const delta = postBal - preBal;
    if (delta === 0n) continue;
    const role = acct === from ? 'from' : acct === to ? 'to' : KNOWN_THREATS[acct] ? 'known_threat' : 'other';
    deltas.push({ address: acct, role, beforeWei: preBal.toString(), afterWei: postBal.toString(), deltaWei: delta.toString(), deltaBone: formatUnits(delta, 18), deleted: !hasPost });
  }
  const order = { from: 0, to: 1, known_threat: 2, other: 3 };
  deltas.sort((x, y) => order[x.role] - order[y.role] || (BigInt(x.deltaWei) < 0n ? -1 : 1) - (BigInt(y.deltaWei) < 0n ? -1 : 1));
  res.totalChanged = deltas.length;
  res.deltas = deltas.slice(0, LIMITS.maxDeltasListed);
  return res;
}

module.exports = {
  MAX_UINT256, UNLIMITED_THRESHOLD, MAX_UINT160, PERMIT2_UNLIMITED_THRESHOLD, MAX_UINT48, SELECTORS, TOPICS, PANIC_CODES,
  isHex, isAddr, lower, hexToBigInt, sanitizeText, formatUnits, amountInfo,
  decodeCalldata, expandMulticall, expandMulticallWithMeta, permit2AmountInfo, deadlineInfo, MAX_UINT48, decodeRevertData, decodeLog, walkCallTrace, parsePrestateDiff,
};
