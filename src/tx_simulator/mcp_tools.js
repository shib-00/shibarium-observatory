'use strict';

/**
 * MCP tool descriptors for the tx-simulator module (pure data + a tiny dispatcher).
 * Designed so the SHIBARIUM OBSERVATORY MCP server can plug these in cleanly without coupling:
 * no transport, no server, no imports from mcp-server.
 */

const { MODULE_ID, MODULE_VERSION } = require('./config');
const { SimulatorError } = require('./simulator');

const ADDRESS_PATTERN = '^0x[a-fA-F0-9]{40}$';
const TXHASH_PATTERN = '^0x[a-fA-F0-9]{64}$';
const CALLDATA_PATTERN = '^0x([a-fA-F0-9]{2})*$';

const ANNOTATIONS = Object.freeze({ readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true });

const MCP_TOOLS = Object.freeze([
  Object.freeze({
    name: 'simulate_shibarium_transaction',
    title: 'Simulate a Shibarium transaction before signing',
    description: 'Read-only pre-signing simulation of a Shibarium (Chain ID 109) transaction via debug_traceCall. Returns success/revert with decoded reason, decoded function, approval analysis (ERC-20 approve, setApprovalForAll, EIP-2612/DAI permit, Permit2 approve/permit/batch/transferFrom with amount & deadline/expiration, nested multicall/aggregate/aggregate3), expected BONE & token balance deltas, known hijacked-address hits, verdict (BLOCK/CAUTION/NO_HIGH_RISK_SIGNALS, fail-closed CAUTION when inconclusive), verdictReasons, EN/JA summaries, and non-audit disclaimer. Never signs or sends anything.',
    inputSchema: Object.freeze({
      type: 'object',
      properties: Object.freeze({
        from: Object.freeze({ type: 'string', pattern: ADDRESS_PATTERN, description: 'Sender address (optional).' }),
        to: Object.freeze({ type: 'string', pattern: ADDRESS_PATTERN, description: 'Target contract or recipient address (required).' }),
        data: Object.freeze({ type: 'string', pattern: CALLDATA_PATTERN, description: 'Calldata hex (optional, max 32768 bytes). Never paste a private key, seed phrase or password here; a bare 32-byte value is rejected.' }),
        value: Object.freeze({ type: 'string', description: 'Native BONE value in wei, decimal or 0x-hex (optional, default 0).' }),
        gas: Object.freeze({ type: 'string', description: 'Gas limit, decimal or 0x-hex (optional).' }),
        blockTag: Object.freeze({ type: 'string', description: '"latest" (default) or a 0x-hex block number.' }),
      }),
      required: Object.freeze(['to']),
      additionalProperties: false,
    }),
    annotations: ANNOTATIONS,
  }),
  Object.freeze({
    name: 'decode_shibarium_calldata',
    title: 'Decode Shibarium transaction calldata & approvals (instant, offline)',
    description: 'Instant zero-RPC pre-flight calldata decoder for Shibarium transactions. Decodes ERC-20 approve (unlimited / exact / revoke=0), setApprovalForAll, EIP-2612 & DAI permit, Permit2 (approve, permit single/batch, permitTransferFrom, permitWitnessTransferFrom with amount & deadline/expiration), and nested multicall/aggregate/aggregate3. Returns to, spender, amount, deadline, verdict (BLOCK / CAUTION / NO_HIGH_RISK_SIGNALS; fail-closed CAUTION on unknown selectors), verdictReasons, and non-audit disclaimer. Strictly read-only.',
    inputSchema: Object.freeze({
      type: 'object',
      properties: Object.freeze({
        from: Object.freeze({ type: 'string', pattern: ADDRESS_PATTERN, description: 'Sender address (optional).' }),
        to: Object.freeze({ type: 'string', pattern: ADDRESS_PATTERN, description: 'Target contract or recipient address (required).' }),
        data: Object.freeze({ type: 'string', pattern: CALLDATA_PATTERN, description: 'Calldata hex (optional, max 32768 bytes). Never paste a private key, seed phrase or password here; a bare 32-byte value is rejected.' }),
        value: Object.freeze({ type: 'string', description: 'Native BONE value in wei, decimal or 0x-hex (optional, default 0).' }),
      }),
      required: Object.freeze(['to']),
      additionalProperties: false,
    }),
    annotations: ANNOTATIONS,
  }),
  Object.freeze({
    name: 'decode_shibarium_transaction',
    title: 'Decode a mined Shibarium transaction',
    description: 'Read-only decoding of a mined Shibarium (Chain ID 109) transaction by hash via debug_traceTransaction and the receipt: status, decoded function, revert reason, token transfers and approvals, internal calls, BONE balance changes including fees, verdict, risk flags, EN/JA summaries, and non-audit disclaimer. Results are cached.',
    inputSchema: Object.freeze({
      type: 'object',
      properties: Object.freeze({
        txHash: Object.freeze({ type: 'string', pattern: TXHASH_PATTERN, description: 'Transaction hash (0x + 64 hex).' }),
      }),
      required: Object.freeze(['txHash']),
      additionalProperties: false,
    }),
    annotations: ANNOTATIONS,
  }),
]);

function listTools() { return MCP_TOOLS.map((t) => JSON.parse(JSON.stringify(t))); }

/** Execute a tool by name. Returns an MCP-style result { content, structuredContent, isError }. */
async function callTool(service, name, args = {}) {
  const wrap = (obj, isError) => ({ content: [{ type: 'text', text: JSON.stringify(obj) }], structuredContent: obj, isError: !!isError });
  try {
    if (name === 'simulate_shibarium_transaction') return wrap(await service.simulateTransaction(args, { transport: 'mcp' }), false);
    if (name === 'decode_shibarium_calldata') return wrap(service.decodeCalldataTransaction(args, { transport: 'mcp' }), false);
    if (name === 'decode_shibarium_transaction') return wrap(await service.decodePastTransaction(args, { transport: 'mcp' }), false);
    return wrap({ error: { code: 'UNKNOWN_TOOL', message: 'unknown tool' }, module: MODULE_ID, version: MODULE_VERSION }, true);
  } catch (e) {
    if (e instanceof SimulatorError) return wrap({ error: { code: e.code, message: e.message } }, true);
    return wrap({ error: { code: 'INTERNAL_ERROR', message: 'internal error' } }, true);
  }
}

module.exports = { MCP_TOOLS, listTools, callTool };
