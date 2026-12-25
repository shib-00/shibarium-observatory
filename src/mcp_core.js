'use strict';

/**
 * MCP protocol core (JSON-RPC 2.0), zero dependencies.
 * Supports protocol versions 2025-06-18, 2025-03-26, 2024-11-05.
 *
 * Methods: initialize, notifications/initialized, ping, tools/list, tools/call,
 *          resources/list, resources/templates/list, resources/read.
 * Transport-independent: handleMessage(msg) -> response object | null (for notifications).
 */

const { MODULE_VERSION, SUPPORTED_PROTOCOL_VERSIONS, LATEST_PROTOCOL_VERSION, BRAND } = require('./config');
const { ToolInputError, summaryText } = require('./service');

const SERVER_INFO = Object.freeze({ name: 'shibarium-observatory-mcp', title: BRAND + ' MCP', version: MODULE_VERSION });

const INSTRUCTIONS = BRAND + ' MCP server (read-only). Use check_contract_safety, decode_shibarium_calldata, and simulate_shibarium_transaction before any transaction or approval on Shibarium or Base. '
  + 'Results are pre-flight triage and read-only simulation, NOT a formal security audit and NEVER a safety guarantee; always review evidence and reportHash.';

function rpcError(id, code, message, data) {
  const err = { code, message };
  if (data !== undefined) err.data = data;
  return { jsonrpc: '2.0', id: id === undefined ? null : id, error: err };
}
function rpcResult(id, result) { return { jsonrpc: '2.0', id, result }; }

function isValidId(id) { return typeof id === 'string' || (typeof id === 'number' && Number.isFinite(id)); }

class McpCore {
  constructor(service, { log = () => {} } = {}) {
    this.service = service;
    this.log = log;
    this.initialized = false;
    this.negotiatedVersion = null;
  }

  /** Parse a raw JSON string and handle it. Returns a response object/array or null. */
  async handleRaw(raw) {
    let msg;
    try {
      msg = JSON.parse(raw);
    } catch {
      return rpcError(null, -32700, 'Parse error');
    }
    return this.handleMessage(msg);
  }

  async handleMessage(msg) {
    const resp = await this._handleMessageInner(msg);
    // v1.0.2 (QA remaining Med-1) defense-in-depth: final redaction of the configured
    // OBSERVATORY_API_KEY from the whole JSON-RPC response (results and errors).
    const key = this.service && this.service.upstream ? this.service.upstream.apiKey : '';
    return key && resp ? this.service.upstream.redactDeep(resp) : resp;
  }

  async _handleMessageInner(msg) {
    if (Array.isArray(msg)) {
      // v1.0.1 (QA Med-1): JSON-RPC batches are rejected for ALL protocol versions, including
      // before initialize, so one HTTP POST can never fan out into many upstream calls.
      return rpcError(null, -32600, 'Invalid Request: JSON-RPC batch requests are not supported');
    }
    return this._handleOne(msg);
  }

  async _handleOne(msg) {
    if (!msg || typeof msg !== 'object' || Array.isArray(msg) || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
      const id = msg && typeof msg === 'object' && isValidId(msg.id) ? msg.id : null;
      return rpcError(id, -32600, 'Invalid Request');
    }
    const hasId = Object.prototype.hasOwnProperty.call(msg, 'id');
    const isNotification = !hasId;
    if (hasId && !isValidId(msg.id)) return rpcError(null, -32600, 'Invalid Request: id must be a string or number');
    const id = msg.id;
    const params = msg.params;

    if (isNotification) {
      if (msg.method === 'notifications/initialized') this.initialized = true;
      // Other notifications (cancelled, progress, roots/list_changed) are accepted and ignored.
      return null;
    }
    if (params !== undefined && (params === null || typeof params !== 'object' || Array.isArray(params))) {
      return rpcError(id, -32602, 'Invalid params: params must be an object');
    }

    try {
      switch (msg.method) {
        case 'initialize': return this._initialize(id, params || {});
        case 'ping': return rpcResult(id, {});
        case 'tools/list': return rpcResult(id, { tools: this.service.listTools() });
        case 'tools/call': return await this._toolsCall(id, params || {});
        case 'resources/list': return rpcResult(id, { resources: this.service.listResources() });
        case 'resources/templates/list': return rpcResult(id, { resourceTemplates: [] });
        case 'resources/read': return this._resourcesRead(id, params || {});
        default:
          return rpcError(id, -32601, 'Method not found: ' + msg.method.slice(0, 64).replace(/[^\w\/\-.]/g, '?'));
      }
    } catch (err) {
      this.log('internal error handling ' + msg.method);
      return rpcError(id, -32603, 'Internal error');
    }
  }

  _initialize(id, params) {
    const requested = typeof params.protocolVersion === 'string' ? params.protocolVersion : null;
    const version = requested && SUPPORTED_PROTOCOL_VERSIONS.includes(requested) ? requested : LATEST_PROTOCOL_VERSION;
    this.negotiatedVersion = version;
    return rpcResult(id, {
      protocolVersion: version,
      capabilities: {
        tools: { listChanged: false },
        resources: { subscribe: false, listChanged: false },
      },
      serverInfo: SERVER_INFO,
      instructions: INSTRUCTIONS,
    });
  }

  async _toolsCall(id, params) {
    if (typeof params.name !== 'string' || !params.name) return rpcError(id, -32602, 'Invalid params: name is required');
    const known = this.service.listTools().some((t) => t.name === params.name);
    if (!known) return rpcError(id, -32602, 'Unknown tool: ' + params.name.slice(0, 64).replace(/[^\w\-]/g, '?'));
    if (params.arguments !== undefined && (params.arguments === null || typeof params.arguments !== 'object' || Array.isArray(params.arguments))) {
      return rpcError(id, -32602, 'Invalid params: arguments must be an object');
    }
    let out;
    try {
      out = await this.service.callTool(params.name, params.arguments);
    } catch (err) {
      if (err instanceof ToolInputError) return rpcError(id, -32602, err.message);
      this.log('tool execution failure');
      out = { ok: false, error: { code: 'INTERNAL_ERROR', message: 'The request could not be completed.', retryable: true } };
    }
    const result = {
      content: [{ type: 'text', text: this.negotiatedVersion === '2024-11-05' ? JSON.stringify(out, null, 2) : ((['check_contract_safety', 'simulate_shibarium_transaction', 'decode_shibarium_calldata', 'decode_shibarium_transaction', 'get_observatory_usage_stats'].includes(params.name) || out.ok === false) ? summaryText(out) : JSON.stringify(out, null, 2)) }],
      isError: out.ok === false,
    };
    if (this.negotiatedVersion !== '2024-11-05') result.structuredContent = out;
    return rpcResult(id, result);
  }

  _resourcesRead(id, params) {
    if (typeof params.uri !== 'string' || !params.uri) return rpcError(id, -32602, 'Invalid params: uri is required');
    const r = this.service.readResource(params.uri);
    // v1.0.6 (red-team v1.0.5 Low-2): never reflect the caller-supplied URI (it may carry pasted secrets).
    if (!r) return rpcError(id, -32002, 'Resource not found');
    return rpcResult(id, { contents: [r] });
  }
}

module.exports = { McpCore, rpcError, rpcResult, SERVER_INFO };
