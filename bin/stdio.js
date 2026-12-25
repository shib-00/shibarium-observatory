#!/usr/bin/env node
'use strict';

/**
 * SHIBARIUM OBSERVATORY MCP server — stdio transport.
 * Newline-delimited JSON-RPC 2.0 on stdin/stdout. stdout carries ONLY JSON-RPC messages;
 * all diagnostics go to stderr.
 *
 * Usage (Claude Desktop / Cursor / Windsurf / Cline):
 *   { "command": "node", "args": ["/absolute/path/to/mcp-server/bin/stdio.js"] }
 */

const readline = require('readline');
const path = require('path');
const { loadConfig } = require(path.join(__dirname, '..', 'src', 'config'));
const { ObservatoryService } = require(path.join(__dirname, '..', 'src', 'service'));
const { McpCore } = require(path.join(__dirname, '..', 'src', 'mcp_core'));

const MAX_LINE_BYTES = 1024 * 1024;
const MAX_STDIO_CONCURRENCY = 8;
const MAX_STDIO_QUEUE = 233;

/** Config error text only: first line, filesystem paths and stack frames removed. */
function safeConfigMessage(err) {
  const m = err && typeof err.message === 'string' ? err.message : 'invalid configuration';
  return m.split(/\r?\n/)[0].replace(/(?:[A-Za-z]:)?(?:\\|\/)[^\s'"]+/g, '[path]').slice(0, 240) || 'invalid configuration';
}

function main() {
  let cfg;
  try {
    cfg = loadConfig();
  } catch (err) {
    process.stderr.write('[observatory-mcp] configuration error: ' + err.message + '\n');
    process.exit(2);
  }
  let service;
  try {
    service = new ObservatoryService(cfg);
  } catch (err) {
    // v1.0.6 (red-team v1.0.5 Low-3): tx-simulator config (TXSIM_RPC_URLS) errors -> one clean line, no stack / local paths.
    process.stderr.write('[observatory-mcp] configuration error: ' + safeConfigMessage(err) + '\n');
    process.exit(2);
  }
  const core = new McpCore(service, { log: cfg.log });

  // Serialize writes; responses may complete out of order, which JSON-RPC allows (ids correlate).
  const write = (obj) => { if (obj !== null && obj !== undefined) process.stdout.write(JSON.stringify(obj) + '\n'); };

  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  const pending = new Set();
  // v1.0.3 (audit Low-8): bounded concurrency. At most MAX_STDIO_CONCURRENCY messages are processed at once;
  // further messages wait in a bounded FIFO queue and are refused with -32000 when the queue is full.
  const queue = [];
  let active = 0;
  let inputClosed = false;
  let onIdle = null;

  const start = (line) => {
    active++;
    const p = core.handleRaw(line)
      .then(write, () => write({ jsonrpc: '2.0', id: null, error: { code: -32603, message: 'Internal error' } }))
      .finally(() => {
        active--;
        pending.delete(p);
        pump();
      });
    pending.add(p);
  };
  const pump = () => {
    while (active < MAX_STDIO_CONCURRENCY && queue.length) start(queue.shift());
    if (inputClosed && active === 0 && queue.length === 0 && onIdle) { const f = onIdle; onIdle = null; f(); }
  };

  rl.on('line', (line) => {
    if (!line.trim()) return;
    if (Buffer.byteLength(line, 'utf8') > MAX_LINE_BYTES) {
      write({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request: message too large' } });
      return;
    }
    if (active < MAX_STDIO_CONCURRENCY) { start(line); return; }
    if (queue.length >= MAX_STDIO_QUEUE) {
      let id = null;
      try { const m = JSON.parse(line); if (m && !Array.isArray(m) && (typeof m.id === 'string' || typeof m.id === 'number')) id = m.id; } catch { /* keep null */ }
      write({ jsonrpc: '2.0', id, error: { code: -32000, message: 'Server busy: too many queued requests' } });
      return;
    }
    queue.push(line);
  });

  rl.on('close', async () => {
    inputClosed = true;
    if (active > 0 || queue.length > 0) await new Promise((resolve) => { onIdle = resolve; pump(); });
    await service.telemetry.close();
    process.exit(0);
  });

  if (cfg.prewarm) {
    service.warmPopularTokens().then((s) => cfg.log('prewarm: ' + JSON.stringify(s.results))).catch(() => {});
  }
  cfg.log('stdio server ready (shibarium-observatory.mcp-server@1.0.6, upstream ' + cfg.upstreamBase + ')');
}

main();
