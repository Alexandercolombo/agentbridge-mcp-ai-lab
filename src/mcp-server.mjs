#!/usr/bin/env node
/**
 * AgentBridge MCP Server (JSON-RPC 2.0 over stdio)
 * Reference Engineering Specimen: 3 bounded, read-first / approval-routed tools
 * with strict MCP 2024-11-05 framing, zero shell execution, and zero eval.
 */

import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import {
  PayloadBoundsError,
  SCHEMAS,
  createPipelineContext,
  runGuardrailPipeline
} from './guardrail-pipeline.mjs';

export const SERVER_INFO = Object.freeze({
  name: 'agentbridge-mcp-server',
  version: '1.0.0'
});

export const PROTOCOL_VERSION = '2024-11-05';
export const MAX_STDIO_FRAME_BYTES = 65536;

export const MCP_TOOLS = Object.freeze([
  {
    name: 'triage_inbound_lead',
    description:
      'Screen an inbound B2B workflow inquiry against five text rules, enforce strict intake schema, and return a read-first staging routing receipt.',
    inputSchema: SCHEMAS.triage_inbound_lead,
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    }
  },
  {
    name: 'validate_invoice_json',
    description:
      'Validate extracted vendor invoice JSON against strict ISO 4217 currency rules, tax ID patterns, and exact integer-cent arithmetic; quarantine malformed rows.',
    inputSchema: SCHEMAS.validate_invoice_json,
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    }
  },
  {
    name: 'check_approval_gate',
    description:
      'Evaluate an outbound write, destination, environment, or spend request against trusted staging allowlists and the USD 2,500 threshold; issue a deterministic approval_request_id when gated.',
    inputSchema: SCHEMAS.check_approval_gate,
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    }
  }
]);

const ALLOWED_TOOL_NAMES = new Set(MCP_TOOLS.map((tool) => tool.name));

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isValidJsonRpcId(id) {
  return (
    id === null ||
    typeof id === 'string' ||
    (typeof id === 'number' && Number.isFinite(id))
  );
}

function jsonRpcResult(id, result) {
  return {
    jsonrpc: '2.0',
    id,
    result
  };
}

function jsonRpcError(id, code, message, data) {
  const err = { code, message };
  if (data !== undefined) {
    err.data = data;
  }
  return {
    jsonrpc: '2.0',
    id: id === undefined ? null : id,
    error: err
  };
}

function isValidInitializeParams(params) {
  if (!isPlainObject(params)) {
    return false;
  }
  if (typeof params.protocolVersion !== 'string' || params.protocolVersion.trim().length === 0) {
    return false;
  }
  if (!isPlainObject(params.capabilities)) {
    return false;
  }
  if (!isPlainObject(params.clientInfo)) {
    return false;
  }
  if (
    typeof params.clientInfo.name !== 'string' ||
    params.clientInfo.name.trim().length === 0 ||
    typeof params.clientInfo.version !== 'string' ||
    params.clientInfo.version.trim().length === 0
  ) {
    return false;
  }
  return true;
}

export function handleJsonRpcMessage(message, ctx = createPipelineContext()) {
  if (!isPlainObject(message)) {
    return jsonRpcError(null, -32600, 'Invalid Request: expected JSON-RPC 2.0 object.');
  }

  const hasId = Object.hasOwn(message, 'id');
  const id = hasId ? message.id : undefined;

  if (hasId && !isValidJsonRpcId(id)) {
    return jsonRpcError(null, -32600, 'Invalid Request: id must be a string, finite number, or null.');
  }

  if (message.jsonrpc !== '2.0' || typeof message.method !== 'string' || message.method.length === 0) {
    return jsonRpcError(hasId ? id : null, -32600, 'Invalid Request: jsonrpc must be "2.0" and method must be a non-empty string.');
  }

  const { method, params } = message;

  // Valid JSON-RPC 2.0 notifications omit "id" and must never receive a reply frame
  if (!hasId) {
    return null;
  }

  if (method === 'initialize') {
    if (!isValidInitializeParams(params)) {
      return jsonRpcError(
        id,
        -32602,
        'Invalid params: initialize requires protocolVersion, capabilities object, and clientInfo { name, version }.'
      );
    }
    ctx.initialized = true;
    return jsonRpcResult(id, {
      protocolVersion: PROTOCOL_VERSION,
      capabilities: {
        tools: {
          listChanged: false
        }
      },
      serverInfo: SERVER_INFO
    });
  }

  if (method === 'ping') {
    return jsonRpcResult(id, {});
  }

  if (method === 'tools/list') {
    return jsonRpcResult(id, {
      tools: MCP_TOOLS
    });
  }

  if (method === 'tools/call') {
    if (!ctx.initialized) {
      return jsonRpcError(
        id,
        -32602,
        'Invalid params: session must complete initialize before calling tools.'
      );
    }

    if (!isPlainObject(params)) {
      return jsonRpcError(id, -32602, 'Invalid params: expected object with name and arguments.');
    }

    const toolName = Object.hasOwn(params, 'name') ? params.name : undefined;
    if (typeof toolName !== 'string' || !ALLOWED_TOOL_NAMES.has(toolName)) {
      return jsonRpcError(id, -32602, 'Invalid params: unknown or disallowed tool name.');
    }

    const toolArgs = Object.hasOwn(params, 'arguments') ? params.arguments : undefined;
    if (!isPlainObject(toolArgs)) {
      return jsonRpcError(id, -32602, 'Invalid params: tool arguments must be a JSON object.');
    }

    try {
      const outcome = runGuardrailPipeline(toolName, toolArgs, ctx);
      return jsonRpcResult(id, {
        content: [
          {
            type: 'text',
            text: JSON.stringify(outcome, null, 2)
          }
        ],
        structuredContent: outcome,
        isError: false
      });
    } catch (err) {
      if (err instanceof PayloadBoundsError) {
        return jsonRpcError(id, -32602, `Invalid params: ${err.message}`);
      }
      return jsonRpcError(id, -32603, 'Internal error.');
    }
  }

  return jsonRpcError(id, -32601, 'Method not found.');
}

export function startStdioServer() {
  const ctx = createPipelineContext();
  const rl = createInterface({
    input: process.stdin,
    crlfDelay: Infinity
  });

  rl.on('line', (rawLine) => {
    const trimmed = rawLine.trim();
    if (!trimmed) {
      return;
    }

    if (Buffer.byteLength(rawLine, 'utf8') > MAX_STDIO_FRAME_BYTES) {
      const tooLarge = jsonRpcError(
        null,
        -32600,
        `Invalid Request: frame exceeds maximum ${MAX_STDIO_FRAME_BYTES} byte limit.`
      );
      process.stdout.write(`${JSON.stringify(tooLarge)}\n`);
      return;
    }

    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      const parseErr = jsonRpcError(null, -32700, 'Parse error: malformed JSON frame.');
      process.stdout.write(`${JSON.stringify(parseErr)}\n`);
      return;
    }

    try {
      const response = handleJsonRpcMessage(parsed, ctx);
      if (response !== null) {
        process.stdout.write(`${JSON.stringify(response)}\n`);
      }
    } catch {
      const fallbackId =
        isPlainObject(parsed) && Object.hasOwn(parsed, 'id') && isValidJsonRpcId(parsed.id)
          ? parsed.id
          : null;
      const internalErr = jsonRpcError(fallbackId, -32603, 'Internal error.');
      process.stdout.write(`${JSON.stringify(internalErr)}\n`);
    }
  });
}

const isMainModule =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMainModule) {
  startStdioServer();
}
