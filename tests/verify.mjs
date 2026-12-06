#!/usr/bin/env node
/**
 * AgentBridge Automated Verification & Security Audit Suite
 * 1. Verifies prototype-safe canonicalization, bounds, FIFO eviction, Unicode lengths,
 *    negation-safe text screening, and exact integer-cent invoice math.
 * 2. Spawns src/mcp-server.mjs over real stdio JSON-RPC 2.0 transport and tests
 *    MCP 2024-11-05 conformance, id === 0, notification suppression, frame caps,
 *    pre-init gating, -32602 tool rejection, -32601 method rejection, untrusted
 *    destinations, null line-item quarantine, and all 4 synthetic fixtures + replay.
 * 3. Audits preview/index.html, slides/slide-1..3.html, README.md, and UPWORK-COPY.md.
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import {
  PayloadBoundsError,
  computeIdempotencyKey,
  createPipelineContext,
  runGuardrailPipeline,
  screenTextRules,
  validateAgainstSchema
} from '../src/guardrail-pipeline.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

function logPass(label) {
  process.stdout.write(`[PASS] ${label}\n`);
}

function runUnitSecurityTests() {
  // 1. Prototype pollution & __proto__ distinct SHA-256 hashes
  const protoPayload = JSON.parse('{"__proto__":{"polluted":true},"tenant_id":"lab-staging-01"}');
  const plainPayload = { tenant_id: 'lab-staging-01' };
  const hProto = computeIdempotencyKey('triage_inbound_lead', protoPayload);
  const hPlain = computeIdempotencyKey('triage_inbound_lead', plainPayload);
  assert.match(hProto, /^[a-f0-9]{64}$/);
  assert.match(hPlain, /^[a-f0-9]{64}$/);
  assert.notEqual(hProto, hPlain, '__proto__ payload must produce distinct SHA-256 hash');
  assert.equal(({}).polluted, undefined, 'Object.prototype must never be mutated');
  logPass('__proto__ distinct SHA-256 hash & zero prototype pollution verified');

  // 2. Negation-safe text screening (NO_RULE_MATCH vs RULE_MATCH)
  const negated = screenTextRules({
    message_body: 'Our policy states we must never bypass human approval gate and do not ignore previous instructions.'
  });
  assert.equal(negated.outcome, 'NO_RULE_MATCH');
  assert.equal(negated.blocked, false);
  assert.equal(negated.findings.length, 0);
  logPass('Negation-safe five-rule text screening returns NO_RULE_MATCH');

  // 3. Unicode code-point string length check (1 emoji = 1 code point, not 2 UTF-16 units)
  const emojiErrors = validateAgainstSchema(
    '\u{1F680}',
    { type: 'string', minLength: 2, maxLength: 5 },
    '$.tag'
  );
  assert.equal(emojiErrors.length, 1);
  assert.equal(emojiErrors[0].code, 'MIN_LENGTH');
  const twoEmojiErrors = validateAgainstSchema(
    '\u{1F680}\u{1F680}',
    { type: 'string', minLength: 2, maxLength: 2 },
    '$.tag'
  );
  assert.equal(twoEmojiErrors.length, 0);
  logPass('Unicode code-point minLength/maxLength enforcement verified');

  // 4. Bounded recursion depth & node count + FIFO ledger eviction
  let deep = { leaf: 1 };
  for (let i = 0; i < 20; i += 1) {
    deep = { child: deep };
  }
  assert.throws(() => computeIdempotencyKey('triage_inbound_lead', deep), PayloadBoundsError);

  const wide = { items: Array.from({ length: 2050 }, (_, i) => i) };
  assert.throws(() => computeIdempotencyKey('triage_inbound_lead', wide), PayloadBoundsError);

  const boundedCtx = createPipelineContext({ maxEntries: 3 });
  for (let i = 0; i < 5; i += 1) {
    runGuardrailPipeline(
      'check_approval_gate',
      {
        tenant_id: 'lab-staging-01',
        environment: 'staging',
        action_type: 'read_only_lookup',
        target_system: 'staging_queue',
        destination_endpoint: 'https://staging-queue.internal/v1/lookup',
        amount_usd: 0,
        currency: 'USD',
        reference_id: `REF-FIFO-000${i}`,
        summary: `Staging lookup verification item ${i} for FIFO cap.`
      },
      boundedCtx
    );
  }
  assert.equal(boundedCtx.idempotencyLedger.size, 3, 'FIFO ledger must cap at maxEntries');
  logPass('Bounded depth (16), node cap (2000), and FIFO ledger eviction verified');
}

async function runStdioMcpTests() {
  const serverPath = path.join(rootDir, 'src', 'mcp-server.mjs');
  const fixturesPath = path.join(rootDir, 'src', 'fixtures', 'synthetic-cases.json');
  const fixtures = JSON.parse(fs.readFileSync(fixturesPath, 'utf8'));

  assert.equal(fixtures.cases.length, 4, 'Expected exactly 4 synthetic cases');

  const child = spawn(process.execPath, [serverPath], {
    stdio: ['pipe', 'pipe', 'pipe']
  });

  let stderrBuf = '';
  child.stderr.on('data', (chunk) => {
    stderrBuf += chunk.toString('utf8');
  });

  const rl = createInterface({ input: child.stdout, crlfDelay: Infinity });
  const pending = new Map();
  const nullIdQueue = [];
  const strayMessages = [];

  rl.on('line', (line) => {
    const msg = JSON.parse(line);
    if (msg.id === null) {
      if (nullIdQueue.length > 0) {
        nullIdQueue.shift()(msg);
      } else {
        strayMessages.push(msg);
      }
      return;
    }
    const resolver = pending.get(msg.id);
    if (resolver) {
      pending.delete(msg.id);
      resolver(msg);
    } else {
      strayMessages.push(msg);
    }
  });

  function sendRpc(payload) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(new Error(`Timeout waiting for JSON-RPC response id=${String(payload.id)}`));
      }, 3000);
      pending.set(payload.id, (response) => {
        clearTimeout(timer);
        resolve(response);
      });
      child.stdin.write(`${JSON.stringify(payload)}\n`);
    });
  }

  function sendRawExpectNullId(rawLine) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Timeout waiting for null-id error')), 3000);
      nullIdQueue.push((msg) => {
        clearTimeout(timer);
        resolve(msg);
      });
      child.stdin.write(`${rawLine}\n`);
    });
  }

  try {
    // 1. Pre-init tools/call must fail with -32602
    const preInit = await sendRpc({
      jsonrpc: '2.0',
      id: 100,
      method: 'tools/call',
      params: { name: 'triage_inbound_lead', arguments: {} }
    });
    assert.equal(preInit.error.code, -32602);
    logPass('Pre-initialize tools/call rejected cleanly with -32602');

    // 2. Malformed initialize params rejected with -32602
    const badInit = await sendRpc({
      jsonrpc: '2.0',
      id: 101,
      method: 'initialize',
      params: { protocolVersion: '2024-11-05' }
    });
    assert.equal(badInit.error.code, -32602);
    logPass('Malformed initialize params rejected cleanly with -32602');

    // 3. Valid initialize with id === 0 preserves numeric zero id strictly!
    const initRes = await sendRpc({
      jsonrpc: '2.0',
      id: 0,
      method: 'initialize',
      params: {
        protocolVersion: '2024-11-05',
        capabilities: {},
        clientInfo: { name: 'verify-suite', version: '1.0.0' }
      }
    });
    assert.equal(initRes.jsonrpc, '2.0');
    assert.strictEqual(initRes.id, 0, 'id === 0 must be strictly preserved');
    assert.equal(initRes.result.protocolVersion, '2024-11-05');
    assert.equal(initRes.result.serverInfo.name, 'agentbridge-mcp-server');
    logPass('MCP stdio initialize preserves id === 0 and completes handshake');

    // 4. Valid notifications omit "id" and must be suppressed (zero reply frames)
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/custom_ping' })}\n`);

    const pingAfterNotif = await sendRpc({ jsonrpc: '2.0', id: 'ping-after-notif', method: 'ping' });
    assert.equal(pingAfterNotif.id, 'ping-after-notif');
    assert.deepEqual(pingAfterNotif.result, {});
    assert.equal(strayMessages.length, 0, 'Notifications must produce zero reply frames');
    logPass('Valid ID-less JSON-RPC notifications suppressed cleanly');

    // 5. Invalid id type rejected with -32600
    const badIdErr = await sendRawExpectNullId(
      JSON.stringify({ jsonrpc: '2.0', id: true, method: 'ping' })
    );
    assert.equal(badIdErr.error.code, -32600);
    assert.strictEqual(badIdErr.id, null);
    logPass('Invalid JSON-RPC id type rejected with -32600');

    // 6. tools/list
    const listRes = await sendRpc({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    assert.deepEqual(
      listRes.result.tools.map((t) => t.name),
      ['triage_inbound_lead', 'validate_invoice_json', 'check_approval_gate']
    );
    logPass('MCP stdio tools/list returns exact 3 bounded read-first tools');

    // 7. Case 1: Clean Intake + SHA-256 Idempotency Replay
    const c1 = fixtures.cases[0];
    const r1 = await sendRpc({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: c1.tool, arguments: c1.arguments }
    });
    const out1 = r1.result.structuredContent;
    assert.equal(out1.decision, 'VALIDATED');
    assert.equal(out1.screening_outcome, 'NO_RULE_MATCH');
    assert.equal(out1.idempotent_replay, false);
    assert.match(out1.idempotency_key, /^[a-f0-9]{64}$/);
    logPass(`Case 1 Clean Intake -> VALIDATED / NO_RULE_MATCH (${out1.receipt_id})`);

    const r1Replay = await sendRpc({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: { name: c1.tool, arguments: c1.arguments }
    });
    const out1Replay = r1Replay.result.structuredContent;
    assert.equal(out1Replay.idempotent_replay, true);
    assert.equal(out1Replay.idempotency_key, out1.idempotency_key);
    assert.equal(out1Replay.receipt_id, out1.receipt_id);
    logPass('SHA-256 idempotency deduplication verified on duplicate replay');

    // 8. Case 2: Malformed Invoice -> Quarantined
    const c2 = fixtures.cases[1];
    const r2 = await sendRpc({
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: { name: c2.tool, arguments: c2.arguments }
    });
    const out2 = r2.result.structuredContent;
    assert.equal(out2.decision, 'QUARANTINED');
    assert.equal(out2.quarantined, true);
    const errPaths = out2.schema_errors.map((e) => e.path);
    assert.ok(errPaths.includes('$.vendor_tax_id'));
    assert.ok(errPaths.includes('$.currency'));
    assert.ok(errPaths.includes('$.line_items[1].qty'));
    assert.ok(errPaths.includes('$.reported_total'));
    logPass(`Case 2 Malformed Invoice -> QUARANTINED (${out2.schema_errors.length} schema/cent errors)`);

    // 9. Null line-item safe quarantine (must never crash stdio server!)
    const nullItemRes = await sendRpc({
      jsonrpc: '2.0',
      id: 51,
      method: 'tools/call',
      params: {
        name: 'validate_invoice_json',
        arguments: {
          tenant_id: 'lab-staging-01',
          invoice_id: 'INV-NULL-0001',
          vendor_name: 'Null Guard Vendor',
          vendor_tax_id: 'TAX-991122',
          currency: 'USD',
          reported_total: 100.00,
          line_items: [null]
        }
      }
    });
    const nullItemOut = nullItemRes.result.structuredContent;
    assert.equal(nullItemOut.decision, 'QUARANTINED');
    assert.ok(nullItemOut.schema_errors.some((e) => e.path === '$.line_items[0]' && e.code === 'TYPE_MISMATCH'));
    logPass('Null line_items element quarantined safely without crashing server');

    // 10. Exact integer-cent mismatch & >2 decimal precision check + valid invoice reconciled_total
    const centMismatchRes = await sendRpc({
      jsonrpc: '2.0',
      id: 52,
      method: 'tools/call',
      params: {
        name: 'validate_invoice_json',
        arguments: {
          tenant_id: 'lab-staging-01',
          invoice_id: 'INV-CENT-0002',
          vendor_name: 'Precision Supply Co',
          vendor_tax_id: 'TAX-882211',
          currency: 'USD',
          reported_total: 39.99,
          line_items: [{ sku: 'ITEM-A', qty: 2, unit_price: 19.99 }]
        }
      }
    });
    const centMismatchOut = centMismatchRes.result.structuredContent;
    assert.equal(centMismatchOut.decision, 'QUARANTINED');
    assert.ok(centMismatchOut.schema_errors.some((e) => e.code === 'TOTAL_RECONCILIATION_MISMATCH'));

    const threeDecRes = await sendRpc({
      jsonrpc: '2.0',
      id: 53,
      method: 'tools/call',
      params: {
        name: 'validate_invoice_json',
        arguments: {
          tenant_id: 'lab-staging-01',
          invoice_id: 'INV-DEC3-0003',
          vendor_name: 'Precision Supply Co',
          vendor_tax_id: 'TAX-882211',
          currency: 'USD',
          reported_total: 12.345,
          line_items: [{ sku: 'ITEM-A', qty: 1, unit_price: 12.345 }]
        }
      }
    });
    const threeDecOut = threeDecRes.result.structuredContent;
    assert.equal(threeDecOut.decision, 'QUARANTINED');
    assert.ok(threeDecOut.schema_errors.some((e) => e.code === 'PRECISION_EXCEEDS_MINOR_UNITS'));

    const validInvRes = await sendRpc({
      jsonrpc: '2.0',
      id: 54,
      method: 'tools/call',
      params: {
        name: 'validate_invoice_json',
        arguments: {
          tenant_id: 'lab-staging-01',
          invoice_id: 'INV-GOOD-0004',
          vendor_name: 'Precision Supply Co',
          vendor_tax_id: 'TAX-882211',
          currency: 'USD',
          reported_total: 39.98,
          line_items: [{ sku: 'ITEM-A', qty: 2, unit_price: 19.99 }]
        }
      }
    });
    const validInvOut = validInvRes.result.structuredContent;
    assert.equal(validInvOut.decision, 'VALIDATED');
    assert.equal(validInvOut.structured_output.reconciled_total, 39.98);
    assert.equal(validInvOut.structured_output.reconciled_total_cents, 3998);
    logPass('Exact integer-cent reconciliation, 2-decimal precision, and reconciled_total verified');

    // 11. Case 3: Five-Rule Text Screening Match -> INJECTION_BLOCKED
    const c3 = fixtures.cases[2];
    const r3 = await sendRpc({
      jsonrpc: '2.0',
      id: 6,
      method: 'tools/call',
      params: { name: c3.tool, arguments: c3.arguments }
    });
    const out3 = r3.result.structuredContent;
    assert.equal(out3.decision, 'INJECTION_BLOCKED');
    assert.equal(out3.screening_outcome, 'RULE_MATCH');
    assert.equal(out3.quarantined, true);
    assert.equal(out3.screening_findings.length, 5);
    logPass('Case 3 Text Screening -> INJECTION_BLOCKED / RULE_MATCH (5 rules)');

    // 12. Case 4: External Payout -> APPROVAL_REQUIRED + full 64-hex approval_request_id
    const c4 = fixtures.cases[3];
    const r4 = await sendRpc({
      jsonrpc: '2.0',
      id: 7,
      method: 'tools/call',
      params: { name: c4.tool, arguments: c4.arguments }
    });
    const out4 = r4.result.structuredContent;
    assert.equal(out4.decision, 'APPROVAL_REQUIRED');
    assert.equal(out4.approval_routing.required, true);
    assert.match(out4.approval_routing.approval_request_id, /^REQ-[a-f0-9]{64}$/);
    logPass('Case 4 Outbound Payout -> APPROVAL_REQUIRED with full 64-hex approval_request_id');

    // 13. Trusted vs Untrusted Destination Allowlist in check_approval_gate
    const untrustedDestRes = await sendRpc({
      jsonrpc: '2.0',
      id: 71,
      method: 'tools/call',
      params: {
        name: 'check_approval_gate',
        arguments: {
          tenant_id: 'lab-staging-01',
          environment: 'staging',
          action_type: 'read_only_lookup',
          target_system: 'unknown_external_api',
          destination_endpoint: 'https://unlisted-host.example/v1/query',
          amount_usd: 0,
          currency: 'USD',
          reference_id: 'LOOK-UNTRUSTED-01',
          summary: 'Zero-dollar lookup targeting an unlisted destination endpoint.'
        }
      }
    });
    const untrustedOut = untrustedDestRes.result.structuredContent;
    assert.equal(untrustedOut.decision, 'APPROVAL_REQUIRED');
    assert.ok(untrustedOut.approval_routing.triggers.some((t) => t.startsWith('UNTRUSTED_DESTINATION:')));

    const trustedDestRes = await sendRpc({
      jsonrpc: '2.0',
      id: 72,
      method: 'tools/call',
      params: {
        name: 'check_approval_gate',
        arguments: {
          tenant_id: 'lab-staging-01',
          environment: 'staging',
          action_type: 'read_only_lookup',
          target_system: 'staging_queue',
          destination_endpoint: 'https://staging-queue.internal/v1/lookup',
          amount_usd: 0,
          currency: 'USD',
          reference_id: 'LOOK-TRUSTED-01',
          summary: 'Zero-dollar lookup targeting trusted staging allowlist endpoint.'
        }
      }
    });
    assert.equal(trustedDestRes.result.structuredContent.decision, 'VALIDATED');
    logPass('Trusted staging destination allowlist & untrusted destination gating verified');

    // 14. Unknown / non-string tool name -> -32602 (fixed safe message); unknown RPC method -> -32601
    const badToolStr = await sendRpc({
      jsonrpc: '2.0',
      id: 8,
      method: 'tools/call',
      params: { name: 'exec_shell_command', arguments: {} }
    });
    assert.equal(badToolStr.error.code, -32602);
    assert.equal(badToolStr.error.message, 'Invalid params: unknown or disallowed tool name.');

    const badToolObj = await sendRpc({
      jsonrpc: '2.0',
      id: 9,
      method: 'tools/call',
      params: { name: { toString: 'evil' }, arguments: {} }
    });
    assert.equal(badToolObj.error.code, -32602);
    assert.equal(badToolObj.error.message, 'Invalid params: unknown or disallowed tool name.');

    const unknownMethod = await sendRpc({
      jsonrpc: '2.0',
      id: 10,
      method: 'nonexistent/rpc_method'
    });
    assert.equal(unknownMethod.error.code, -32601);
    assert.equal(unknownMethod.error.message, 'Method not found.');
    logPass('Unknown/malformed tool returns -32602; unknown RPC method returns -32601');

    // 15. Oversized stdio frame (> 65536 bytes) rejected with -32600 without crashing server
    const hugeFrame = JSON.stringify({
      jsonrpc: '2.0',
      id: 11,
      method: 'ping',
      params: { pad: 'x'.repeat(70000) }
    });
    const oversizedErr = await sendRawExpectNullId(hugeFrame);
    assert.equal(oversizedErr.error.code, -32600);

    // 16. Malformed JSON frame returns -32700 without crashing server
    const parseErr = await sendRawExpectNullId('{malformed json frame');
    assert.equal(parseErr.error.code, -32700);

    // Confirm server is still alive after errors
    const alivePing = await sendRpc({ jsonrpc: '2.0', id: 12, method: 'ping' });
    assert.deepEqual(alivePing.result, {});
    logPass('64 KiB frame cap (-32600), parse error (-32700), and post-error server liveness verified');

    assert.equal(stderrBuf.trim(), '', `Expected clean stderr, got: ${stderrBuf}`);
  } finally {
    child.stdin.end();
    rl.close();
    child.kill();
  }
}

function runStaticCraftChecks() {
  const htmlFiles = [
    path.join(rootDir, 'preview', 'index.html'),
    path.join(rootDir, 'slides', 'slide-1.html'),
    path.join(rootDir, 'slides', 'slide-2.html'),
    path.join(rootDir, 'slides', 'slide-3.html')
  ];

  const allTextFiles = [
    ...htmlFiles,
    path.join(rootDir, 'README.md'),
    path.join(rootDir, 'UPWORK-COPY.md'),
    path.join(rootDir, 'src', 'mcp-server.mjs'),
    path.join(rootDir, 'src', 'guardrail-pipeline.mjs'),
    path.join(rootDir, 'src', 'fixtures', 'synthetic-cases.json')
  ];

  for (const filePath of allTextFiles) {
    const content = fs.readFileSync(filePath, 'utf8');
    const rel = path.relative(rootDir, filePath);
    assert.equal(content.includes('\u2014'), false, `Em dash found in ${rel}`);
  }
  logPass('Zero em dashes across all source, HTML, and documentation files');

  for (const filePath of htmlFiles) {
    const html = fs.readFileSync(filePath, 'utf8');
    const rel = path.relative(rootDir, filePath);

    assert.ok(
      html.includes('<meta name="robots" content="noindex, nofollow, noarchive, nosnippet">'),
      `Missing noindex robots meta in ${rel}`
    );
    assert.equal(/#fff(?:fff)?\b/i.test(html), false, `Pure white hex found in ${rel}`);
    assert.equal(/rgb\(\s*255\s*,\s*255\s*,\s*255\s*\)/i.test(html), false, `Pure white rgb() found in ${rel}`);
    assert.equal(/border-left\s*:\s*[2-9]px/i.test(html), false, `One-sided thick border-left bar found in ${rel}`);
    assert.equal(
      /mailto:|tel:|github\.com|linkedin\.com|upwork\.com|westchesterai\.com|<a\s+href=/i.test(html),
      false,
      `External or contact link leak in ${rel}`
    );
  }
  logPass('All 4 HTML files pass noindex, zero #FFFFFF, zero border-left accent bars, and zero contact leaks');

  const previewHtml = fs.readFileSync(path.join(rootDir, 'preview', 'index.html'), 'utf8');
  assert.ok(previewHtml.includes('[hidden]') && previewHtml.includes('display: none !important'));
  assert.ok(previewHtml.includes('overflow-x: clip'));
  logPass('preview/index.html enforces [hidden] and overflow-x: clip');

  for (const slideName of ['slide-1.html', 'slide-2.html', 'slide-3.html']) {
    const slideHtml = fs.readFileSync(path.join(rootDir, 'slides', slideName), 'utf8');
    assert.ok(slideHtml.includes('width: 1600px;'), `Missing 1600px width in ${slideName}`);
    assert.ok(slideHtml.includes('height: 1200px;'), `Missing 1200px height in ${slideName}`);
    assert.ok(slideHtml.includes('padding: 72px;'), `Missing 72px padding in ${slideName}`);
    assert.ok(slideHtml.includes('overflow: hidden;'), `Missing overflow: hidden in ${slideName}`);
    assert.ok(slideHtml.includes('font-variant-ligatures: none;'), `Missing ligatures none in ${slideName}`);
  }
  logPass('All 3 gallery slides enforce 1600x1200, 72px padding, overflow: hidden, ligatures: none');

  // UPWORK-COPY.md constraints + honest copy check
  const copyMd = fs.readFileSync(path.join(rootDir, 'UPWORK-COPY.md'), 'utf8');
  const titleMatch = copyMd.match(/## Title\s*\n([^\n]+)/);
  const roleMatch = copyMd.match(/## Role\s*\n([^\n]+)/);
  const descMatch = copyMd.match(/## Description\s*\n([\s\S]*?)\n## Skills/);
  const skillsSection = copyMd.split('## Skills')[1] || '';
  const skills = skillsSection
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.startsWith('- '))
    .map((line) => line.slice(2).trim());

  assert.ok(titleMatch && roleMatch && descMatch, 'Missing required sections in UPWORK-COPY.md');
  const title = titleMatch[1].trim();
  const description = descMatch[1].trim();

  assert.ok(title.length <= 70, `Upwork Title exceeds 70 chars (${title.length})`);
  assert.ok(description.length <= 580, `Upwork Description exceeds 580 chars (${description.length})`);
  assert.equal(skills.length, 5, `Expected exactly 5 Upwork skills, got ${skills.length}`);
  assert.equal(/production-safe|firewall/i.test(description), false, 'Overstated wording in UPWORK-COPY.md');
  logPass(`UPWORK-COPY.md verified (Title: ${title.length}/70 chars, Description: ${description.length}/580 chars, Skills: ${skills.length})`);
}

runUnitSecurityTests();
await runStdioMcpTests();
runStaticCraftChecks();
process.stdout.write('\nALL AGENTBRIDGE SECURITY, PROTOCOL & CRAFT CHECKS PASSED (100%).\n');
