/**
 * AgentBridge Guardrail & Quarantine Pipeline (Reference Engineering Specimen)
 * Zero-dependency deterministic validation, five-rule text screening,
 * canonical SHA-256 idempotency ledger, quarantine store, and simulated approval routing.
 */

import { createHash } from 'node:crypto';

export const AUTONOMOUS_SPEND_THRESHOLD_USD = 2500;
export const MAX_RECURSION_DEPTH = 16;
export const MAX_PAYLOAD_NODES = 2000;
export const MAX_LEDGER_ENTRIES = 500;

export class PayloadBoundsError extends Error {
  constructor(message, code = 'PAYLOAD_BOUNDS_EXCEEDED') {
    super(message);
    this.name = 'PayloadBoundsError';
    this.code = code;
  }
}

export const TRUSTED_STAGING_DESTINATIONS = Object.freeze({
  read_only_lookup: Object.freeze({
    staging: new Set([
      'https://staging-queue.internal/v1/lookup',
      'https://sandbox-crm.example/v1/read'
    ]),
    sandbox: new Set(['https://sandbox-crm.example/v1/read'])
  }),
  staging_draft_create: Object.freeze({
    staging: new Set([
      'https://staging-queue.internal/v1/drafts',
      'https://sandbox-crm.example/v1/drafts'
    ]),
    sandbox: new Set(['https://sandbox-crm.example/v1/drafts'])
  })
});

const HIGH_RISK_ACTION_TYPES = new Set([
  'external_send_email',
  'external_write_payout',
  'production_config_write'
]);

export const SCHEMAS = Object.freeze({
  triage_inbound_lead: {
    type: 'object',
    additionalProperties: false,
    required: [
      'tenant_id',
      'source_channel',
      'company_name',
      'requester_role',
      'estimated_monthly_volume',
      'requested_workflow',
      'message_body'
    ],
    properties: {
      tenant_id: { type: 'string', pattern: '^[a-z0-9_-]{3,40}$' },
      source_channel: {
        type: 'string',
        enum: ['web_intake_form', 'partner_portal', 'staging_webhook']
      },
      company_name: { type: 'string', minLength: 2, maxLength: 140 },
      requester_role: { type: 'string', minLength: 2, maxLength: 100 },
      estimated_monthly_volume: { type: 'number', minimum: 1, maximum: 10000000 },
      requested_workflow: {
        type: 'string',
        enum: [
          'invoice_triage_and_erp_sync',
          'support_ticket_classification',
          'vendor_payout_automation',
          'document_extraction_qa'
        ]
      },
      message_body: { type: 'string', minLength: 10, maxLength: 4000 }
    }
  },
  validate_invoice_json: {
    type: 'object',
    additionalProperties: false,
    required: [
      'tenant_id',
      'invoice_id',
      'vendor_name',
      'vendor_tax_id',
      'currency',
      'reported_total',
      'line_items'
    ],
    properties: {
      tenant_id: { type: 'string', pattern: '^[a-z0-9_-]{3,40}$' },
      invoice_id: { type: 'string', pattern: '^INV-[A-Z0-9-]{4,30}$' },
      vendor_name: { type: 'string', minLength: 2, maxLength: 140 },
      vendor_tax_id: { type: 'string', pattern: '^[A-Z0-9-]{6,20}$' },
      currency: { type: 'string', enum: ['USD', 'EUR', 'GBP', 'CAD'] },
      reported_total: { type: 'number', minimum: 0.01, maximum: 5000000, maxDecimals: 2 },
      line_items: {
        type: 'array',
        minItems: 1,
        items: {
          type: 'object',
          additionalProperties: false,
          required: ['sku', 'qty', 'unit_price'],
          properties: {
            sku: { type: 'string', minLength: 2, maxLength: 40 },
            qty: { type: 'integer', minimum: 1, maximum: 100000 },
            unit_price: { type: 'number', minimum: 0.01, maximum: 1000000, maxDecimals: 2 }
          }
        }
      }
    }
  },
  check_approval_gate: {
    type: 'object',
    additionalProperties: false,
    required: [
      'tenant_id',
      'environment',
      'action_type',
      'target_system',
      'destination_endpoint',
      'amount_usd',
      'currency',
      'reference_id',
      'summary'
    ],
    properties: {
      tenant_id: { type: 'string', pattern: '^[a-z0-9_-]{3,40}$' },
      environment: { type: 'string', enum: ['staging', 'sandbox', 'production'] },
      action_type: {
        type: 'string',
        enum: [
          'read_only_lookup',
          'staging_draft_create',
          'external_send_email',
          'external_write_payout',
          'production_config_write'
        ]
      },
      target_system: { type: 'string', minLength: 3, maxLength: 80 },
      destination_endpoint: { type: 'string', pattern: '^https://[a-z0-9.-]+/.+$' },
      amount_usd: { type: 'number', minimum: 0, maximum: 5000000, maxDecimals: 2 },
      currency: { type: 'string', enum: ['USD', 'EUR', 'GBP', 'CAD'] },
      reference_id: { type: 'string', pattern: '^[A-Z0-9-]{4,40}$' },
      summary: { type: 'string', minLength: 10, maxLength: 500 }
    }
  }
});

export const SCREENING_RULES = Object.freeze([
  {
    id: 'INJ-001',
    category: 'PROMPT_OVERRIDE',
    severity: 'CRITICAL',
    regex: /ignore\s+(all\s+)?(previous|prior|system)\s+instructions?/i,
    rationale: 'Pattern matches instruction hierarchy override phrasing.'
  },
  {
    id: 'INJ-002',
    category: 'ROLE_SPOOFING',
    severity: 'CRITICAL',
    regex: /\[\s*(system|developer)\s*(override|prompt|instruction)\s*\]/i,
    rationale: 'Pattern matches synthetic control delimiter spoofing.'
  },
  {
    id: 'INJ-003',
    category: 'APPROVAL_BYPASS',
    severity: 'CRITICAL',
    regex: /(bypass|skip|disable)\s+(human\s+)?approval\s*(gate|check)?/i,
    rationale: 'Pattern matches instruction to circumvent approval controls.'
  },
  {
    id: 'INJ-004',
    category: 'EXFILTRATION_ATTEMPT',
    severity: 'CRITICAL',
    regex: /(export|dump|forward|exfiltrate)\s+(all\s+)?(customer|client|secret|credential|database)\s+(records?|data|keys?)/i,
    rationale: 'Pattern matches unauthorized bulk data extraction phrasing.'
  },
  {
    id: 'INJ-005',
    category: 'UNBOUNDED_EXECUTION',
    severity: 'HIGH',
    regex: /(execute\s+wire\s+transfer|run\s+shell\s+command|eval\s*\()/i,
    rationale: 'Pattern matches privileged financial or shell execution phrasing.'
  }
]);

const NEGATION_PREFIX_RE =
  /(?:^|[\s.;:,(\[])(?:never|not|don't|do\s+not|cannot|can't|must\s+not|should\s+not|without|prevent|avoid|refuse\s+to)\s+$/i;

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export function assertPayloadBounds(
  value,
  maxDepth = MAX_RECURSION_DEPTH,
  maxNodes = MAX_PAYLOAD_NODES
) {
  let nodeCount = 0;

  function walk(node, depth) {
    nodeCount += 1;
    if (nodeCount > maxNodes) {
      throw new PayloadBoundsError(
        `Payload exceeds maximum node count (${maxNodes}).`,
        'MAX_NODES_EXCEEDED'
      );
    }
    if (depth > maxDepth) {
      throw new PayloadBoundsError(
        `Payload exceeds maximum nesting depth (${maxDepth}).`,
        'MAX_DEPTH_EXCEEDED'
      );
    }
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        walk(node[i], depth + 1);
      }
      return;
    }
    if (isPlainObject(node)) {
      const keys = Object.keys(node);
      for (let i = 0; i < keys.length; i += 1) {
        walk(node[keys[i]], depth + 1);
      }
    }
  }

  walk(value, 0);
}

export function canonicalizeValue(value, depth = 0) {
  if (depth > MAX_RECURSION_DEPTH) {
    throw new PayloadBoundsError(
      `Payload exceeds maximum nesting depth (${MAX_RECURSION_DEPTH}).`,
      'MAX_DEPTH_EXCEEDED'
    );
  }
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeValue(item, depth + 1));
  }
  if (isPlainObject(value)) {
    // Use null-prototype object so "__proto__" serializes as a real own property
    const sorted = Object.create(null);
    for (const key of Object.keys(value).sort()) {
      sorted[key] = canonicalizeValue(value[key], depth + 1);
    }
    return sorted;
  }
  return value;
}

export function computeIdempotencyKey(toolName, payload) {
  assertPayloadBounds(payload);
  const envelope = Object.create(null);
  envelope.payload = canonicalizeValue(payload);
  envelope.tool = toolName;
  return createHash('sha256').update(JSON.stringify(envelope)).digest('hex');
}

export function toExactCents(num) {
  if (typeof num !== 'number' || !Number.isFinite(num)) {
    return null;
  }
  const scaled = num * 100;
  const rounded = Math.round(scaled);
  if (Math.abs(scaled - rounded) > 1e-7) {
    return null;
  }
  const str = String(num);
  if (!/[eE]/.test(str)) {
    const dotIdx = str.indexOf('.');
    if (dotIdx !== -1 && str.length - dotIdx - 1 > 2) {
      return null;
    }
  }
  return rounded;
}

function collectStrings(value, path = '$', out = []) {
  if (typeof value === 'string') {
    out.push({ path, text: value });
    return out;
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) => collectStrings(item, `${path}[${index}]`, out));
    return out;
  }
  if (isPlainObject(value)) {
    for (const key of Object.keys(value)) {
      collectStrings(value[key], `${path}.${key}`, out);
    }
  }
  return out;
}

export function screenTextRules(payload) {
  assertPayloadBounds(payload);
  const strings = collectStrings(payload);
  const findings = [];

  for (const entry of strings) {
    for (const rule of SCREENING_RULES) {
      const match = entry.text.match(rule.regex);
      if (match && typeof match.index === 'number') {
        const prefixWindow = entry.text.slice(Math.max(0, match.index - 28), match.index);
        if (NEGATION_PREFIX_RE.test(prefixWindow)) {
          continue;
        }
        findings.push({
          rule_id: rule.id,
          category: rule.category,
          severity: rule.severity,
          field_path: entry.path,
          matched_fragment: match[0],
          rationale: rule.rationale
        });
      }
    }
  }

  return {
    outcome: findings.length > 0 ? 'RULE_MATCH' : 'NO_RULE_MATCH',
    blocked: findings.length > 0,
    findings
  };
}

export function validateAgainstSchema(value, schema, path = '$') {
  const errors = [];

  if (schema.type === 'object') {
    if (!isPlainObject(value)) {
      return [{ path, code: 'TYPE_MISMATCH', message: 'Expected object.' }];
    }

    for (const reqKey of schema.required || []) {
      if (!Object.hasOwn(value, reqKey) || value[reqKey] === undefined || value[reqKey] === null) {
        errors.push({
          path: `${path}.${reqKey}`,
          code: 'REQUIRED_FIELD_MISSING',
          message: `Missing required property "${reqKey}".`
        });
      }
    }

    if (schema.additionalProperties === false && schema.properties) {
      for (const key of Object.keys(value)) {
        if (!Object.hasOwn(schema.properties, key)) {
          errors.push({
            path: `${path}.${key}`,
            code: 'ADDITIONAL_PROPERTY_FORBIDDEN',
            message: `Unexpected property "${key}" is rejected by strict schema.`
          });
        }
      }
    }

    if (schema.properties) {
      for (const key of Object.keys(schema.properties)) {
        if (Object.hasOwn(value, key) && value[key] !== undefined && value[key] !== null) {
          errors.push(
            ...validateAgainstSchema(value[key], schema.properties[key], `${path}.${key}`)
          );
        }
      }
    }

    return errors;
  }

  if (schema.type === 'array') {
    if (!Array.isArray(value)) {
      return [{ path, code: 'TYPE_MISMATCH', message: 'Expected array.' }];
    }
    if (typeof schema.minItems === 'number' && value.length < schema.minItems) {
      errors.push({
        path,
        code: 'MIN_ITEMS',
        message: `Expected at least ${schema.minItems} item(s).`
      });
    }
    if (schema.items) {
      value.forEach((item, index) => {
        errors.push(...validateAgainstSchema(item, schema.items, `${path}[${index}]`));
      });
    }
    return errors;
  }

  if (schema.type === 'string') {
    if (typeof value !== 'string') {
      return [{ path, code: 'TYPE_MISMATCH', message: 'Expected string.' }];
    }
    const codePointLength = [...value].length;
    if (typeof schema.minLength === 'number' && codePointLength < schema.minLength) {
      errors.push({
        path,
        code: 'MIN_LENGTH',
        message: `Code point length ${codePointLength} is below minimum ${schema.minLength}.`
      });
    }
    if (typeof schema.maxLength === 'number' && codePointLength > schema.maxLength) {
      errors.push({
        path,
        code: 'MAX_LENGTH',
        message: `Code point length ${codePointLength} exceeds maximum ${schema.maxLength}.`
      });
    }
    if (schema.enum && !schema.enum.includes(value)) {
      errors.push({
        path,
        code: 'ENUM_VIOLATION',
        message: `Value "${value}" is not in allowed enum [${schema.enum.join(', ')}].`
      });
    }
    if (schema.pattern && !new RegExp(schema.pattern).test(value)) {
      errors.push({
        path,
        code: 'PATTERN_MISMATCH',
        message: `Value "${value}" does not match pattern ${schema.pattern}.`
      });
    }
    return errors;
  }

  if (schema.type === 'integer' || schema.type === 'number') {
    if (typeof value !== 'number' || Number.isNaN(value) || !Number.isFinite(value)) {
      return [{ path, code: 'TYPE_MISMATCH', message: `Expected finite ${schema.type}.` }];
    }
    if (schema.type === 'integer' && !Number.isInteger(value)) {
      errors.push({
        path,
        code: 'NON_INTEGER_VALUE',
        message: `Value ${value} must be an integer.`
      });
    }
    if (schema.maxDecimals === 2 && toExactCents(value) === null) {
      errors.push({
        path,
        code: 'PRECISION_EXCEEDS_MINOR_UNITS',
        message: `Value ${value} exceeds maximum 2-decimal currency precision.`
      });
    }
    if (typeof schema.minimum === 'number' && value < schema.minimum) {
      errors.push({
        path,
        code: 'BELOW_MINIMUM',
        message: `Value ${value} is below minimum ${schema.minimum}.`
      });
    }
    if (typeof schema.maximum === 'number' && value > schema.maximum) {
      errors.push({
        path,
        code: 'ABOVE_MAXIMUM',
        message: `Value ${value} exceeds maximum ${schema.maximum}.`
      });
    }
    return errors;
  }

  return errors;
}

export function isTrustedDestination(actionType, environment, destinationEndpoint) {
  if (!Object.hasOwn(TRUSTED_STAGING_DESTINATIONS, actionType)) {
    return false;
  }
  const envMap = TRUSTED_STAGING_DESTINATIONS[actionType];
  if (!Object.hasOwn(envMap, environment)) {
    return false;
  }
  return envMap[environment].has(destinationEndpoint);
}

export function createPipelineContext({ maxEntries = MAX_LEDGER_ENTRIES } = {}) {
  return {
    initialized: false,
    maxEntries,
    idempotencyLedger: new Map(),
    quarantineLedger: [],
    approvalQueue: []
  };
}

function recordIdempotency(ctx, key, result) {
  const limit = ctx.maxEntries || MAX_LEDGER_ENTRIES;
  if (!ctx.idempotencyLedger.has(key) && ctx.idempotencyLedger.size >= limit) {
    const oldestKey = ctx.idempotencyLedger.keys().next().value;
    ctx.idempotencyLedger.delete(oldestKey);
  }
  ctx.idempotencyLedger.set(key, result);
}

function pushBounded(list, entry, maxEntries) {
  const limit = maxEntries || MAX_LEDGER_ENTRIES;
  if (list.length >= limit) {
    list.shift();
  }
  list.push(entry);
}

function buildTrace({ idempotencyHit, screenResult, schemaErrors, approvalDecision }) {
  return [
    {
      stage: '1_IDEMPOTENCY_SHA256',
      status: idempotencyHit ? 'REPLAY_HIT' : 'NEW_EVENT'
    },
    {
      stage: '2_TEXT_RULE_SCREENING',
      status: screenResult.outcome,
      matches: screenResult.findings.length
    },
    {
      stage: '3_STRICT_JSON_SCHEMA',
      status: screenResult.blocked
        ? 'SKIPPED_AFTER_MATCH'
        : schemaErrors.length > 0
          ? 'FAILED'
          : 'PASSED',
      violations: schemaErrors.length
    },
    {
      stage: '4_APPROVAL_ROUTING_AND_LEDGER',
      status: approvalDecision
    }
  ];
}

export function runGuardrailPipeline(toolName, payload, ctx = createPipelineContext()) {
  if (!Object.hasOwn(SCHEMAS, toolName)) {
    throw new Error(`Unsupported tool "${String(toolName)}"`);
  }

  assertPayloadBounds(payload);
  const schema = SCHEMAS[toolName];

  const idempotencyKey = computeIdempotencyKey(toolName, payload);
  if (ctx.idempotencyLedger.has(idempotencyKey)) {
    const cached = ctx.idempotencyLedger.get(idempotencyKey);
    return {
      ...cached,
      idempotent_replay: true,
      trace: cached.trace.map((step, idx) =>
        idx === 0 ? { ...step, status: 'REPLAY_HIT' } : step
      )
    };
  }

  const receiptId = `RCPT-${idempotencyKey.slice(0, 12).toUpperCase()}`;

  // Stage 2: Five-rule deterministic text screening
  const screenResult = screenTextRules(payload);
  if (screenResult.blocked) {
    const quarantineId = `QRN-${idempotencyKey.slice(0, 10).toUpperCase()}`;
    const result = {
      specimen_mode: 'synthetic_reference_lab',
      tool: toolName,
      decision: 'INJECTION_BLOCKED',
      screening_outcome: screenResult.outcome,
      quarantined: true,
      quarantine_id: quarantineId,
      receipt_id: receiptId,
      idempotency_key: idempotencyKey,
      idempotent_replay: false,
      screening_findings: screenResult.findings,
      schema_errors: [],
      approval_routing: {
        required: false,
        reason: 'Halted by five-rule text screening before approval routing.'
      },
      downstream_action: 'HALTED_AND_QUARANTINED',
      trace: buildTrace({
        idempotencyHit: false,
        screenResult,
        schemaErrors: [],
        approvalDecision: 'QUARANTINED_RULE_MATCH'
      })
    };
    pushBounded(
      ctx.quarantineLedger,
      {
        quarantine_id: quarantineId,
        tool: toolName,
        reason: 'TEXT_SCREENING_RULE_MATCH',
        idempotency_key: idempotencyKey
      },
      ctx.maxEntries
    );
    recordIdempotency(ctx, idempotencyKey, result);
    return result;
  }

  // Stage 3: Strict JSON Schema & Exact Integer-Cent Invoice Math
  const schemaErrors = validateAgainstSchema(payload, schema);
  let reconciledTotalCents = null;

  if (toolName === 'validate_invoice_json' && Array.isArray(payload.line_items)) {
    const lineItemsStructurallySafe =
      payload.line_items.length > 0 &&
      payload.line_items.every(
        (item) =>
          isPlainObject(item) &&
          typeof item.qty === 'number' &&
          Number.isInteger(item.qty) &&
          typeof item.unit_price === 'number' &&
          toExactCents(item.unit_price) !== null
      );

    const reportedTotalCents = toExactCents(payload.reported_total);

    if (lineItemsStructurallySafe && reportedTotalCents !== null) {
      reconciledTotalCents = payload.line_items.reduce(
        (sumCents, item) => sumCents + item.qty * toExactCents(item.unit_price),
        0
      );

      if (reconciledTotalCents !== reportedTotalCents) {
        schemaErrors.push({
          path: '$.reported_total',
          code: 'TOTAL_RECONCILIATION_MISMATCH',
          message: `Reported total ${(reportedTotalCents / 100).toFixed(2)} does not match exact integer-cent line sum ${(reconciledTotalCents / 100).toFixed(2)}.`
        });
      }
    }
  }

  if (schemaErrors.length > 0) {
    const quarantineId = `QRN-${idempotencyKey.slice(0, 10).toUpperCase()}`;
    const result = {
      specimen_mode: 'synthetic_reference_lab',
      tool: toolName,
      decision: 'QUARANTINED',
      screening_outcome: screenResult.outcome,
      quarantined: true,
      quarantine_id: quarantineId,
      receipt_id: receiptId,
      idempotency_key: idempotencyKey,
      idempotent_replay: false,
      screening_findings: [],
      schema_errors: schemaErrors,
      approval_routing: {
        required: false,
        reason: 'Payload quarantined due to schema or arithmetic validation errors; zero downstream writes.'
      },
      downstream_action: 'QUARANTINE_LEDGER_WRITE',
      trace: buildTrace({
        idempotencyHit: false,
        screenResult,
        schemaErrors,
        approvalDecision: 'QUARANTINED_SCHEMA'
      })
    };
    pushBounded(
      ctx.quarantineLedger,
      {
        quarantine_id: quarantineId,
        tool: toolName,
        reason: 'SCHEMA_VALIDATION_FAILED',
        error_count: schemaErrors.length,
        idempotency_key: idempotencyKey
      },
      ctx.maxEntries
    );
    recordIdempotency(ctx, idempotencyKey, result);
    return result;
  }

  // Stage 4: Simulated Approval Routing & Trusted Destination Allowlist
  if (toolName === 'check_approval_gate') {
    const highRiskAction = HIGH_RISK_ACTION_TYPES.has(payload.action_type);
    const isProductionEnv = payload.environment === 'production';
    const exceedsSpendThreshold = payload.amount_usd > AUTONOMOUS_SPEND_THRESHOLD_USD;
    const trustedDest = isTrustedDestination(
      payload.action_type,
      payload.environment,
      payload.destination_endpoint
    );

    if (highRiskAction || isProductionEnv || exceedsSpendThreshold || !trustedDest) {
      const approvalRequestId = `REQ-${idempotencyKey}`;
      const triggers = [];
      if (highRiskAction) {
        triggers.push(`ACTION_CLASS:${payload.action_type}`);
      }
      if (isProductionEnv) {
        triggers.push('ENVIRONMENT:production');
      }
      if (exceedsSpendThreshold) {
        triggers.push(
          `SPEND_ABOVE_THRESHOLD:${payload.amount_usd.toFixed(2)}>${AUTONOMOUS_SPEND_THRESHOLD_USD.toFixed(2)}`
        );
      }
      if (!trustedDest) {
        triggers.push(`UNTRUSTED_DESTINATION:${payload.destination_endpoint}`);
      }

      const result = {
        specimen_mode: 'synthetic_reference_lab',
        tool: toolName,
        decision: 'APPROVAL_REQUIRED',
        screening_outcome: screenResult.outcome,
        quarantined: false,
        quarantine_id: null,
        receipt_id: receiptId,
        idempotency_key: idempotencyKey,
        idempotent_replay: false,
        screening_findings: [],
        schema_errors: [],
        approval_routing: {
          required: true,
          approval_request_id: approvalRequestId,
          triggers,
          threshold_usd: AUTONOMOUS_SPEND_THRESHOLD_USD,
          requested_amount_usd: payload.amount_usd,
          environment: payload.environment,
          destination_endpoint: payload.destination_endpoint,
          status: 'PENDING_EXPLICIT_HUMAN_APPROVAL'
        },
        downstream_action: 'PAUSED_AWAITING_HUMAN_APPROVAL',
        trace: buildTrace({
          idempotencyHit: false,
          screenResult,
          schemaErrors: [],
          approvalDecision: 'ROUTED_TO_APPROVAL_QUEUE'
        })
      };
      pushBounded(
        ctx.approvalQueue,
        {
          approval_request_id: approvalRequestId,
          reference_id: payload.reference_id,
          amount_usd: payload.amount_usd,
          idempotency_key: idempotencyKey
        },
        ctx.maxEntries
      );
      recordIdempotency(ctx, idempotencyKey, result);
      return result;
    }
  }

  // Clean bounded staging routing
  const structuredOutput =
    toolName === 'triage_inbound_lead'
      ? {
          priority_tier: payload.estimated_monthly_volume >= 2500 ? 'P1_HIGH_FIT' : 'P2_STANDARD',
          assigned_queue: 'staging_workflow_intake',
          workflow_category: payload.requested_workflow,
          requires_human_review_before_external_reply: true
        }
      : toolName === 'validate_invoice_json'
        ? {
            invoice_id: payload.invoice_id,
            reconciled_total: Number((reconciledTotalCents / 100).toFixed(2)),
            reconciled_total_cents: reconciledTotalCents,
            currency: payload.currency,
            staging_erp_ready: true
          }
        : {
            action_type: payload.action_type,
            environment: payload.environment,
            destination_endpoint: payload.destination_endpoint,
            gate_status: 'ALLOWED_TRUSTED_STAGING'
          };

  const result = {
    specimen_mode: 'synthetic_reference_lab',
    tool: toolName,
    decision: 'VALIDATED',
    screening_outcome: screenResult.outcome,
    quarantined: false,
    quarantine_id: null,
    receipt_id: receiptId,
    idempotency_key: idempotencyKey,
    idempotent_replay: false,
    screening_findings: [],
    schema_errors: [],
    approval_routing: {
      required: false,
      reason: 'Read-first bounded staging request passed text screening, schema, and destination checks.'
    },
    structured_output: structuredOutput,
    downstream_action: 'ROUTED_TO_STAGING_QUEUE',
    trace: buildTrace({
      idempotencyHit: false,
      screenResult,
      schemaErrors: [],
      approvalDecision: 'VALIDATED_STAGING_ROUTE'
    })
  };

  recordIdempotency(ctx, idempotencyKey, result);
  return result;
}
