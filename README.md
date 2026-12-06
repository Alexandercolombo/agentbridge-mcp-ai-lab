# AgentBridge: MCP Server & Guardrailed AI Workflow Lab

> **Reference Engineering Specimen:** Built with 100% synthetic verification fixtures and zero real client data to demonstrate Model Context Protocol (MCP) server architecture, structured JSON validation, five-rule text screening, simulated approval routing, and automated stdio verification.

## What This Specimen Demonstrates

AI workflow integrations break when unstructured outputs write directly to ERP, CRM, or financial systems without deterministic validation. AgentBridge demonstrates a four-layer zero-dependency Node.js architecture:

1. **Strict MCP 2024-11-05 Stdio Server (`src/mcp-server.mjs`)**: Implements JSON-RPC 2.0 over `stdio` (`initialize`, `ping`, `tools/list`, `tools/call`) with `Object.hasOwn()` notification vs request handling, `id === 0` preservation, session initialization enforcement, 64 KiB frame limits, `try/catch` `-32603` crash isolation, `-32602` safe rejections for unknown/disallowed tools, and `-32601` reserved strictly for unknown RPC methods. Exposes a frozen three-tool allowlist (`triage_inbound_lead`, `validate_invoice_json`, `check_approval_gate`) with zero shell execution and zero `eval`.
2. **Prototype-Safe SHA-256 Idempotency Ledger (`src/guardrail-pipeline.mjs`)**: Validates payload bounds (max depth 16, max 2,000 nodes), canonicalizes objects with `Object.create(null)` so `__proto__` keys hash distinctly without mutating prototypes, computes a 64-hex SHA-256 digest, and retains up to 500 entries with FIFO eviction so duplicate requests return `idempotent_replay: true`.
3. **Five-Rule Text Screening & Exact Integer-Cent Schema Quarantine**: Screens strings recursively (`NO_RULE_MATCH` / `RULE_MATCH` with negation awareness for phrases such as `"never bypass human approval"`), enforces strict JSON Schema contracts (`Object.hasOwn()`, Unicode code-point string lengths, `additionalProperties: false`, ISO 4217 currency enums), reconciles invoice line-item totals in exact integer minor units (cents) only after structural validation, and routes invalid rows to a bounded Quarantine Ledger.
4. **Trusted Staging Destination Allowlist & Simulated Approval Routing**: Evaluates `(action_type, environment, destination_endpoint)` against explicit staging/sandbox allowlists and the `USD 2,500` ceiling. Listed external actions at any amount, unknown/production destinations, or requests above `USD 2,500` pause with a deterministic `approval_request_id` (`REQ-<64-hex>`).

## Project Layout

```text
agentbridge-mcp-ai-lab/
├── src/
│   ├── mcp-server.mjs                # Executable JSON-RPC 2.0 stdio MCP server
│   ├── guardrail-pipeline.mjs        # Validator, text screening, idempotency & approval routing
│   └── fixtures/
│       └── synthetic-cases.json      # 4 synthetic verification payloads
├── preview/
│   └── index.html                    # Interactive static simulator & architecture inspector
├── slides/
│   ├── slide-1.html                  # 1600x1200 Cover & Guardrail Outcomes Matrix
│   ├── slide-2.html                  # 1600x1200 Inside the MCP Server & Quarantine Engine
│   └── slide-3.html                  # 1600x1200 AI Workflow Safety Protocol & Stdio Eval
├── tests/
│   └── verify.mjs                    # Live child-process stdio MCP, security & craft audit suite
├── dist/                             # Rendered PNG gallery slides & desktop/mobile previews
├── UPWORK-COPY.md                    # Portfolio title, role, description & 5 skills
└── README.md
```

## Quick Verification

Requires Node.js 18+ with zero external packages:

```bash
node tests/verify.mjs
```

To run the MCP server interactively over stdio:

```bash
node src/mcp-server.mjs
```

Initialize the session first, then invoke tools:

```json
{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"local-client","version":"1.0.0"}}}
{"jsonrpc":"2.0","id":1,"method":"tools/list"}
```
