# AgentTrust Web — Open Agentic Web Readiness, Security & Trust Boundary Inspector

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Spec: WWAW MVP 0.3](https://img.shields.io/badge/Spec-WWAW%20MVP%200.3-38bdf8.svg)](agent-manifest.json)
[![Tests: 12/12 PASS](https://img.shields.io/badge/Tests-12%2F12%20PASS-10b981.svg)](tests/test_agenttrust.mjs)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-GitHub%20Pages-0284c7.svg)](https://kentsmallt.github.io/agenttrust-web/)

**Live Open Agentic Website:** https://kentsmallt.github.io/agenttrust-web/

**AgentTrust Web** is a zero-backend, browser-native Open Agentic Web application built for the **Cognizant Open Agentic Web Challenge**. It executes a portable 4-agent **Neuro SAN** resolved JSON network directly in the visitor's browser to audit any agentic site for **WWAW MVP Profile 0.3 conformance**, **AI Discoverability** (A2A, WebMCP, `llms.txt`, OpenAPI 3.1, JSON-LD), **MCP & Trust Boundary Security**, and **SHA-256 Provenance Attestation**—then generates ready-to-deploy remediation bundles in one click.

## Architecture (4-Agent Neuro SAN Runtime & Trust Boundaries)

```mermaid
flowchart LR
    User["Visitor Browser / AI Agent"] --> FC["front_concierge<br/>(Entrypoint & Step Budget Gate)"]
    FC --> DA["discoverability_auditor<br/>(WWAW 0.3, A2A, WebMCP, llms.txt, OpenAPI)"]
    FC --> MS["mcp_security_auditor<br/>(Prompt Injection, Tool Poisoning, Rug-Pull, sly_data)"]
    DA --> SR["spec_remediation_architect<br/>(One-Click JSON/Policy Fix Bundle + SHA-256 Attestation)"]
    MS --> SR
    subgraph TrustBoundary["Client-Side Security & Isolation Layer"]
      SD["sly_data Deny-by-Default Filter"]
      PG["Explicit Peer-Origin Consent Gate"]
      BYOK["Local BYOK Key Isolation (Never Sent to Peers)"]
    end
    FC -.-> TrustBoundary
    MS -.-> TrustBoundary
```

## Measured Benchmarks & Automated Verification

| Metric | Measured Result | Verification Method |
| --- | --- | --- |
| **Self-Audit Score** | **100 / 100 (Grade A+)** | `node --test tests/test_agenttrust.mjs` (Test #2) |
| **4-Agent Local Execution** | **< 20 ms** (deterministic local mode) | Measured in Node 24 & Headless Chrome |
| **Automated Test Suite** | **12 / 12 PASS** (0 failures, 0 external deps) | `node --test tests/test_agenttrust.mjs` |
| **Runtime Dependencies** | **0 npm packages / 0 backend servers** | Pure ES Modules + Web Crypto SHA-256 |
| **Headless QA (Desktop 1440px & Mobile 375px)** | **0 JS Console errors, 0px horizontal overflow** | Verified via Headless Chrome CDP |
| **Security Findings on Self-Audit** | **0 Critical / 0 High** | Deny-by-default `sly_data` + explicit peer allowlist |

## Security Threat Coverage Matrix

| Threat Vector | Detection & Enforcement Mechanism |
| --- | --- |
| **Prompt Injection in Tool Metadata** | Static pattern + structural scan across `agent-card.json` and `mcp.json` descriptions |
| **Tool Poisoning & Rug-Pull Mutability** | Flags mutable remote tool schemas and unpinned external execution endpoints |
| **Wildcard Peer Policies (`*`)** | Rejects `allowedOrigins: ["*"]` and requires explicit user consent before peer network fetches |
| **`sly_data` Secret Exfiltration** | Enforces `private_context_policy.default = "deny"` with strict downstream/upstream field allowlists |
| **BYOK API Key Leakage** | Keeps user-supplied BYOK keys strictly in local runtime memory; never forwarded to peer networks |
| **Infinite Delegation / Cycle DoS** | Validates DAG acyclicity + hard `max_steps` budget before execution |

## Published Open Agentic Web Endpoints

| Artifact | Purpose |
| --- | --- |
| [`/agent-manifest.json`](agent-manifest.json) | WWAW MVP Profile 0.3 site manifest (networks, BYOK router, peer policy, site actions) |
| [`/agenttrust.network.json`](agenttrust.network.json) | Portable 4-agent Neuro SAN resolved JSON network |
| [`/links.json`](links.json) | Default peer-network link bindings |
| [`/runtime/agent-runtime.js`](runtime/agent-runtime.js) | Zero-dependency ES module runtime with cycle detection, step budgets, `sly_data` isolation & peer consent |
| [`/.well-known/agent-card.json`](.well-known/agent-card.json) | A2A Protocol v0.3 Agent Card (served via `.nojekyll`) |
| [`/.well-known/mcp.json`](.well-known/mcp.json) | WebMCP / MCP read-only tool manifest (served via `.nojekyll`) |
| [`/llms.txt`](llms.txt) | Machine-readable site directory for LLMs & AI search |
| [`/openapi.json`](openapi.json) | OpenAPI 3.1.0 schema contract |
| [`/robots.txt`](robots.txt) | Explicit, transparent AI-crawler discovery policy |

## Quickstart & Live Endpoint Verification

```bash
# 1. Run full automated test suite (Node >= 20, zero dependencies)
node --test tests/test_agenttrust.mjs

# 2. Serve locally
python3 -m http.server 8080

# 3. Verify live WWAW + A2A + MCP discovery endpoints
curl -sf https://kentsmallt.github.io/agenttrust-web/agent-manifest.json | head -n 5
curl -sf https://kentsmallt.github.io/agenttrust-web/.well-known/agent-card.json | head -n 5
curl -sf https://kentsmallt.github.io/agenttrust-web/.well-known/mcp.json | head -n 5
```

## License

MIT — see [LICENSE](LICENSE).
