# AgentTrust Web — Open Agentic Web Readiness, Security & Trust Boundary Inspector

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Spec: WWAW MVP 0.3](https://img.shields.io/badge/Spec-WWAW%20MVP%200.3-38bdf8.svg)](agent-manifest.json)

**Live Open Agentic Website:** https://kentsmallt.github.io/agenttrust-web/

**AgentTrust Web** is a zero-backend, browser-native Open Agentic Web application built for the **Cognizant Open Agentic Web Challenge**. It runs a portable 4-agent Neuro SAN JSON network entirely in the visitor's browser to audit any agentic website for **WWAW MVP Profile 0.3 conformance**, **AI Discoverability (A2A, WebMCP, `llms.txt`, OpenAPI, JSON-LD)**, **MCP & Trust Boundary Security** (prompt injection, tool poisoning, rug-pull mutability, wildcard peer policies, `sly_data` leaks), and **SHA-256 Provenance Attestation**—and generates ready-to-deploy spec fixes in one click.

## Published Open Agentic Web Endpoints

| Artifact | Purpose |
| --- | --- |
| [`/agent-manifest.json`](agent-manifest.json) | WWAW MVP Profile 0.3 site manifest (networks, BYOK router, peer policy, site actions) |
| [`/agenttrust.network.json`](agenttrust.network.json) | Portable 4-agent Neuro SAN resolved JSON network (`front_concierge`, `discoverability_auditor`, `mcp_security_auditor`, `spec_remediation_architect`) |
| [`/links.json`](links.json) | Default peer-network link bindings |
| [`/runtime/agent-runtime.js`](runtime/agent-runtime.js) | Zero-dependency ES module browser runtime with cycle detection, step budgets, `sly_data` isolation & peer consent gate |
| [`/.well-known/agent-card.json`](.well-known/agent-card.json) | A2A Protocol v0.3 Agent Card |
| [`/.well-known/mcp.json`](.well-known/mcp.json) | WebMCP / MCP read-only tool manifest |
| [`/llms.txt`](llms.txt) | Machine-readable site directory for LLMs & AI search |
| [`/openapi.json`](openapi.json) | OpenAPI 3.1.0 schema contract |
| [`/robots.txt`](robots.txt) | Explicit, transparent AI-crawler discovery policy |

## Run Locally & Test

```bash
# Run automated test suite (Node >= 20, zero dependencies)
node --test tests/test_agenttrust.mjs

# Serve locally
python3 -m http.server 8080
```

## License

MIT — see [LICENSE](LICENSE).
