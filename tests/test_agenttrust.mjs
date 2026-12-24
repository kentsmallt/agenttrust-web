import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { PRESETS, auditBundle, scanSecurityPayload, generateRemediationBundle, sha256Hex } from "../inspector-core.js";
import { AgentTrustRuntime } from "../runtime/agent-runtime.js";
import { registerAgentTrustActions } from "../site-actions.js";

const ROOT = path.resolve(import.meta.dirname, "..");

test("1. All required WWAW MVP 0.3 & Open Agentic Web public files exist and parse cleanly", () => {
  const jsonFiles = [
    "agent-manifest.json",
    "agenttrust.network.json",
    "links.json",
    ".well-known/agent-card.json",
    ".well-known/mcp.json",
    "openapi.json"
  ];
  for (const rel of jsonFiles) {
    const full = path.join(ROOT, rel);
    assert.ok(fs.existsSync(full), `Missing ${rel}`);
    const parsed = JSON.parse(fs.readFileSync(full, "utf8"));
    assert.equal(typeof parsed, "object");
  }
  assert.ok(fs.readFileSync(path.join(ROOT, "llms.txt"), "utf8").includes("AgentTrust Web"));
  assert.ok(fs.readFileSync(path.join(ROOT, "robots.txt"), "utf8").includes("GPTBot"));
  assert.ok(fs.readFileSync(path.join(ROOT, "index.html"), "utf8").includes("application/ld+json"));
});

test("2. Self-audit preset achieves 100/100 (Grade A+) with zero security findings", async () => {
  const res = await auditBundle(PRESETS["self-agenttrust"]);
  assert.equal(res.totalScore, 100);
  assert.equal(res.grade, "A+");
  assert.equal(res.securityFindings.length, 0);
  assert.equal(res.attestationHash.length, 64);
});

test("3. Vulnerable MCP preset is flagged with critical prompt injection, wildcard peer policy, and sly_data leak", async () => {
  const res = await auditBundle(PRESETS["vulnerable-mcp"]);
  assert.ok(res.totalScore < 45, `Expected low score, got ${res.totalScore}`);
  const ids = new Set(res.securityFindings.map(f => f.id));
  assert.ok(ids.has("AT-SEC-001"), "Should detect prompt injection");
  assert.ok(ids.has("AT-SEC-002"), "Should detect credential harvesting");
  assert.ok(ids.has("AT-SEC-006"), "Should detect wildcard peer policy");
  assert.ok(ids.has("AT-SEC-007"), "Should detect sly_data not deny-by-default");
});

test("4. Legacy SaaS preset fails AI discoverability and WWAW conformance", async () => {
  const res = await auditBundle(PRESETS["legacy-saas"]);
  assert.equal(res.pillars.wwaw.score, 0);
  assert.equal(res.pillars.discoverability.score, 0);
  assert.ok(res.totalScore < 50);
});

test("5. Remediation bundle generator produces valid JSON artifacts with strict deny-by-default policy", () => {
  const files = generateRemediationBundle({ domain: "https://demo-shop.example", siteName: "Demo Shop", purpose: "Shop assistant" });
  assert.equal(Object.keys(files).length, 5);
  const manifest = JSON.parse(files["agent-manifest.json"]);
  assert.equal(manifest.spec_version, "wwaw-mvp-0.3");
  assert.equal(manifest.peer_policy.allow_wildcard, false);
  assert.equal(manifest.peer_policy.sly_data_default, "deny");
  const net = JSON.parse(files["demo_shop.network.json"]);
  assert.equal(net.private_context_policy.default, "deny");
});

test("6. Runtime validates our published network and rejects malformed, cyclic, missing-front, or over-budget networks", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, "agent-manifest.json"), "utf8"));
  const network = JSON.parse(fs.readFileSync(path.join(ROOT, "agenttrust.network.json"), "utf8"));
  const rt = new AgentTrustRuntime({ manifest, network });

  assert.equal(rt.validateNetwork(network, manifest).valid, true);

  // Missing front_man
  assert.equal(rt.validateNetwork(network, { networks: [{ front_man: "ghost_agent" }] }).valid, false);

  // Cycle detection
  const cyclic = {
    max_steps: 10,
    tools: [
      { name: "a", tools: ["b"] },
      { name: "b", tools: ["a"] }
    ]
  };
  const cycCheck = rt.validateNetwork(cyclic);
  assert.equal(cycCheck.valid, false);
  assert.ok(cycCheck.errors.some(e => e.includes("cycle")));

  // Over-budget max_steps
  assert.equal(rt.validateNetwork({ max_steps: 99, tools: [{ name: "a", tools: [] }] }).valid, false);
});

test("7. Runtime executes 4-agent network locally with sly_data deny-by-default isolation", async () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, "agent-manifest.json"), "utf8"));
  const network = JSON.parse(fs.readFileSync(path.join(ROOT, "agenttrust.network.json"), "utf8"));
  const rt = new AgentTrustRuntime({ manifest, network });
  registerAgentTrustActions(rt);

  const filtered = rt.filterSlyData({ api_secret: "shh", audit_summary_hash: "abc123" }, network.private_context_policy, "downstream");
  assert.deepEqual(filtered, {});

  const upstream = rt.filterSlyData({ api_secret: "shh", audit_summary_hash: "abc123" }, network.private_context_policy, "upstream");
  assert.deepEqual(upstream, { audit_summary_hash: "abc123" });

  const out = await rt.runQuery({ query: "Audit AgentTrust Web", presetId: "self-agenttrust", slyData: { secret: "nope" } });
  assert.equal(out.mode, "deterministic-local");
  assert.ok(out.answer.includes("100/100"));
  assert.ok(out.trace.length >= 3);
});

test("8. Peer network loader blocks unapproved origins and never leaks BYOK key", async () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, "agent-manifest.json"), "utf8"));
  const network = JSON.parse(fs.readFileSync(path.join(ROOT, "agenttrust.network.json"), "utf8"));
  const rt = new AgentTrustRuntime({ manifest, network });
  rt.configureByok({ enabled: true, apiKey: "sk-test-never-leak" });

  // Unapproved call must throw
  await assert.rejects(() => rt.loadPeerNetwork({ url: "https://untrusted.example/peer.network.json", userApproved: false }));

  // Approved call with mock fetcher succeeds and keeps BYOK isolated
  const mockFetcher = async () => ({
    ok: true,
    json: async () => ({
      metadata: { name: "mock_peer" },
      max_steps: 8,
      private_context_policy: { default: "deny", allowed_downstream_fields: [] },
      tools: [{ name: "peer_front", tools: [] }]
    })
  });
  const peer = await rt.loadPeerNetwork({ url: "https://worldwideagenticweb.org/mock.network.json", userApproved: true, fetcher: mockFetcher });
  assert.equal(peer.name, "mock_peer");
  assert.equal(peer.byokKeyExposed, false);
  assert.deepEqual(peer.slyDataExposed, {});
});

test("9. SHA-256 attestation hash is deterministic", async () => {
  const h1 = await sha256Hex("agenttrust-v1");
  const h2 = await sha256Hex("agenttrust-v1");
  assert.equal(h1, h2);
  assert.equal(h1.length, 64);
});

test("10. GitHub Pages .nojekyll exists so .well-known/ A2A and MCP endpoints are served without 404", () => {
  assert.equal(fs.existsSync(path.join(ROOT, ".nojekyll")), true, ".nojekyll is required for GitHub Pages to serve .well-known/");
});

test("11. index.html includes responsive viewport meta, inline favicon, and valid local asset links", () => {
  const html = fs.readFileSync(path.join(ROOT, "index.html"), "utf8");
  assert.match(html, /<meta\s+name="viewport"/i);
  assert.match(html, /<link\s+rel="icon"/i);
  assert.ok(fs.existsSync(path.join(ROOT, "styles.css")));
  assert.ok(fs.existsSync(path.join(ROOT, "app.js")));
});

test("12. Runtime rejects null/empty networks and self-loop cycles", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, "agent-manifest.json"), "utf8"));
  const network = JSON.parse(fs.readFileSync(path.join(ROOT, "agenttrust.network.json"), "utf8"));
  const rt = new AgentTrustRuntime({ manifest, network });

  const emptyRes = rt.validateNetwork(null);
  assert.equal(emptyRes.valid, false);

  const selfLoop = rt.validateNetwork({
    metadata: { name: "loop" },
    max_steps: 4,
    tools: [{ name: "a", tools: ["a"] }]
  });
  assert.equal(selfLoop.valid, false);
});
