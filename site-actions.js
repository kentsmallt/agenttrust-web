// AgentTrust Web — Site Action Registration, WebMCP & Cross-Origin Read Bridge
import { PRESETS, auditBundle, scanSecurityPayload, sha256Hex, generateRemediationBundle } from "./inspector-core.js";

export function registerAgentTrustActions(runtime, onPeerLoaded = null) {
  runtime.registerSiteAction({
    name: "inspect_site",
    description: "Audit an Open Agentic Web site preset or JSON bundle across 4 trust pillars.",
    effect: "read",
    schema: { type: "object", properties: { target: { type: "string" } }, required: ["target"] },
    handler: async ({ target }) => {
      if (PRESETS[target]) return await auditBundle(PRESETS[target]);
      if (typeof target === "object" && target !== null) return await auditBundle(target);
      try {
        const parsed = JSON.parse(target);
        return await auditBundle(parsed.manifest || parsed.network ? parsed : { label: "Pasted Manifest", manifest: parsed, network: parsed });
      } catch {
        return await auditBundle(PRESETS["self-agenttrust"]);
      }
    }
  });

  runtime.registerSiteAction({
    name: "scan_mcp_security",
    description: "Run static MCP tool-poisoning, rug-pull, and sly_data exfiltration checks.",
    effect: "read",
    schema: { type: "object", properties: { target: { type: "string" } }, required: ["target"] },
    handler: async ({ target }) => {
      const bundle = PRESETS[target] || target;
      const findings = scanSecurityPayload(bundle);
      const attestationHash = await sha256Hex(JSON.stringify(bundle));
      return { target: typeof target === "string" ? target : "custom", findings, attestationHash };
    }
  });

  runtime.registerSiteAction({
    name: "generate_remediation_bundle",
    description: "Generate WWAW MVP 0.3 + A2A + llms.txt + robots.txt artifacts.",
    effect: "read",
    schema: { type: "object", properties: { domain: { type: "string" }, siteName: { type: "string" }, purpose: { type: "string" } }, required: ["domain"] },
    handler: async ({ domain, siteName, purpose }) => generateRemediationBundle({ domain, siteName, purpose })
  });

  runtime.registerSiteAction({
    name: "load_peer_network",
    description: "Fetch and validate an external peer .network.json after explicit user consent.",
    effect: "write",
    requiresConfirmation: true,
    schema: { type: "object", properties: { url: { type: "string" } }, required: ["url"] },
    handler: async ({ url }) => {
      const peer = await runtime.loadPeerNetwork({ url, userApproved: true });
      if (typeof onPeerLoaded === "function") onPeerLoaded(peer);
      return peer;
    }
  });

  // Expose browser-local bridge & WebMCP registration if running in a browser
  if (typeof globalThis.window !== "undefined") {
    globalThis.window.AgentTrustBridge = {
      version: "1.0.0",
      spec: "wwaw-mvp-0.3",
      listActions: () => Array.from(runtime.siteActions.keys()),
      inspectPreset: (id) => runtime.invokeSiteAction("inspect_site", { target: id }),
      scanSecurity: (payload) => runtime.invokeSiteAction("scan_mcp_security", { target: payload }),
      generateFixes: (opts) => runtime.invokeSiteAction("generate_remediation_bundle", opts)
    };

    // Register WebMCP tools if navigator.modelContext is available
    if (globalThis.navigator?.modelContext?.registerTool) {
      for (const action of runtime.siteActions.values()) {
        if (action.effect === "read") {
          try {
            globalThis.navigator.modelContext.registerTool({
              name: action.name,
              description: action.description,
              inputSchema: action.schema,
              execute: (args) => action.handler(args)
            });
          } catch { /* non-fatal if browser draft API differs */ }
        }
      }
    }

    // Safe read-only postMessage bridge for peer agentic websites
    globalThis.window.addEventListener("message", async (event) => {
      const msg = event.data;
      if (!msg || msg.protocol !== "agenttrust-wwaw-bridge" || msg.type !== "call_read_action") return;
      const allowedRead = new Set(["inspect_site", "scan_mcp_security", "generate_remediation_bundle"]);
      if (!allowedRead.has(msg.action)) return;
      try {
        const res = await runtime.invokeSiteAction(msg.action, msg.args || {});
        event.source?.postMessage({ protocol: "agenttrust-wwaw-bridge", id: msg.id, ok: true, result: res.result }, event.origin);
      } catch (err) {
        event.source?.postMessage({ protocol: "agenttrust-wwaw-bridge", id: msg.id, ok: false, error: err.message }, event.origin);
      }
    });
  }
}
