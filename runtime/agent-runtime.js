// AgentTrust Web — WWAW MVP Profile 0.3 Browser Runtime (Zero-Dependency ES Module)

export class AgentTrustRuntime {
  constructor({ manifest, network, links = null } = {}) {
    this.manifest = manifest || null;
    this.network = network || null;
    this.links = links || null;
    this.siteActions = new Map();
    this.loadedPeers = new Map();
    this.byok = {
      enabled: false,
      endpoint: "https://api.openai.com/v1/chat/completions",
      model: "gpt-4o-mini",
      apiKey: "" // Strictly in-memory; NEVER serialized to peer networks or localStorage
    };
  }

  configureByok({ enabled, endpoint, model, apiKey }) {
    this.byok = {
      enabled: Boolean(enabled && apiKey),
      endpoint: String(endpoint || this.byok.endpoint).trim(),
      model: String(model || this.byok.model).trim(),
      apiKey: String(apiKey || "").trim()
    };
  }

  registerSiteAction({ name, description, effect = "read", schema = null, requiresConfirmation = false, handler }) {
    if (!name || typeof handler !== "function") {
      throw new Error("Site action requires a valid name and handler function.");
    }
    this.siteActions.set(name, { name, description: description || "", effect, schema, requiresConfirmation, handler });
  }

  validateNetwork(network, manifest = null) {
    const errors = [];
    if (!network || typeof network !== "object") {
      return { valid: false, errors: ["Network definition must be a JSON object."] };
    }
    if (!Array.isArray(network.tools) || network.tools.length === 0) {
      errors.push("Network must declare a non-empty 'tools' array of agents.");
    }
    const maxSteps = network.max_steps ?? 12;
    if (typeof maxSteps !== "number" || maxSteps <= 0 || maxSteps > 25) {
      errors.push(`Invalid max_steps (${maxSteps}): must be between 1 and 25.`);
    }

    const names = new Set();
    const adj = new Map();
    for (const agent of (network.tools || [])) {
      if (!agent || typeof agent.name !== "string" || !agent.name.trim()) {
        errors.push("Every agent in 'tools' must have a non-empty string 'name'.");
        continue;
      }
      if (names.has(agent.name)) {
        errors.push(`Duplicate agent name detected: "${agent.name}".`);
      }
      names.add(agent.name);
      adj.set(agent.name, Array.isArray(agent.tools) ? agent.tools : []);
    }

    const declaredFront = manifest?.networks?.[0]?.front_man;
    if (declaredFront && !names.has(declaredFront)) {
      errors.push(`Declared front_man "${declaredFront}" does not exist in network.tools.`);
    }

    // Check internal references and detect static composition cycles
    for (const [agentName, refs] of adj.entries()) {
      for (const ref of refs) {
        if (typeof ref === "string") {
          const isExternal = /^https?:\/\//i.test(ref) || ref.startsWith("site_action:") || ref.startsWith("peer_");
          if (!isExternal && !names.has(ref)) {
            errors.push(`Agent "${agentName}" references missing internal agent "${ref}".`);
          }
        }
      }
    }

    // Cycle detection (DFS on internal agent graph)
    const visiting = new Set();
    const visited = new Set();
    const hasCycle = (node) => {
      visiting.add(node);
      for (const ref of (adj.get(node) || [])) {
        if (typeof ref === "string" && names.has(ref)) {
          if (visiting.has(ref)) return true;
          if (!visited.has(ref) && hasCycle(ref)) return true;
        }
      }
      visiting.delete(node);
      visited.add(node);
      return false;
    };
    for (const n of names) {
      if (!visited.has(n) && hasCycle(n)) {
        errors.push(`Composition cycle detected involving agent "${n}".`);
        break;
      }
    }

    return { valid: errors.length === 0, errors };
  }

  filterSlyData(slyData = {}, policy = null, direction = "downstream") {
    const activePolicy = policy || this.network?.private_context_policy || { default: "deny", allowed_downstream_fields: [], allowed_upstream_fields: [] };
    if (!slyData || typeof slyData !== "object") return {};
    const allowList = direction === "upstream"
      ? (activePolicy.allowed_upstream_fields || [])
      : (activePolicy.allowed_downstream_fields || []);
    const out = {};
    for (const key of allowList) {
      if (key !== "*" && Object.prototype.hasOwnProperty.call(slyData, key)) {
        out[key] = slyData[key];
      }
    }
    return out;
  }

  async invokeSiteAction(name, args = {}, { userConfirmed = false } = {}) {
    const action = this.siteActions.get(name);
    if (!action) throw new Error(`Unknown site action: ${name}`);
    if (action.requiresConfirmation && !userConfirmed) {
      return { status: "cancelled", reason: `User confirmation required before running write action "${name}".` };
    }
    if (action.schema?.required) {
      for (const reqField of action.schema.required) {
        if (args[reqField] === undefined || args[reqField] === null || args[reqField] === "") {
          throw new Error(`Missing required argument "${reqField}" for site action "${name}".`);
        }
      }
    }
    const result = await action.handler(args);
    return { status: "succeeded", effect: action.effect, result };
  }

  async loadPeerNetwork({ url, userApproved = false, fetcher = globalThis.fetch }) {
    let parsedUrl;
    try {
      parsedUrl = new URL(url);
    } catch {
      throw new Error(`Invalid peer network URL: ${url}`);
    }
    if (parsedUrl.protocol !== "https:" && parsedUrl.hostname !== "localhost" && parsedUrl.hostname !== "127.0.0.1") {
      throw new Error("Peer network must be served over HTTPS.");
    }

    const policy = this.manifest?.peer_policy;
    const allowedOrigins = policy?.allowed_origins || [];
    const originAllowed = allowedOrigins.includes(parsedUrl.origin);
    if (!originAllowed && !userApproved) {
      throw new Error(`Peer origin "${parsedUrl.origin}" is not in allowed_origins and lacks explicit user consent.`);
    }
    if (!userApproved) {
      throw new Error("Explicit user consent is required before loading any external peer agent network.");
    }

    const res = await fetcher(url, { mode: "cors" });
    if (!res.ok) throw new Error(`Failed to fetch peer network (HTTP ${res.status}).`);
    const peerNetwork = await res.json();
    const check = this.validateNetwork(peerNetwork);
    if (!check.valid) {
      throw new Error(`Rejected invalid peer network: ${check.errors.join("; ")}`);
    }

    // Peer runs in caller's browser; NEVER receives caller's BYOK key or unallowed sly_data
    const peerRecord = {
      url,
      origin: parsedUrl.origin,
      name: peerNetwork.metadata?.name || parsedUrl.pathname.split("/").pop(),
      agentCount: peerNetwork.tools.length,
      network: peerNetwork,
      byokKeyExposed: false,
      slyDataExposed: this.filterSlyData({ secret_token: "redacted" }, peerNetwork.private_context_policy, "downstream"),
      loadedAt: new Date().toISOString()
    };
    this.loadedPeers.set(url, peerRecord);
    return peerRecord;
  }

  async runQuery({ query, presetId = "self-agenttrust", slyData = {}, fetcher = globalThis.fetch }) {
    const validation = this.validateNetwork(this.network, this.manifest);
    if (!validation.valid) {
      throw new Error(`Cannot execute invalid network: ${validation.errors.join("; ")}`);
    }

    const maxSteps = this.network.max_steps || 12;
    const trace = [];
    let steps = 0;
    const step = (agent, action, summary) => {
      steps += 1;
      if (steps > maxSteps) throw new Error(`Execution exceeded max_steps budget (${maxSteps}).`);
      trace.push({ step: steps, agent, action, summary });
    };

    const q = String(query || "").trim();
    const lower = q.toLowerCase();
    const downstreamSly = this.filterSlyData(slyData, this.network.private_context_policy, "downstream");

    step("front_concierge", "triage", `Received query ("${q.slice(0, 80)}") | sly_data downstream keys: [${Object.keys(downstreamSly).join(", ") || "none (deny-by-default)"}]`);

    let structuredResult = null;
    let answer = "";

    if (/(generate|fix|create|llms\.txt|manifest|remediat)/i.test(lower)) {
      const domainMatch = q.match(/https?:\/\/[^\s]+|[a-z0-9-]+\.[a-z]{2,}/i);
      const domain = domainMatch ? domainMatch[0] : "https://example.com";
      step("front_concierge", "delegate", "Routing to spec_remediation_architect");
      const out = await this.invokeSiteAction("generate_remediation_bundle", { domain, siteName: domain.replace(/^https?:\/\//, "").split("/")[0] });
      step("spec_remediation_architect", "site_action:generate_remediation_bundle", `Generated ${Object.keys(out.result).length} conforming spec files for ${domain}`);
      structuredResult = out.result;
      answer = `Generated 5 WWAW MVP 0.3 + A2A + GEO artifacts for ${domain}: ${Object.keys(out.result).join(", ")}. Switch to the Spec Fix Generator tab to copy or download them.`;
    } else if (/(secur|poison|vulnerab|shady|rug|sly_data|byok|key|inject)/i.test(lower)) {
      const targetPreset = /shady|vulnerab|poison|rug/i.test(lower) ? "vulnerable-mcp" : presetId;
      step("front_concierge", "delegate", `Routing to mcp_security_auditor (target=${targetPreset})`);
      const out = await this.invokeSiteAction("scan_mcp_security", { target: targetPreset });
      step("mcp_security_auditor", "site_action:scan_mcp_security", `Found ${out.result.findings.length} security finding(s); SHA-256=${out.result.attestationHash.slice(0, 12)}…`);
      structuredResult = out.result;
      const byokNote = "BYOK API keys remain strictly in caller browser memory and are never transmitted to peer sites. sly_data is deny-by-default.";
      answer = out.result.findings.length === 0
        ? `Security scan PASSED with 0 findings (SHA-256: ${out.result.attestationHash.slice(0, 16)}…). ${byokNote}`
        : `Security scan flagged ${out.result.findings.length} issue(s) on ${targetPreset}: ${out.result.findings.map(f => `[${f.id}] ${f.title}`).join("; ")}. ${byokNote}`;
    } else {
      const targetPreset = /legacy|saas/i.test(lower) ? "legacy-saas" : /wwaw|worldwide/i.test(lower) ? "peer-wwaw" : /shady|vulnerab/i.test(lower) ? "vulnerable-mcp" : presetId;
      step("front_concierge", "delegate", `Routing to discoverability_auditor (target=${targetPreset})`);
      const out = await this.invokeSiteAction("inspect_site", { target: targetPreset });
      step("discoverability_auditor", "site_action:inspect_site", `Scored ${out.result.totalScore}/100 (Grade ${out.result.grade})`);
      structuredResult = out.result;
      const p = out.result.pillars;
      answer = `${out.result.label} scored ${out.result.totalScore}/100 (Grade ${out.result.grade}) — WWAW 0.3: ${p.wwaw.score}/${p.wwaw.max}, Discoverability: ${p.discoverability.score}/${p.discoverability.max}, Security: ${p.security.score}/${p.security.max}, Provenance: ${p.provenance.score}/${p.provenance.max}. SHA-256: ${out.result.attestationHash.slice(0, 16)}…`;
    }

    // Optional BYOK synthesis if user explicitly configured an OpenAI-compatible router
    let mode = "deterministic-local";
    if (this.byok.enabled) {
      step("front_concierge", "byok_llm_router", `Synthesizing grounded answer via user BYOK model (${this.byok.model})`);
      try {
        const resp = await fetcher(this.byok.endpoint, {
          method: "POST",
          headers: { "Content-Type": "application/json", "Authorization": `Bearer ${this.byok.apiKey}` },
          body: JSON.stringify({
            model: this.byok.model,
            messages: [
              { role: "system", content: "You are AgentTrust Web's grounded browser assistant. Summarize the verified tool output concisely in 2-3 sentences. Never invent scores or findings." },
              { role: "user", content: `Query: ${q}\nVerified tool output: ${answer}` }
            ],
            temperature: 0.2
          })
        });
        if (resp.ok) {
          const data = await resp.json();
          const llmText = data?.choices?.[0]?.message?.content;
          if (llmText) {
            answer = llmText.trim();
            mode = `byok:${this.byok.model}`;
          }
        }
      } catch {
        step("front_concierge", "byok_fallback", "BYOK endpoint unreachable; kept deterministic local verified output.");
      }
    }

    return { mode, answer, trace, structuredResult, stepsUsed: steps, maxSteps };
  }
}
