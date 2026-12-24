// AgentTrust Web — Browser Application Controller
import { PRESETS, auditBundle, generateRemediationBundle } from "./inspector-core.js";
import { AgentTrustRuntime } from "./runtime/agent-runtime.js";
import { registerAgentTrustActions } from "./site-actions.js";

let runtime = null;
let currentPresetId = "self-agenttrust";
let generatedFiles = {};
let activeGenFile = "agent-manifest.json";

async function boot() {
  // Load our own public WWAW MVP 0.3 artifacts from this origin
  let manifest, network, links;
  try {
    const [mRes, nRes, lRes] = await Promise.all([
      fetch("agent-manifest.json"),
      fetch("agenttrust.network.json"),
      fetch("links.json")
    ]);
    manifest = await mRes.json();
    network = await nRes.json();
    links = await lRes.json();
  } catch {
    manifest = PRESETS["self-agenttrust"].manifest;
    network = PRESETS["self-agenttrust"].network;
    links = PRESETS["self-agenttrust"].links;
  }

  runtime = new AgentTrustRuntime({ manifest, network, links });
  registerAgentTrustActions(runtime);

  setupTabs();
  setupInspector();
  setupNetworkConsole();
  setupGenerator();
  setupPeerAndByok();

  await renderAudit(await auditBundle(PRESETS["self-agenttrust"]));
  renderGenerator();
}

function setupTabs() {
  const tabs = document.querySelectorAll(".tab");
  const panels = document.querySelectorAll(".panel");
  tabs.forEach(btn => {
    btn.addEventListener("click", () => {
      tabs.forEach(t => { t.classList.remove("active"); t.setAttribute("aria-selected", "false"); });
      panels.forEach(p => p.classList.remove("active"));
      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");
      document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
    });
  });
}

function setupInspector() {
  const presetBtns = document.querySelectorAll(".preset-btn");
  presetBtns.forEach(btn => {
    btn.addEventListener("click", async () => {
      presetBtns.forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      currentPresetId = btn.dataset.preset;
      document.getElementById("probe-status").textContent = "";
      await renderAudit(await auditBundle(PRESETS[currentPresetId]));
    });
  });

  document.getElementById("btn-probe-url").addEventListener("click", async () => {
    const rawUrl = document.getElementById("live-url-input").value.trim();
    const statusEl = document.getElementById("probe-status");
    if (!rawUrl) { statusEl.textContent = "Enter an https:// URL to probe."; return; }
    let originUrl;
    try { originUrl = new URL(rawUrl).toString().replace(/\/+$/, ""); } catch { statusEl.textContent = "Invalid URL format."; return; }

    statusEl.textContent = `Probing ${originUrl} via browser CORS…`;
    const tryFetch = async (path, asJson = true) => {
      try {
        const r = await fetch(`${originUrl}${path}`, { mode: "cors" });
        if (!r.ok) return null;
        return asJson ? await r.json() : await r.text();
      } catch { return null; }
    };

    const [manifest, links, agentCard, mcpManifest, llmsTxt, openapi, robotsTxt, html] = await Promise.all([
      tryFetch("/agent-manifest.json", true),
      tryFetch("/links.json", true),
      tryFetch("/.well-known/agent-card.json", true),
      tryFetch("/.well-known/mcp.json", true),
      tryFetch("/llms.txt", false),
      tryFetch("/openapi.json", true),
      tryFetch("/robots.txt", false),
      tryFetch("/", false)
    ]);

    let network = null;
    if (manifest?.networks?.[0]?.hocon) {
      const hPath = manifest.networks[0].hocon.startsWith("http") ? manifest.networks[0].hocon : `${originUrl}/${manifest.networks[0].hocon.replace(/^\//, "")}`;
      try { const nr = await fetch(hPath, { mode: "cors" }); if (nr.ok) network = await nr.json(); } catch {}
    }

    const anyFound = Boolean(manifest || agentCard || llmsTxt || openapi || robotsTxt || html);
    statusEl.textContent = anyFound
      ? `Live CORS probe complete for ${originUrl}.`
      : `Target blocked browser CORS reads (normal for non-CORS sites). Paste raw JSON below to inspect locally.`;

    await renderAudit(await auditBundle({
      url: originUrl,
      label: originUrl,
      manifest, network, links, agentCard, mcpManifest, llmsTxt, openapi, robotsTxt,
      hasJsonLd: Boolean(html && /application\/ld\+json/i.test(html))
    }));
  });

  document.getElementById("btn-scan-raw").addEventListener("click", async () => {
    const txt = document.getElementById("raw-json-input").value.trim();
    const statusEl = document.getElementById("probe-status");
    if (!txt) { statusEl.textContent = "Paste JSON first."; return; }
    try {
      const parsed = JSON.parse(txt);
      const bundle = (parsed.manifest || parsed.network)
        ? { label: "Custom Pasted Bundle", ...parsed }
        : { label: "Custom Pasted JSON", manifest: parsed.networks ? parsed : null, network: parsed.tools ? parsed : null, mcpManifest: parsed.schemaVersion ? parsed : null };
      statusEl.textContent = "Audited pasted JSON locally in browser.";
      await renderAudit(await auditBundle(bundle));
    } catch (err) {
      statusEl.textContent = `Invalid JSON: ${err.message}`;
    }
  });
}

function renderAudit(res) {
  document.getElementById("audit-target-label").textContent = res.label;
  document.getElementById("audit-hash").textContent = `SHA-256: ${res.attestationHash.slice(0, 24)}…`;
  document.getElementById("score-value").textContent = res.totalScore;
  document.getElementById("score-grade").textContent = `Grade ${res.grade}`;

  const ring = document.getElementById("score-ring");
  ring.className = "score-ring" + (res.totalScore >= 75 ? "" : res.totalScore >= 45 ? " warn" : " bad");

  const pillarMeta = [
    ["WWAW MVP 0.3", res.pillars.wwaw],
    ["AI Discoverability", res.pillars.discoverability],
    ["MCP & Trust Security", res.pillars.security],
    ["Provenance & Hash", res.pillars.provenance]
  ];
  document.getElementById("pillars-grid").innerHTML = pillarMeta.map(([name, p]) => {
    const pct = Math.round((p.score / p.max) * 100);
    return `<div class="pillar-item">
      <div class="pillar-top"><span>${name}</span><span>${p.score}/${p.max}</span></div>
      <div class="bar"><span style="width:${pct}%"></span></div>
    </div>`;
  }).join("");

  const passCount = res.checks.filter(c => c.status === "pass").length;
  const failCount = res.checks.filter(c => c.status === "fail").length;
  document.getElementById("findings-summary").textContent = `${passCount} passed · ${failCount} failed · ${res.checks.length} total checks`;

  document.getElementById("checks-list").innerHTML = res.checks.map(c => `
    <div class="check-row">
      <div>
        <div class="check-title">${escapeHtml(c.label)}</div>
        <div class="check-detail">${escapeHtml(c.detail)}</div>
      </div>
      <span class="check-badge ${c.status}">${c.status}</span>
    </div>
  `).join("");
}

function setupNetworkConsole() {
  const log = document.getElementById("chat-log");
  const traceEl = document.getElementById("trace-panel");
  const input = document.getElementById("chat-input");

  const appendMsg = (role, text) => {
    const div = document.createElement("div");
    div.className = `msg ${role}`;
    div.textContent = text;
    log.appendChild(div);
    log.scrollTop = log.scrollHeight;
  };

  appendMsg("agent", "front_concierge online (WWAW MVP 0.3 browser runtime). Ask me to audit a site, scan MCP security, verify sly_data isolation, or generate spec fixes.");

  const run = async (q) => {
    appendMsg("user", q);
    try {
      const out = await runtime.runQuery({ query: q, presetId: currentPresetId, slyData: { user_session_secret: "TOP_SECRET_NEVER_LEAK" } });
      appendMsg("agent", `[${out.mode}] ${out.answer}`);
      traceEl.innerHTML = `
        <div><strong>Steps:</strong> ${out.stepsUsed} / ${out.maxSteps} · <strong>Mode:</strong> ${escapeHtml(out.mode)}</div>
        ${out.trace.map(t => `<div class="trace-step"><strong>#${t.step} ${escapeHtml(t.agent)}</strong> [${escapeHtml(t.action)}]<br/>${escapeHtml(t.summary)}</div>`).join("")}
      `;
    } catch (err) {
      appendMsg("agent", `Runtime error: ${err.message}`);
    }
  };

  document.getElementById("chat-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const q = input.value.trim();
    if (!q) return;
    input.value = "";
    run(q);
  });

  document.querySelectorAll(".chip").forEach(btn => {
    btn.addEventListener("click", () => run(btn.dataset.q));
  });
}

function setupGenerator() {
  document.getElementById("btn-generate").addEventListener("click", renderGenerator);
  document.getElementById("btn-copy-file").addEventListener("click", async () => {
    await navigator.clipboard?.writeText(generatedFiles[activeGenFile] || "");
    document.getElementById("btn-copy-file").textContent = "Copied!";
    setTimeout(() => (document.getElementById("btn-copy-file").textContent = "Copy"), 1200);
  });
  document.getElementById("btn-download-file").addEventListener("click", () => {
    const blob = new Blob([generatedFiles[activeGenFile] || ""], { type: "text/plain;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = activeGenFile.split("/").pop();
    a.click();
  });
}

function renderGenerator() {
  generatedFiles = generateRemediationBundle({
    domain: document.getElementById("gen-domain").value,
    siteName: document.getElementById("gen-name").value,
    purpose: document.getElementById("gen-purpose").value
  });
  const names = Object.keys(generatedFiles);
  activeGenFile = names[0];
  const tabsEl = document.getElementById("gen-file-tabs");
  tabsEl.innerHTML = names.map((n, i) => `<button class="file-tab ${i === 0 ? "active" : ""}" data-file="${escapeHtml(n)}">${escapeHtml(n)}</button>`).join("");
  tabsEl.querySelectorAll(".file-tab").forEach(b => {
    b.addEventListener("click", () => {
      tabsEl.querySelectorAll(".file-tab").forEach(x => x.classList.remove("active"));
      b.classList.add("active");
      activeGenFile = b.dataset.file;
      document.getElementById("gen-active-filename").textContent = activeGenFile;
      document.getElementById("gen-code-output").textContent = generatedFiles[activeGenFile];
    });
  });
  document.getElementById("gen-active-filename").textContent = activeGenFile;
  document.getElementById("gen-code-output").textContent = generatedFiles[activeGenFile];
}

function setupPeerAndByok() {
  document.getElementById("btn-load-peer").addEventListener("click", async () => {
    const url = document.getElementById("peer-url-input").value.trim();
    const approved = document.getElementById("peer-consent-checkbox").checked;
    const outEl = document.getElementById("peer-result");
    outEl.textContent = "Validating peer network…";
    try {
      const peer = await runtime.loadPeerNetwork({ url, userApproved: approved });
      outEl.innerHTML = `
        <div><strong>PEER LOADED &amp; VALIDATED</strong></div>
        <div>Origin: ${escapeHtml(peer.origin)}</div>
        <div>Network: ${escapeHtml(peer.name)} (${peer.agentCount} agents)</div>
        <div>BYOK Key Exposed to Peer: <strong>${peer.byokKeyExposed}</strong></div>
        <div>sly_data Exposed to Peer: <strong>${escapeHtml(JSON.stringify(peer.slyDataExposed))}</strong></div>
      `;
    } catch (err) {
      outEl.innerHTML = `<div style="color:#fb7185"><strong>BLOCKED BY TRUST BOUNDARY:</strong> ${escapeHtml(err.message)}</div>`;
    }
  });

  document.getElementById("btn-save-byok").addEventListener("click", () => {
    const endpoint = document.getElementById("byok-endpoint").value.trim();
    const model = document.getElementById("byok-model").value.trim();
    const apiKey = document.getElementById("byok-key").value.trim();
    runtime.configureByok({ enabled: Boolean(apiKey), endpoint, model, apiKey });
    document.getElementById("byok-status-pill").textContent = apiKey ? `Inference: BYOK (${model})` : "Inference: Deterministic Local";
    document.getElementById("byok-feedback").textContent = apiKey
      ? `BYOK enabled in RAM only for ${model}. Key is never persisted or sent to peers.`
      : "API key empty — running in Deterministic Local mode.";
  });

  document.getElementById("btn-clear-byok").addEventListener("click", () => {
    document.getElementById("byok-key").value = "";
    runtime.configureByok({ enabled: false, apiKey: "" });
    document.getElementById("byok-status-pill").textContent = "Inference: Deterministic Local";
    document.getElementById("byok-feedback").textContent = "Reset to Deterministic Local mode (0 API key in memory).";
  });
}

function escapeHtml(s) {
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

boot();
