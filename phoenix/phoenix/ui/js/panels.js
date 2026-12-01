// Tabbed analysis & dashboard panels

import { apiGet, apiPost } from "./api.js";
import { state, addLog } from "./state.js";
import { formatBytes } from "./tree.js";

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

export async function renderActiveTab() {
  const container = document.getElementById("tabContent");
  const drop = document.getElementById("dropZone");

  if (!state.analysis && state.activeTab !== "history") {
    drop.hidden = false;
    container.hidden = true;
    return;
  }

  drop.hidden = state.activeTab !== "overview" ? true : Boolean(state.analysis);
  container.hidden = false;

  switch (state.activeTab) {
    case "overview":
      return renderOverview(container);
    case "manifest":
      return renderManifest(container);
    case "dex":
      return renderDex(container);
    case "resources":
      return renderResources(container);
    case "native":
      return renderNative(container);
    case "findings":
      return renderFindings(container);
    case "workspace":
      return window.dispatchEvent(new CustomEvent("phoenix:render-workspace"));
    case "performance":
      return renderPerformance(container);
    case "history":
      return renderHistory(container);
  }
}

function renderOverview(el) {
  const a = state.analysis;
  const m = a.manifest?.summary || {};
  const z = a.zip;
  const sigText = z.signing_block?.has_v2_v3_block
    ? `APK Sig Block (${z.signing_block.scheme_ids.join(", ") || "v2/v3"})`
    : z.signing_entries.length
    ? `JAR v1 (${z.signing_entries.length} entries)`
    : "Unsigned";

  el.innerHTML = `
    <div class="grid-cards">
      <div class="card"><div class="card-label">Application</div><div class="card-val">${esc(m.app_name || m.package || "Unknown")}</div></div>
      <div class="card"><div class="card-label">Package Name</div><div class="card-val">${esc(m.package || "N/A")}</div></div>
      <div class="card"><div class="card-label">Version</div><div class="card-val">${esc(m.version_name || "-")} (${m.version_code ?? "-"})</div></div>
      <div class="card"><div class="card-label">SDK (Min / Target)</div><div class="card-val">${m.min_sdk ?? "-"} / ${m.target_sdk ?? "-"}</div></div>
      <div class="card"><div class="card-label">APK File Size</div><div class="card-val">${formatBytes(z.file_size)}</div></div>
      <div class="card"><div class="card-label">ZIP Entries / DEX</div><div class="card-val">${z.entry_count} entries / ${z.dex_files.length} DEX</div></div>
      <div class="card"><div class="card-label">Resources / Assets</div><div class="card-val">${z.resources_count} res / ${z.assets_count} assets</div></div>
      <div class="card"><div class="card-label">Signing</div><div class="card-val">${esc(sigText)}</div></div>
    </div>

    <div class="panel-box">
      <div class="panel-title">
        <span>Automated Analysis Summary</span>
        <button class="btn" id="btnExportReport">Export JSON Report</button>
      </div>
      <p>SHA-256: <code>${esc(a.sha256)}</code></p>
      <p>Debuggable: <strong>${m.debuggable ? "TRUE" : "false"}</strong> |
         Allow Backup: <strong>${m.allow_backup ? "true" : "false"}</strong> |
         Native Libraries: <strong>${a.native_libs.length}</strong> |
         Discovery Findings: <strong>${a.findings.length}</strong></p>
      ${a.warnings.length ? `<p class="diff-del">Warnings: ${esc(a.warnings.join("; "))}</p>` : ""}
    </div>
  `;

  document.getElementById("btnExportReport")?.addEventListener("click", () => {
    const blob = new Blob([JSON.stringify(a, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `${m.package || "apk"}-phoenix-report.json`;
    link.click();
    URL.revokeObjectURL(url);
  });
}

function renderManifest(el) {
  const m = state.analysis.manifest;
  const s = m.summary || {};
  el.innerHTML = `
    <div class="panel-box">
      <div class="panel-title">
        <span>AndroidManifest.xml (${m.is_binary ? "Decoded Binary AXML" : "Plain XML"})</span>
        <button class="btn" id="btnDownloadXml">Export XML</button>
      </div>
      <p>Permissions (${(s.permissions || []).length}): <code>${esc((s.permissions || []).join(", ") || "None")}</code></p>
      <p>Exported Components (${(s.exported_components || []).length}): ${esc((s.exported_components || []).map((c) => `${c.type}:${c.name}`).join(", ") || "None")}</p>
      <pre class="code-view">${esc(m.xml || "No AndroidManifest.xml found.")}</pre>
    </div>
  `;
  document.getElementById("btnDownloadXml")?.addEventListener("click", () => {
    const blob = new Blob([m.xml || ""], { type: "application/xml" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "AndroidManifest.xml";
    link.click();
    URL.revokeObjectURL(url);
  });
}

function renderDex(el) {
  const dexList = state.analysis.dex || [];
  const tools = state.health?.tools || {};
  el.innerHTML = `
    <div class="panel-box">
      <div class="panel-title">
        <span>DEX Structure &amp; External Decompilers</span>
        <div style="display:flex;gap:8px;">
          <button class="btn" id="btnRunJadx">Run JADX ${tools.jadx?.available ? "(Installed)" : "(Not in PATH)"}</button>
          <button class="btn" id="btnRunApktool">Run APKTool ${tools.apktool?.available ? "(Installed)" : "(Not in PATH)"}</button>
        </div>
      </div>
      <div id="extToolOut" style="margin-bottom:10px;"></div>
      <input type="search" class="input-text" id="dexSearch" placeholder="Search classes, methods, or strings..." style="width:100%;margin-bottom:10px;" />
      <div id="dexBody"></div>
    </div>
  `;

  const renderDexBody = (q = "") => {
    const ql = q.toLowerCase();
    const html = dexList
      .map((d) => {
        if (d.error) return `<p class="diff-del">${esc(d.name)}: ${esc(d.error)}</p>`;
        const h = d.header || {};
        const classes = (d.classes || []).filter((c) => !ql || c.name.toLowerCase().includes(ql)).slice(0, 120);
        const strings = (d.strings_sample || []).filter((s) => !ql || s.toLowerCase().includes(ql)).slice(0, 80);
        return `
          <div class="panel-box">
            <strong>${esc(d.name)}</strong> (DEX v${esc(h.version)}, ${esc(d.mode)}) —
            Strings: ${h.string_ids_count}, Types: ${h.type_ids_count}, Methods: ${h.method_ids_count}, Classes: ${h.class_defs_count}, Native Methods: ${(d.native_methods || []).length}
            <table class="data-table" style="margin-top:8px;">
              <thead><tr><th>Class</th><th>Superclass</th><th>Methods</th></tr></thead>
              <tbody>
                ${classes.map((c) => `<tr><td><code>${esc(c.name)}</code></td><td>${esc(c.superclass)}</td><td>${c.method_count}</td></tr>`).join("") || '<tr><td colspan="3">No matching classes</td></tr>'}
              </tbody>
            </table>
            ${strings.length ? `<details style="margin-top:8px;"><summary>String Pool Matches (${strings.length})</summary><pre class="code-view">${esc(strings.join("\n"))}</pre></details>` : ""}
          </div>`;
      })
      .join("");
    document.getElementById("dexBody").innerHTML = html || "<p>No DEX files found.</p>";
  };
  renderDexBody();

  document.getElementById("dexSearch")?.addEventListener("input", (e) => renderDexBody(e.target.value));
  document.getElementById("btnRunJadx")?.addEventListener("click", async () => {
    addLog("Invoking JADX CLI...");
    const res = await apiPost(`/api/projects/${state.projectId}/tools/jadx`);
    document.getElementById("extToolOut").innerHTML = `<pre class="code-view">${esc(JSON.stringify(res, null, 2))}</pre>`;
  });
  document.getElementById("btnRunApktool")?.addEventListener("click", async () => {
    addLog("Invoking APKTool CLI...");
    const res = await apiPost(`/api/projects/${state.projectId}/tools/apktool`);
    document.getElementById("extToolOut").innerHTML = `<pre class="code-view">${esc(JSON.stringify(res, null, 2))}</pre>`;
  });
}

function renderResources(el) {
  const r = state.analysis.resources || {};
  const entries = r.entries || [];
  el.innerHTML = `
    <div class="panel-box">
      <div class="panel-title"><span>resources.arsc Inspector</span><span>Global Strings: ${r.strings_count ?? 0} | Entries Parsed: ${entries.length}</span></div>
      <table class="data-table">
        <thead><tr><th>Resource ID</th><th>Type</th><th>Name</th><th>Value</th></tr></thead>
        <tbody>
          ${entries.slice(0, 200).map((e) => `<tr><td><code>${esc(e.id)}</code></td><td>${esc(e.type)}</td><td>${esc(e.name)}</td><td>${esc(e.value)}</td></tr>`).join("") || '<tr><td colspan="4">No resource entries parsed</td></tr>'}
        </tbody>
      </table>
    </div>
  `;
}

function renderNative(el) {
  const libs = state.analysis.native_libs || [];
  el.innerHTML = `
    <div class="panel-box">
      <div class="panel-title"><span>Native ELF Libraries (${libs.length})</span></div>
      <table class="data-table">
        <thead><tr><th>Library</th><th>ABI</th><th>Architecture</th><th>Bits</th><th>Exported Symbols</th></tr></thead>
        <tbody>
          ${libs.map((l) => `<tr><td><code>${esc(l.path)}</code></td><td>${esc(l.abi)}</td><td>${esc(l.architecture || l.error)}</td><td>${l.bits || "-"}</td><td>${esc((l.exported_symbols || []).slice(0, 8).join(", "))}</td></tr>`).join("") || '<tr><td colspan="5">No native .so libraries</td></tr>'}
        </tbody>
      </table>
    </div>
  `;
}

function renderFindings(el) {
  const findings = state.analysis.findings || [];
  el.innerHTML = `
    <div class="panel-box">
      <div class="panel-title"><span>Authorized Modification Discovery (${findings.length} findings)</span></div>
      ${findings.map((f, i) => `
        <div class="panel-box">
          <div style="display:flex;justify-content:space-between;align-items:center;">
            <strong>${esc(f.name)}</strong>
            <span class="badge ${f.impact === "High" ? "badge-high" : f.impact === "Medium" ? "badge-med" : "badge-low"}">${esc(f.category)} · ${esc(f.confidence)}</span>
          </div>
          <div style="color:var(--text-muted);font-size:11px;margin:4px 0;">Location: <code>${esc(f.location)}</code> | Rebuild Required: ${f.rebuild_required ? "Yes" : "No"} | Reversible: ${f.reversible ? "Yes" : "No"}</div>
          <p style="margin:6px 0;">${esc(f.explanation)}</p>
          ${f.suggested_action && f.modification_supported ? `<button class="btn btn-primary btn-apply-finding" data-idx="${i}">Stage Safe Modification</button>` : ""}
        </div>
      `).join("") || "<p>No findings reported.</p>"}
    </div>
  `;

  el.querySelectorAll(".btn-apply-finding").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const f = findings[Number(btn.getAttribute("data-idx"))];
      if (f.suggested_action?.type === "manifest_bool") {
        const { tag, attr, value } = f.suggested_action;
        const res = await apiPost(`/api/projects/${state.projectId}/modify/manifest-bool`, { tag, attr, value });
        addLog(res.summary || res.message);
        alert(res.summary || res.message);
      }
    });
  });
}

async function renderPerformance(el) {
  const data = await apiGet("/api/projects");
  const a = state.analysis;
  el.innerHTML = `
    <div class="grid-cards">
      <div class="card"><div class="card-label">Analysis Time</div><div class="card-val">${a.analysis_time_ms} ms</div></div>
      <div class="card"><div class="card-label">Input APK Size</div><div class="card-val">${formatBytes(a.zip.file_size)}</div></div>
      <div class="card"><div class="card-label">Entries Processed</div><div class="card-val">${a.zip.entry_count}</div></div>
      <div class="card"><div class="card-label">Warnings</div><div class="card-val">${a.warnings.length}</div></div>
    </div>
    <div class="panel-box">
      <div class="panel-title"><span>Rebuild &amp; Signing Benchmarks</span></div>
      <table class="data-table">
        <thead><tr><th>Output APK</th><th>Size</th><th>Rebuild</th><th>Sign</th><th>Scheme</th><th>Verified</th></tr></thead>
        <tbody>
          ${(data.rebuilds || []).map((r) => `<tr><td><code>${esc(r.output_path)}</code></td><td>${formatBytes(r.output_size)}</td><td>${r.rebuild_time_ms} ms</td><td>${r.sign_time_ms} ms</td><td>${esc(r.signature_scheme)}</td><td>${r.verified ? '<span class="badge badge-ok">Verified</span>' : "No"}</td></tr>`).join("") || '<tr><td colspan="6">No rebuilds recorded yet</td></tr>'}
        </tbody>
      </table>
    </div>
  `;
}

async function renderHistory(el) {
  const [data, health] = await Promise.all([apiGet("/api/projects"), apiGet("/api/health")]);
  el.innerHTML = `
    <div class="panel-box">
      <div class="panel-title">
        <span>Recent Projects (${(data.projects || []).length})</span>
        <button class="btn btn-danger" id="btnClearHistory">Clear Local Data</button>
      </div>
      <table class="data-table">
        <thead><tr><th>App / File</th><th>Package</th><th>Size</th><th>SHA-256</th></tr></thead>
        <tbody>
          ${(data.projects || []).map((p) => `<tr><td>${esc(p.app_name || p.filename)}</td><td><code>${esc(p.package_name)}</code></td><td>${formatBytes(p.file_size)}</td><td><code>${esc(p.sha256.slice(0, 16))}...</code></td></tr>`).join("") || '<tr><td colspan="4">No project history</td></tr>'}
        </tbody>
      </table>
    </div>
    <div class="panel-box">
      <div class="panel-title"><span>Settings &amp; External Tools</span></div>
      <p>Output Directory: <input class="input-text" id="txtOutputDir" value="${esc(health.output_dir)}" style="width:420px;" /> <button class="btn" id="btnSaveOutDir">Save</button></p>
      <pre class="code-view">${esc(JSON.stringify(health.tools, null, 2))}</pre>
    </div>
  `;

  document.getElementById("btnSaveOutDir")?.addEventListener("click", async () => {
    const output_dir = document.getElementById("txtOutputDir").value;
    await apiPost("/api/settings/output-dir", { output_dir });
    addLog(`Output directory updated to ${output_dir}`);
  });
  document.getElementById("btnClearHistory")?.addEventListener("click", async () => {
    await apiPost("/api/history/clear");
    addLog("Cleared local project history and SQLite cache.");
    renderHistory(el);
  });
}
