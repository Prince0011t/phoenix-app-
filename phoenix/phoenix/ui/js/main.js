// Main workbench controller: drag-drop import, task polling, rebuild/sign, shortcuts

import { apiGet, apiPost, pollTask } from "./api.js";
import { state, addLog } from "./state.js";
import { renderTree } from "./tree.js";
import { renderActiveTab } from "./panels.js";
import { renderWorkspace } from "./editor.js";

function setStatus(text, busy = false, progress = null, isErr = false) {
  document.getElementById("statusText").textContent = text;
  const dot = document.getElementById("statusDot");
  dot.className = "status-dot" + (busy ? " busy" : isErr ? " err" : "");
  const wrap = document.getElementById("progressWrap");
  if (progress != null) {
    wrap.hidden = false;
    document.getElementById("progressFill").style.width = `${progress}%`;
    document.getElementById("progressPct").textContent = `${Math.round(progress)}%`;
  } else {
    wrap.hidden = true;
  }
}

async function importApkFile(file) {
  if (!file) return;
  addLog(`Importing ${file.name} (${file.size} bytes)...`);
  setStatus(`Uploading ${file.name}...`, true, 5);
  const buf = await file.arrayBuffer();
  const bytes = new Uint8Array(buf);
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  const b64 = btoa(bin);
  const headerOnly = document.getElementById("chkHeaderOnlyDex")?.checked || false;

  const { project_id, task_id } = await apiPost("/api/import", {
    filename: file.name,
    data_base64: b64,
    header_only_dex: headerOnly,
  });
  state.projectId = project_id;
  state.activeTaskId = task_id;
  document.getElementById("btnCancelTask").hidden = false;

  const done = await pollTask(task_id, (t) => {
    setStatus(`${t.stage}`, t.status === "running", t.progress, t.status === "failed");
  });
  document.getElementById("btnCancelTask").hidden = true;

  if (done.status === "completed") {
    state.analysis = await apiGet(`/api/projects/${project_id}/analysis`);
    document.getElementById("btnRebuild").disabled = false;
    renderTree();
    renderActiveTab();
    addLog(`Analysis ready for ${file.name} (${done.result.analysis_time_ms} ms).`);
    setStatus(`Loaded ${file.name}`, false, null);
  } else if (done.status === "failed") {
    addLog(`Analysis failed: ${done.error?.what}`);
    setStatus(`Analysis failed: ${done.error?.what}`, false, null, true);
  } else {
    setStatus("Task cancelled", false, null);
  }
}

async function init() {
  state.health = await apiGet("/api/health").catch(() => null);
  document.body.classList.add("beginner-mode");

  document.getElementById("modeToggle").addEventListener("change", (e) => {
    state.advancedMode = e.target.checked;
    document.body.classList.toggle("beginner-mode", !state.advancedMode);
    document.getElementById("modeLabel").textContent = state.advancedMode ? "Advanced Mode" : "Beginner Mode";
  });

  const fileInput = document.getElementById("fileInput");
  document.getElementById("btnBrowse").addEventListener("click", () => fileInput.click());
  document.getElementById("btnDropBrowse").addEventListener("click", () => fileInput.click());
  fileInput.addEventListener("change", (e) => importApkFile(e.target.files?.[0]));

  const dz = document.getElementById("dropZone");
  dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("dragover"); });
  dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
  dz.addEventListener("drop", (e) => {
    e.preventDefault();
    dz.classList.remove("dragover");
    importApkFile(e.dataTransfer.files?.[0]);
  });

  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.activeTab = btn.getAttribute("data-tab");
      renderActiveTab();
    });
  });

  document.getElementById("treeSearch").addEventListener("input", (e) => renderTree(e.target.value));
  document.getElementById("btnClearLogs").addEventListener("click", () => {
    state.logs = [];
    document.getElementById("logBody").textContent = "";
  });

  document.getElementById("btnCancelTask").addEventListener("click", async () => {
    if (state.activeTaskId) await apiPost(`/api/tasks/${state.activeTaskId}/cancel`);
  });

  document.getElementById("btnRebuild").addEventListener("click", async () => {
    if (!state.projectId) return;
    const { task_id } = await apiPost(`/api/projects/${state.projectId}/rebuild`, { sign: true });
    state.activeTaskId = task_id;
    document.getElementById("btnCancelTask").hidden = false;
    const done = await pollTask(task_id, (t) => setStatus(t.stage, t.status === "running", t.progress));
    document.getElementById("btnCancelTask").hidden = true;
    if (done.status === "completed") {
      const out = done.result.rebuild.output_path;
      const verified = done.result.verification?.verified;
      addLog(`Rebuilt & signed APK: ${out} (verified=${verified})`);
      setStatus(`Rebuilt: ${out}`, false, null);
      alert(`APK Rebuilt & Signed!\nOutput: ${out}\nVerified: ${verified}\n\n${done.result.signing.identity_warning || ""}`);
    } else {
      addLog(`Rebuild failed: ${done.error?.what}`);
      setStatus(`Rebuild failed`, false, null, true);
    }
  });

  window.addEventListener("phoenix:render-workspace", renderWorkspace);
  window.addEventListener("phoenix:entry-loaded", (e) => {
    const d = e.detail;
    const tab = document.getElementById("tabContent");
    tab.hidden = false;
    tab.innerHTML = `<div class="panel-box"><div class="panel-title"><span>Entry: ${d.path} (${d.size} bytes)</span></div><pre class="code-view">${d.is_binary ? "[Binary file — " + d.size + " bytes]" : d.text.replace(/</g, "&lt;")}</pre></div>`;
  });

  addLog("Phoenix APK Workbench initialized.");
}

init();
