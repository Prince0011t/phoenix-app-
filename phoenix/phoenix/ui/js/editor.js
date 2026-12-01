// Split-pane Modification Workspace: Manifest toggles, file replacement, undo/redo, and diffs

import { apiGet, apiPost } from "./api.js";
import { state, addLog } from "./state.js";

function esc(s) {
  return String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

export async function renderWorkspace() {
  const container = document.getElementById("tabContent");
  if (!state.projectId) return;
  const mods = await apiGet(`/api/projects/${state.projectId}/modifications`);
  const staged = mods.staged;

  container.innerHTML = `
    <div class="panel-box">
      <div class="panel-title">
        <span>Modification Workspace (${staged.staged_count} staged)</span>
        <div style="display:flex;gap:8px;">
          <button class="btn" id="btnUndo" ${staged.can_undo ? "" : "disabled"}>Undo</button>
          <button class="btn" id="btnRedo" ${staged.can_redo ? "" : "disabled"}>Redo</button>
        </div>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;">
        <button class="btn" id="btnSetDebugTrue">Manifest: debuggable=true</button>
        <button class="btn" id="btnSetDebugFalse">Manifest: debuggable=false</button>
        <button class="btn" id="btnSetBackupFalse">Manifest: allowBackup=false</button>
        <label class="btn">Replace/Add Entry... <input type="file" id="replaceFileInput" hidden /></label>
        <input class="input-text" id="replaceEntryPath" placeholder="Target APK path (e.g. assets/config.json)" style="width:260px;" value="${esc(state.selectedEntry || "assets/config.json")}" />
      </div>
    </div>

    <div class="split-pane">
      <div class="panel-box">
        <div class="panel-title"><span>Staged Changes</span></div>
        ${staged.changes.map((c) => `
          <div style="border-bottom:1px solid var(--border);padding:6px 0;display:flex;justify-content:space-between;align-items:center;">
            <div><strong>${esc(c.entry_path)}</strong><div style="color:var(--text-muted);font-size:11px;">${esc(c.summary)}</div></div>
            <button class="btn btn-restore" data-entry="${esc(c.entry_path)}">Restore</button>
          </div>
        `).join("") || '<div class="empty-muted">No staged modifications</div>'}
      </div>
      <div class="panel-box">
        <div class="panel-title"><span>Before / After Preview</span></div>
        <pre class="code-view" id="diffPreview">${staged.changes.length && staged.changes[staged.changes.length - 1].after_text ? esc(staged.changes[staged.changes.length - 1].after_text.slice(0, 3000)) : "Select or stage a modification to preview."}</pre>
      </div>
    </div>
  `;

  document.getElementById("btnUndo")?.addEventListener("click", async () => {
    const r = await apiPost(`/api/projects/${state.projectId}/modify/undo`);
    addLog(`Undo: ${r.undone || "nothing"}`);
    renderWorkspace();
  });
  document.getElementById("btnRedo")?.addEventListener("click", async () => {
    const r = await apiPost(`/api/projects/${state.projectId}/modify/redo`);
    addLog(`Redo: ${r.redone || "nothing"}`);
    renderWorkspace();
  });
  document.getElementById("btnSetDebugTrue")?.addEventListener("click", () => patchBool("application", "debuggable", true));
  document.getElementById("btnSetDebugFalse")?.addEventListener("click", () => patchBool("application", "debuggable", false));
  document.getElementById("btnSetBackupFalse")?.addEventListener("click", () => patchBool("application", "allowBackup", false));

  document.getElementById("replaceFileInput")?.addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    const entryPath = document.getElementById("replaceEntryPath").value.trim();
    if (!file || !entryPath) return;
    const buf = await file.arrayBuffer();
    const b64 = btoa(String.fromCharCode(...new Uint8Array(buf)));
    const res = await apiPost(`/api/projects/${state.projectId}/modify/replace`, { entry_path: entryPath, data_base64: b64 });
    addLog(res.summary);
    renderWorkspace();
  });

  container.querySelectorAll(".btn-restore").forEach((b) => {
    b.addEventListener("click", async () => {
      const entry_path = b.getAttribute("data-entry");
      await apiPost(`/api/projects/${state.projectId}/modify/restore`, { entry_path });
      addLog(`Restored original ${entry_path}`);
      renderWorkspace();
    });
  });
}

async function patchBool(tag, attr, value) {
  const res = await apiPost(`/api/projects/${state.projectId}/modify/manifest-bool`, { tag, attr, value });
  addLog(res.summary || res.message);
  if (!res.modified) alert(res.message);
  renderWorkspace();
}
