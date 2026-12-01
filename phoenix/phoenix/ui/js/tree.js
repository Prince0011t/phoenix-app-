// Searchable APK archive tree

import { apiGet } from "./api.js";
import { state, addLog } from "./state.js";

export function renderTree(filterText = "") {
  const container = document.getElementById("treeList");
  if (!state.analysis || !state.analysis.zip) {
    container.innerHTML = `<div class="empty-muted">No APK loaded</div>`;
    return;
  }
  const q = filterText.trim().toLowerCase();
  const entries = state.analysis.zip.entries.filter((e) => !q || e.name.toLowerCase().includes(q));
  if (!entries.length) {
    container.innerHTML = `<div class="empty-muted">No matching entries</div>`;
    return;
  }
  container.innerHTML = entries
    .slice(0, 600)
    .map(
      (e) => `
      <div class="tree-item" data-entry="${e.name}" title="${e.name} (${e.compression})">
        <span>${e.name}</span>
        <span class="tree-size">${formatBytes(e.uncompressed_size)}</span>
      </div>`
    )
    .join("");

  container.querySelectorAll(".tree-item").forEach((el) => {
    el.addEventListener("click", async () => {
      const entryPath = el.getAttribute("data-entry");
      state.selectedEntry = entryPath;
      addLog(`Inspecting entry: ${entryPath}`);
      try {
        const data = await apiGet(`/api/projects/${state.projectId}/entry?path=${encodeURIComponent(entryPath)}`);
        window.dispatchEvent(new CustomEvent("phoenix:entry-loaded", { detail: data }));
      } catch (err) {
        addLog(`Error reading ${entryPath}: ${err.message}`);
      }
    });
  });
}

export function formatBytes(bytes) {
  if (bytes == null) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}
