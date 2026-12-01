// Central client-side workbench state

export const state = {
  advancedMode: false,
  activeTab: "overview",
  projectId: null,
  analysis: null,
  health: null,
  activeTaskId: null,
  selectedEntry: null,
  logs: [],
};

export function addLog(msg) {
  const ts = new Date().toLocaleTimeString();
  state.logs.push(`[${ts}] ${msg}`);
  if (state.logs.length > 300) state.logs.shift();
  const el = document.getElementById("logBody");
  if (el) {
    el.textContent = state.logs.join("\n");
    el.scrollTop = el.scrollHeight;
  }
}
