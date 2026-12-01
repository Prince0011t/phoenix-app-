// Backend REST API client

export async function apiGet(url) {
  const res = await fetch(url);
  if (!res.ok) {
    const err = await res.json().catch(() => ({ error: res.statusText }));
    throw new Error(err.error || res.statusText);
  }
  return res.json();
}

export async function apiPost(url, body = {}) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ error: res.statusText }));
    throw new Error(err.error || res.statusText);
  }
  return res.json();
}

export async function pollTask(taskId, onProgress, intervalMs = 350) {
  while (true) {
    const t = await apiGet(`/api/tasks/${taskId}`);
    if (onProgress) onProgress(t);
    if (["completed", "failed", "cancelled"].includes(t.status)) {
      return t;
    }
    await new Promise((r) => setTimeout(r, intervalMs));
  }
}
