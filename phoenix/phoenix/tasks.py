"""Background task manager with ThreadPoolExecutor, progress reporting, and cancellation."""

from __future__ import annotations

import threading
import time
import traceback
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable


class TaskCancelled(Exception):
    """Raised when a running task is cancelled by the user."""


@dataclass
class TaskInfo:
    id: str
    name: str
    status: str = "queued"  # queued | running | completed | failed | cancelled
    progress: float = 0.0
    stage: str = "Queued"
    logs: list[str] = field(default_factory=list)
    result: Any = None
    error: dict[str, str] | None = None
    created_at: float = field(default_factory=time.time)
    finished_at: float | None = None
    cancel_event: threading.Event = field(default_factory=threading.Event)

    def log(self, message: str) -> None:
        ts = time.strftime("%H:%M:%S")
        self.logs.append(f"[{ts}] {message}")
        if len(self.logs) > 500:
            self.logs = self.logs[-500:]

    def update(self, progress: float, stage: str) -> None:
        if self.cancel_event.is_set():
            raise TaskCancelled("Task was cancelled by user.")
        self.progress = max(0.0, min(100.0, progress))
        self.stage = stage

    def check_cancelled(self) -> None:
        if self.cancel_event.is_set():
            raise TaskCancelled("Task was cancelled by user.")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "status": self.status,
            "progress": round(self.progress, 1),
            "stage": self.stage,
            "logs": self.logs[-100:],
            "result": self.result,
            "error": self.error,
            "created_at": self.created_at,
            "finished_at": self.finished_at,
        }


class TaskManager:
    """Manages background APK analysis, rebuild, and signing tasks."""

    def __init__(self, max_workers: int = 4) -> None:
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="phoenix-worker")
        self._tasks: dict[str, TaskInfo] = {}
        self._lock = threading.Lock()

    def submit(self, name: str, fn: Callable[[TaskInfo], Any]) -> TaskInfo:
        task_id = uuid.uuid4().hex[:12]
        task = TaskInfo(id=task_id, name=name)
        with self._lock:
            self._tasks[task_id] = task

        def _runner() -> None:
            task.status = "running"
            task.log(f"Started: {name}")
            try:
                res = fn(task)
                if task.cancel_event.is_set():
                    task.status = "cancelled"
                    task.stage = "Cancelled"
                else:
                    task.result = res
                    task.progress = 100.0
                    task.status = "completed"
                    task.stage = "Completed"
                    task.log(f"Completed: {name}")
            except TaskCancelled:
                task.status = "cancelled"
                task.stage = "Cancelled"
                task.log(f"Cancelled: {name}")
            except Exception as exc:
                task.status = "failed"
                task.stage = "Failed"
                task.error = {
                    "what": str(exc),
                    "stage": task.stage,
                    "why": type(exc).__name__,
                    "next": "Inspect the task logs and verify the APK or external tool configuration.",
                    "traceback": traceback.format_exc(),
                }
                task.log(f"ERROR: {exc}")
            finally:
                task.finished_at = time.time()

        self._executor.submit(_runner)
        return task

    def get(self, task_id: str) -> TaskInfo | None:
        with self._lock:
            return self._tasks.get(task_id)

    def list_all(self) -> list[dict[str, Any]]:
        with self._lock:
            return [t.to_dict() for t in sorted(self._tasks.values(), key=lambda x: x.created_at, reverse=True)[:30]]

    def cancel(self, task_id: str) -> bool:
        task = self.get(task_id)
        if not task:
            return False
        task.cancel_event.set()
        task.log("Cancellation requested by user.")
        return True
