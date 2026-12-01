"""SQLite persistence for project history, SHA-256 analysis cache, changelogs, and benchmarks."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from .config import DB_PATH


class PhoenixDB:
    """Thread-safe SQLite manager for Phoenix APK Workbench."""

    def __init__(self, db_path: Path = DB_PATH) -> None:
        self.db_path = db_path
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS projects (
                    id TEXT PRIMARY KEY,
                    sha256 TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    original_path TEXT NOT NULL,
                    working_copy_path TEXT NOT NULL,
                    package_name TEXT,
                    app_name TEXT,
                    version_name TEXT,
                    version_code INTEGER,
                    min_sdk INTEGER,
                    target_sdk INTEGER,
                    file_size INTEGER,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS analysis_cache (
                    sha256 TEXT PRIMARY KEY,
                    report_json TEXT NOT NULL,
                    analysis_time_ms REAL NOT NULL,
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS modifications (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    project_id TEXT NOT NULL,
                    entry_path TEXT NOT NULL,
                    action TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    before_preview TEXT,
                    after_preview TEXT,
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS rebuilds (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    project_id TEXT NOT NULL,
                    output_path TEXT NOT NULL,
                    signed INTEGER NOT NULL,
                    signature_scheme TEXT,
                    verified INTEGER NOT NULL,
                    rebuild_time_ms REAL NOT NULL,
                    sign_time_ms REAL NOT NULL,
                    output_size INTEGER NOT NULL,
                    notes TEXT,
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )

    def upsert_project(self, proj: dict[str, Any]) -> None:
        now = time.time()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO projects (
                    id, sha256, filename, original_path, working_copy_path,
                    package_name, app_name, version_name, version_code,
                    min_sdk, target_sdk, file_size, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    package_name=excluded.package_name,
                    app_name=excluded.app_name,
                    version_name=excluded.version_name,
                    version_code=excluded.version_code,
                    min_sdk=excluded.min_sdk,
                    target_sdk=excluded.target_sdk,
                    updated_at=excluded.updated_at
                """,
                (
                    proj["id"],
                    proj["sha256"],
                    proj["filename"],
                    proj["original_path"],
                    proj["working_copy_path"],
                    proj.get("package_name", ""),
                    proj.get("app_name", ""),
                    proj.get("version_name", ""),
                    proj.get("version_code"),
                    proj.get("min_sdk"),
                    proj.get("target_sdk"),
                    proj.get("file_size", 0),
                    now,
                    now,
                ),
            )

    def list_projects(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM projects ORDER BY updated_at DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def get_project(self, project_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
            return dict(row) if row else None

    def get_cached_analysis(self, sha256: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT report_json, analysis_time_ms, created_at FROM analysis_cache WHERE sha256 = ?",
                (sha256,),
            ).fetchone()
            if not row:
                return None
            return {
                "report": json.loads(row["report_json"]),
                "analysis_time_ms": row["analysis_time_ms"],
                "cached_at": row["created_at"],
            }

    def save_cached_analysis(self, sha256: str, report: dict[str, Any], analysis_time_ms: float) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO analysis_cache (sha256, report_json, analysis_time_ms, created_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(sha256) DO UPDATE SET
                    report_json=excluded.report_json,
                    analysis_time_ms=excluded.analysis_time_ms,
                    created_at=excluded.created_at
                """,
                (sha256, json.dumps(report), analysis_time_ms, time.time()),
            )

    def add_modification(
        self,
        project_id: str,
        entry_path: str,
        action: str,
        summary: str,
        before_preview: str = "",
        after_preview: str = "",
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO modifications (
                    project_id, entry_path, action, summary, before_preview, after_preview, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (project_id, entry_path, action, summary, before_preview[:4000], after_preview[:4000], time.time()),
            )

    def list_modifications(self, project_id: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM modifications WHERE project_id = ? ORDER BY id DESC",
                (project_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def add_rebuild(self, record: dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO rebuilds (
                    project_id, output_path, signed, signature_scheme, verified,
                    rebuild_time_ms, sign_time_ms, output_size, notes, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["project_id"],
                    record["output_path"],
                    1 if record.get("signed") else 0,
                    record.get("signature_scheme", ""),
                    1 if record.get("verified") else 0,
                    record.get("rebuild_time_ms", 0.0),
                    record.get("sign_time_ms", 0.0),
                    record.get("output_size", 0),
                    record.get("notes", ""),
                    time.time(),
                ),
            )

    def list_rebuilds(self, project_id: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if project_id:
                rows = conn.execute(
                    "SELECT * FROM rebuilds WHERE project_id = ? ORDER BY id DESC LIMIT ?",
                    (project_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM rebuilds ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    def clear_all_data(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                DELETE FROM projects;
                DELETE FROM analysis_cache;
                DELETE FROM modifications;
                DELETE FROM rebuilds;
                """
            )
