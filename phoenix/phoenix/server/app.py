"""Local ThreadingHTTPServer REST API and static UI server for Phoenix APK Workbench."""

from __future__ import annotations

import base64
import json
import mimetypes
import shutil
import time
import uuid
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from ..config import OUTPUT_DIR, PROJECTS_DIR, ROOT_DIR, detect_external_tools
from ..core.analyzer import run_full_analysis
from ..core.external_tools import run_apktool_decode, run_jadx_decompile
from ..core.modifier import ModificationSession
from ..core.signer import sign_apk, verify_apk_signature
from ..core.zip_engine import compute_sha256, rebuild_apk, read_entry_bytes
from ..db import PhoenixDB
from ..tasks import TaskManager

UI_DIR = ROOT_DIR / "phoenix" / "ui"


class WorkbenchState:
    def __init__(self) -> None:
        self.db = PhoenixDB()
        self.tasks = TaskManager(max_workers=4)
        self.sessions: dict[str, ModificationSession] = {}
        self.analyses: dict[str, dict[str, Any]] = {}
        self.output_dir: Path = OUTPUT_DIR

    def get_session(self, project_id: str) -> ModificationSession:
        if project_id not in self.sessions:
            proj = self.db.get_project(project_id)
            if not proj:
                raise FileNotFoundError(f"Project {project_id} not found")
            self.sessions[project_id] = ModificationSession(project_id, Path(proj["working_copy_path"]))
        return self.sessions[project_id]


STATE = WorkbenchState()


class PhoenixHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress noisy stdout HTTP logs
        pass

    def _send_json(self, payload: Any, status: int = 200) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        return json.loads(raw.decode("utf-8"))

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        try:
            if path == "/api/health":
                return self._send_json({"ok": True, "tools": detect_external_tools(), "output_dir": str(STATE.output_dir)})
            if path == "/api/projects":
                return self._send_json({"projects": STATE.db.list_projects(), "rebuilds": STATE.db.list_rebuilds()})
            if path == "/api/tasks":
                return self._send_json({"tasks": STATE.tasks.list_all()})
            if path.startswith("/api/tasks/"):
                tid = path.split("/")[-1]
                t = STATE.tasks.get(tid)
                return self._send_json(t.to_dict() if t else {"error": "Task not found"}, 200 if t else 404)
            if path.startswith("/api/projects/") and path.endswith("/analysis"):
                pid = path.split("/")[3]
                if pid in STATE.analyses:
                    return self._send_json(STATE.analyses[pid])
                proj = STATE.db.get_project(pid)
                if proj:
                    cached = STATE.db.get_cached_analysis(proj["sha256"])
                    if cached:
                        STATE.analyses[pid] = cached["report"]
                        return self._send_json(cached["report"])
                return self._send_json({"error": "Analysis not ready"}, 404)
            if path.startswith("/api/projects/") and path.endswith("/entry"):
                pid = path.split("/")[3]
                entry = qs.get("path", [""])[0]
                session = STATE.get_session(pid)
                raw = session.get_current_entry_bytes(entry)
                is_binary = b"\x00" in raw[:512]
                return self._send_json({
                    "path": entry,
                    "size": len(raw),
                    "is_binary": is_binary,
                    "text": "" if is_binary else raw[:250_000].decode("utf-8", errors="replace"),
                    "base64": base64.b64encode(raw[:500_000]).decode("ascii") if is_binary else "",
                })
            if path.startswith("/api/projects/") and path.endswith("/modifications"):
                pid = path.split("/")[3]
                session = STATE.get_session(pid)
                return self._send_json({
                    "staged": session.status(),
                    "history": STATE.db.list_modifications(pid),
                })

            # Static UI serving
            rel = "index.html" if path == "/" else path.lstrip("/")
            file_path = (UI_DIR / rel).resolve()
            if not str(file_path).startswith(str(UI_DIR.resolve())) or not file_path.is_file():
                self.send_error(HTTPStatus.NOT_FOUND, "Not found")
                return
            mime, _ = mimetypes.guess_type(str(file_path))
            data = file_path.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", mime or "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except Exception as exc:
            self._send_json({"error": str(exc)}, 500)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        try:
            if path == "/api/import":
                body = self._read_json()
                filename = Path(body.get("filename", "app.apk")).name
                b64 = body.get("data_base64", "")
                local_path = body.get("local_path", "")
                header_only_dex = bool(body.get("header_only_dex", False))

                project_id = uuid.uuid4().hex[:12]
                proj_dir = PROJECTS_DIR / project_id
                proj_dir.mkdir(parents=True, exist_ok=True)
                working_copy = proj_dir / filename

                if local_path and Path(local_path).is_file():
                    shutil.copy2(local_path, working_copy)
                    orig_path = local_path
                elif b64:
                    working_copy.write_bytes(base64.b64decode(b64))
                    orig_path = f"uploaded://{filename}"
                else:
                    return self._send_json({"error": "No APK data or valid local_path provided."}, 400)

                sha = compute_sha256(working_copy)
                file_size = working_copy.stat().st_size

                def _analyze_task(task: Any) -> dict[str, Any]:
                    cached = STATE.db.get_cached_analysis(sha)
                    if cached and not header_only_dex:
                        task.log("Loaded analysis from SHA-256 SQLite cache.")
                        report = cached["report"]
                        cached_hit = True
                    else:
                        report = run_full_analysis(working_copy, task=task, header_only_dex=header_only_dex)
                        if not header_only_dex:
                            STATE.db.save_cached_analysis(sha, report, report["analysis_time_ms"])
                        cached_hit = False

                    summary = (report.get("manifest") or {}).get("summary") or {}
                    STATE.db.upsert_project({
                        "id": project_id,
                        "sha256": sha,
                        "filename": filename,
                        "original_path": orig_path,
                        "working_copy_path": str(working_copy),
                        "package_name": summary.get("package", ""),
                        "app_name": summary.get("app_name", "") or filename,
                        "version_name": summary.get("version_name", ""),
                        "version_code": summary.get("version_code"),
                        "min_sdk": summary.get("min_sdk"),
                        "target_sdk": summary.get("target_sdk"),
                        "file_size": file_size,
                    })
                    STATE.analyses[project_id] = report
                    return {"project_id": project_id, "cached": cached_hit, "analysis_time_ms": report["analysis_time_ms"]}

                task = STATE.tasks.submit(f"Analyze {filename}", _analyze_task)
                return self._send_json({"project_id": project_id, "task_id": task.id})

            if path.startswith("/api/tasks/") and path.endswith("/cancel"):
                tid = path.split("/")[3]
                return self._send_json({"cancelled": STATE.tasks.cancel(tid)})

            if path.startswith("/api/projects/") and path.endswith("/modify/manifest-bool"):
                pid = path.split("/")[3]
                body = self._read_json()
                session = STATE.get_session(pid)
                res = session.stage_manifest_boolean(body["tag"], body["attr"], bool(body["value"]))
                if res.get("modified"):
                    STATE.db.add_modification(pid, "AndroidManifest.xml", "manifest_patch", res["summary"])
                return self._send_json(res)

            if path.startswith("/api/projects/") and path.endswith("/modify/replace"):
                pid = path.split("/")[3]
                body = self._read_json()
                session = STATE.get_session(pid)
                res = session.stage_file_replacement(body["entry_path"], body["data_base64"], body.get("summary", ""))
                STATE.db.add_modification(pid, body["entry_path"], "replace", res["summary"])
                return self._send_json(res)

            if path.startswith("/api/projects/") and path.endswith("/modify/remove"):
                pid = path.split("/")[3]
                body = self._read_json()
                session = STATE.get_session(pid)
                res = session.stage_removal(body["entry_path"])
                STATE.db.add_modification(pid, body["entry_path"], "remove", res["summary"])
                return self._send_json(res)

            if path.startswith("/api/projects/") and path.endswith("/modify/undo"):
                pid = path.split("/")[3]
                item = STATE.get_session(pid).undo()
                return self._send_json({"undone": item.summary if item else None})

            if path.startswith("/api/projects/") and path.endswith("/modify/redo"):
                pid = path.split("/")[3]
                item = STATE.get_session(pid).redo()
                return self._send_json({"redone": item.summary if item else None})

            if path.startswith("/api/projects/") and path.endswith("/modify/restore"):
                pid = path.split("/")[3]
                body = self._read_json()
                count = STATE.get_session(pid).restore_entry(body["entry_path"])
                return self._send_json({"restored_edits": count})

            if path.startswith("/api/projects/") and path.endswith("/rebuild"):
                pid = path.split("/")[3]
                body = self._read_json()
                do_sign = bool(body.get("sign", True))
                proj = STATE.db.get_project(pid)
                if not proj:
                    return self._send_json({"error": "Project not found"}, 404)
                session = STATE.get_session(pid)
                out_dir = Path(body.get("output_dir") or STATE.output_dir)
                stem = Path(proj["filename"]).stem
                out_apk = out_dir / f"{stem}_phoenix_mod_{int(time.time())}.apk"

                def _rebuild_task(task: Any) -> dict[str, Any]:
                    t0 = time.perf_counter()
                    replacements, removals = session.compile_changes()
                    rb = rebuild_apk(
                        Path(proj["working_copy_path"]),
                        out_apk,
                        replacements=replacements,
                        removals=removals,
                        strip_v1_signature=do_sign,
                        progress_cb=lambda p, m: task.update(p * 0.75, m),
                    )
                    rb_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                    sign_res = {"signed": False, "scheme": "unsigned", "sign_time_ms": 0.0, "verified": False}
                    if do_sign:
                        task.update(82.0, "Signing rebuilt APK")
                        sign_res = sign_apk(out_apk)
                    verify_res = verify_apk_signature(out_apk) if do_sign else {"verified": False}
                    STATE.db.add_rebuild({
                        "project_id": pid,
                        "output_path": str(out_apk),
                        "signed": sign_res["signed"],
                        "signature_scheme": sign_res["scheme"],
                        "verified": verify_res.get("verified", False),
                        "rebuild_time_ms": rb_ms,
                        "sign_time_ms": sign_res["sign_time_ms"],
                        "output_size": out_apk.stat().st_size,
                        "notes": sign_res.get("identity_warning", ""),
                    })
                    return {
                        "rebuild": rb,
                        "rebuild_time_ms": rb_ms,
                        "signing": sign_res,
                        "verification": verify_res,
                    }

                task = STATE.tasks.submit(f"Rebuild & Sign {proj['filename']}", _rebuild_task)
                return self._send_json({"task_id": task.id})

            if path.startswith("/api/projects/") and path.endswith("/tools/jadx"):
                pid = path.split("/")[3]
                proj = STATE.db.get_project(pid)
                if not proj:
                    return self._send_json({"error": "Project not found"}, 404)
                res = run_jadx_decompile(Path(proj["working_copy_path"]), PROJECTS_DIR / pid / "jadx_out")
                return self._send_json(res)

            if path.startswith("/api/projects/") and path.endswith("/tools/apktool"):
                pid = path.split("/")[3]
                proj = STATE.db.get_project(pid)
                if not proj:
                    return self._send_json({"error": "Project not found"}, 404)
                res = run_apktool_decode(Path(proj["working_copy_path"]), PROJECTS_DIR / pid / "apktool_out")
                return self._send_json(res)

            if path == "/api/settings/output-dir":
                body = self._read_json()
                new_dir = Path(body["output_dir"])
                new_dir.mkdir(parents=True, exist_ok=True)
                STATE.output_dir = new_dir
                return self._send_json({"output_dir": str(STATE.output_dir)})

            if path == "/api/history/clear":
                STATE.db.clear_all_data()
                STATE.sessions.clear()
                STATE.analyses.clear()
                return self._send_json({"cleared": True})

            self._send_json({"error": f"Unknown endpoint: {path}"}, 404)
        except Exception as exc:
            self._send_json({"error": str(exc)}, 500)


def start_server(host: str = "127.0.0.1", port: int = 0) -> tuple[ThreadingHTTPServer, int]:
    server = ThreadingHTTPServer((host, port), PhoenixHandler)
    actual_port = server.server_address[1]
    return server, actual_port
