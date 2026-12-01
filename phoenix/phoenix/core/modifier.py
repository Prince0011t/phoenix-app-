"""Modification Workspace: staged working-copy edits, undo/redo stack, diffing, and restore."""

from __future__ import annotations

import base64
import difflib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .axml import parse_axml, patch_axml_boolean_attribute
from .zip_engine import read_entry_bytes


@dataclass
class StagedEdit:
    entry_path: str
    action: str  # replace | add | remove | manifest_patch
    summary: str
    data: bytes | None = None
    before_text: str = ""
    after_text: str = ""


class ModificationSession:
    """Manages staged APK modifications on a working copy with undo/redo and diffs."""

    def __init__(self, project_id: str, working_apk: Path) -> None:
        self.project_id = project_id
        self.working_apk = working_apk
        self.undo_stack: list[StagedEdit] = []
        self.redo_stack: list[StagedEdit] = []

    def stage_edit(self, edit: StagedEdit) -> None:
        self.undo_stack.append(edit)
        self.redo_stack.clear()

    def undo(self) -> StagedEdit | None:
        if not self.undo_stack:
            return None
        item = self.undo_stack.pop()
        self.redo_stack.append(item)
        return item

    def redo(self) -> StagedEdit | None:
        if not self.redo_stack:
            return None
        item = self.redo_stack.pop()
        self.undo_stack.append(item)
        return item

    def restore_entry(self, entry_path: str) -> int:
        before_len = len(self.undo_stack)
        self.undo_stack = [e for e in self.undo_stack if e.entry_path != entry_path]
        self.redo_stack = [e for e in self.redo_stack if e.entry_path != entry_path]
        return before_len - len(self.undo_stack)

    def clear_all(self) -> None:
        self.undo_stack.clear()
        self.redo_stack.clear()

    def compile_changes(self) -> tuple[dict[str, bytes], set[str]]:
        """Compile active staged edits into (replacements, removals) for rebuild_apk."""
        replacements: dict[str, bytes] = {}
        removals: set[str] = set()
        for edit in self.undo_stack:
            if edit.action == "remove":
                replacements.pop(edit.entry_path, None)
                removals.add(edit.entry_path)
            elif edit.data is not None:
                removals.discard(edit.entry_path)
                replacements[edit.entry_path] = edit.data
        return replacements, removals

    def get_current_entry_bytes(self, entry_path: str) -> bytes:
        replacements, removals = self.compile_changes()
        if entry_path in removals:
            raise FileNotFoundError(f"Entry {entry_path} is staged for removal.")
        if entry_path in replacements:
            return replacements[entry_path]
        return read_entry_bytes(self.working_apk, entry_path)

    def stage_manifest_boolean(self, tag: str, attr: str, value: bool) -> dict[str, Any]:
        current_bytes = self.get_current_entry_bytes("AndroidManifest.xml")
        before_xml = parse_axml(current_bytes)["xml"]
        patched_bytes, modified = patch_axml_boolean_attribute(current_bytes, tag, attr, value)
        if not modified:
            return {
                "modified": False,
                "message": f"Attribute android:{attr} on <{tag}> was not found as a binary boolean attribute in AndroidManifest.xml.",
            }
        after_xml = parse_axml(patched_bytes)["xml"]
        diff_lines = list(
            difflib.unified_diff(
                before_xml.splitlines(),
                after_xml.splitlines(),
                fromfile="before/AndroidManifest.xml",
                tofile="after/AndroidManifest.xml",
                lineterm="",
            )
        )
        edit = StagedEdit(
            entry_path="AndroidManifest.xml",
            action="manifest_patch",
            summary=f"Set <{tag} android:{attr}=\"{str(value).lower()}\">",
            data=patched_bytes,
            before_text=before_xml,
            after_text=after_xml,
        )
        self.stage_edit(edit)
        return {
            "modified": True,
            "summary": edit.summary,
            "diff": "\n".join(diff_lines),
        }

    def stage_file_replacement(self, entry_path: str, data_b64: str, summary: str = "") -> dict[str, Any]:
        new_bytes = base64.b64decode(data_b64)
        before_preview = ""
        after_preview = ""
        try:
            old_bytes = self.get_current_entry_bytes(entry_path)
            if len(old_bytes) < 200_000 and b"\x00" not in old_bytes[:512]:
                before_preview = old_bytes.decode("utf-8", errors="replace")[:4000]
        except Exception:
            pass
        if len(new_bytes) < 200_000 and b"\x00" not in new_bytes[:512]:
            after_preview = new_bytes.decode("utf-8", errors="replace")[:4000]

        edit = StagedEdit(
            entry_path=entry_path,
            action="replace",
            summary=summary or f"Replace {entry_path} ({len(new_bytes)} bytes)",
            data=new_bytes,
            before_text=before_preview,
            after_text=after_preview,
        )
        self.stage_edit(edit)
        return {"modified": True, "summary": edit.summary}

    def stage_removal(self, entry_path: str) -> dict[str, Any]:
        edit = StagedEdit(
            entry_path=entry_path,
            action="remove",
            summary=f"Remove {entry_path}",
        )
        self.stage_edit(edit)
        return {"modified": True, "summary": edit.summary}

    def status(self) -> dict[str, Any]:
        return {
            "can_undo": len(self.undo_stack) > 0,
            "can_redo": len(self.redo_stack) > 0,
            "staged_count": len(self.undo_stack),
            "changes": [
                {
                    "entry_path": e.entry_path,
                    "action": e.action,
                    "summary": e.summary,
                    "has_diff": bool(e.before_text or e.after_text),
                    "before_text": e.before_text,
                    "after_text": e.after_text,
                }
                for e in self.undo_stack
            ],
        }
