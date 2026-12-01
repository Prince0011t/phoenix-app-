"""PHOENIX APK WORKBENCH - Configuration and external tool discovery."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

APP_NAME = "PHOENIX APK WORKBENCH"
APP_VERSION = "1.0.0"

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("PHOENIX_DATA_DIR", Path.home() / ".phoenix_apk_workbench"))
PROJECTS_DIR = DATA_DIR / "projects"
WORKSPACES_DIR = DATA_DIR / "workspaces"
OUTPUT_DIR = DATA_DIR / "output"
KEYSTORES_DIR = DATA_DIR / "keystores"
TEMP_DIR = DATA_DIR / "temp"
DB_PATH = DATA_DIR / "phoenix.db"

for _d in (DATA_DIR, PROJECTS_DIR, WORKSPACES_DIR, OUTPUT_DIR, KEYSTORES_DIR, TEMP_DIR):
    _d.mkdir(parents=True, exist_ok=True)


def detect_external_tools() -> dict[str, dict]:
    """Detect optional external Android reverse-engineering and signing tools."""
    candidates = {
        "java": ["java"],
        "keytool": ["keytool"],
        "jarsigner": ["jarsigner"],
        "apksigner": ["apksigner", "apksigner.bat"],
        "zipalign": ["zipalign"],
        "apktool": ["apktool", "apktool.bat"],
        "jadx": ["jadx", "jadx.bat"],
        "adb": ["adb"],
    }
    found: dict[str, dict] = {}
    for name, cmds in candidates.items():
        path = None
        for cmd in cmds:
            path = shutil.which(cmd)
            if path:
                break
        found[name] = {
            "available": path is not None,
            "path": path or "",
        }
    return found
