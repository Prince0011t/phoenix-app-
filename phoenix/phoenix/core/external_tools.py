"""Wrappers for optional external Android reverse-engineering tools (JADX, APKTool)."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

from ..config import detect_external_tools


def run_jadx_decompile(apk_path: Path, output_dir: Path, timeout_sec: int = 180) -> dict[str, Any]:
    """Run JADX CLI to decompile APK into Java source files when jadx is installed."""
    tools = detect_external_tools()
    jadx_path = tools["jadx"]["path"]
    if not jadx_path:
        return {
            "success": False,
            "available": False,
            "error": "JADX CLI not found in PATH. Install JADX to enable full Java decompilation; built-in DEX structure browser remains active.",
        }
    output_dir.mkdir(parents=True, exist_ok=True)
    cmd = [jadx_path, "-d", str(output_dir), "--no-res", str(apk_path)]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec)
    java_files = list(output_dir.rglob("*.java"))
    return {
        "success": proc.returncode == 0 or len(java_files) > 0,
        "available": True,
        "returncode": proc.returncode,
        "output_dir": str(output_dir),
        "java_file_count": len(java_files),
        "stdout": proc.stdout[-2000:],
        "stderr": proc.stderr[-2000:],
    }


def run_apktool_decode(apk_path: Path, output_dir: Path, timeout_sec: int = 180) -> dict[str, Any]:
    """Run APKTool CLI to decode resources and Smali when apktool is installed."""
    tools = detect_external_tools()
    apktool_path = tools["apktool"]["path"]
    if not apktool_path:
        return {
            "success": False,
            "available": False,
            "error": "APKTool CLI not found in PATH. Install APKTool to enable full Smali/Baksmali decoding; built-in AXML/ARSC/DEX inspectors remain active.",
        }
    output_dir.mkdir(parents=True, exist_ok=True)
    cmd = [apktool_path, "d", "-f", "-o", str(output_dir), str(apk_path)]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec)
    smali_files = list(output_dir.rglob("*.smali"))
    return {
        "success": proc.returncode == 0,
        "available": True,
        "returncode": proc.returncode,
        "output_dir": str(output_dir),
        "smali_file_count": len(smali_files),
        "stdout": proc.stdout[-2000:],
        "stderr": proc.stderr[-2000:],
    }
