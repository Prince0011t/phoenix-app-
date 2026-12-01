"""Complete APK analysis pipeline and rule-based authorized Modification Discovery engine."""

from __future__ import annotations

import re
import time
import zipfile
from pathlib import Path
from typing import Any

from ..tasks import TaskInfo
from .arsc_parser import parse_resources_arsc
from .axml import AxmlError, parse_axml
from .dex_parser import DexParseError, parse_dex_header, parse_dex_structure
from .elf_parser import parse_elf
from .zip_engine import ApkValidationError, compute_sha256, inspect_apk_zip, read_entry_bytes

URL_REGEX = re.compile(r"https?://[a-zA-Z0-9._:/-]+")
DEV_HOST_REGEX = re.compile(r"(localhost|127\.0\.0\.1|10\.0\.2\.2|192\.168\.|staging|dev\.|test\.)", re.I)


def run_full_analysis(
    apk_path: Path,
    task: TaskInfo | None = None,
    header_only_dex: bool = False,
) -> dict[str, Any]:
    """Run the full offline APK analysis pipeline."""
    t_start = time.perf_counter()
    warnings: list[str] = []

    def _prog(pct: float, msg: str) -> None:
        if task:
            task.update(pct, msg)
            task.log(msg)

    _prog(5.0, "Computing SHA-256 content hash")
    sha256 = compute_sha256(apk_path)

    _prog(15.0, "Inspecting ZIP central directory and APK structure")
    zip_info = inspect_apk_zip(apk_path)
    if zip_info["duplicates"]:
        warnings.append(f"Duplicate ZIP entries detected: {', '.join(zip_info['duplicates'][:5])}")
    if not zip_info["has_manifest"]:
        warnings.append("Missing AndroidManifest.xml (not a standard Android APK).")

    # AndroidManifest.xml
    _prog(30.0, "Parsing AndroidManifest.xml (AXML)")
    manifest_data: dict[str, Any] = {
        "present": zip_info["has_manifest"],
        "xml": "",
        "is_binary": True,
        "summary": {},
    }
    if zip_info["has_manifest"]:
        try:
            raw_manifest = read_entry_bytes(apk_path, "AndroidManifest.xml")
            parsed_m = parse_axml(raw_manifest)
            manifest_data = {
                "present": True,
                "is_binary": parsed_m["is_binary"],
                "xml": parsed_m["xml"],
                "summary": parsed_m["manifest"],
            }
        except AxmlError as exc:
            warnings.append(f"Manifest parse error: {exc}")
            manifest_data["error"] = str(exc)

    if task:
        task.check_cancelled()

    # DEX inspection
    _prog(50.0, f"Inspecting {len(zip_info['dex_files'])} DEX file(s)")
    dex_reports: list[dict[str, Any]] = []
    for dex_name in zip_info["dex_files"]:
        try:
            if header_only_dex:
                with zipfile.ZipFile(apk_path, "r") as zf, zf.open(dex_name, "r") as f:
                    hdr_bytes = f.read(112)
                dex_reports.append({
                    "name": dex_name,
                    "mode": "header_only",
                    "header": parse_dex_header(hdr_bytes),
                    "classes": [],
                    "methods": [],
                    "native_methods": [],
                    "strings_sample": [],
                })
            else:
                raw_dex = read_entry_bytes(apk_path, dex_name)
                parsed_dex = parse_dex_structure(raw_dex)
                dex_reports.append({
                    "name": dex_name,
                    "mode": "structure",
                    **parsed_dex,
                })
        except DexParseError as exc:
            warnings.append(f"DEX parse error in {dex_name}: {exc}")
            dex_reports.append({"name": dex_name, "error": str(exc)})

    if task:
        task.check_cancelled()

    # resources.arsc
    _prog(70.0, "Inspecting resources.arsc")
    arsc_report: dict[str, Any] = {"present": zip_info["has_resources_arsc"]}
    if zip_info["has_resources_arsc"]:
        try:
            raw_arsc = read_entry_bytes(apk_path, "resources.arsc")
            arsc_report.update(parse_resources_arsc(raw_arsc))
        except Exception as exc:
            warnings.append(f"resources.arsc parse error: {exc}")
            arsc_report["error"] = str(exc)

    if task:
        task.check_cancelled()

    # Native libraries (ELF)
    _prog(85.0, f"Inspecting {len(zip_info['native_libs'])} native ELF library(ies)")
    native_reports: list[dict[str, Any]] = []
    for lib_name in zip_info["native_libs"][:60]:
        try:
            raw_so = read_entry_bytes(apk_path, lib_name)
            elf_info = parse_elf(raw_so)
            abi = lib_name.split("/")[1] if "/" in lib_name else "unknown"
            native_reports.append({"path": lib_name, "abi": abi, **elf_info})
        except Exception as exc:
            native_reports.append({"path": lib_name, "valid": False, "error": str(exc)})

    # Discovery findings
    _prog(93.0, "Running rule-based Modification Discovery engine")
    findings = discover_modification_points(manifest_data, dex_reports, arsc_report, zip_info)

    elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
    _prog(100.0, f"Analysis complete in {elapsed_ms} ms")

    return {
        "sha256": sha256,
        "analysis_time_ms": elapsed_ms,
        "warnings": warnings,
        "zip": zip_info,
        "manifest": manifest_data,
        "dex": dex_reports,
        "resources": arsc_report,
        "native_libs": native_reports,
        "findings": findings,
    }


def discover_modification_points(
    manifest_data: dict[str, Any],
    dex_reports: list[dict[str, Any]],
    arsc_report: dict[str, Any],
    zip_info: dict[str, Any],
) -> list[dict[str, Any]]:
    """
    Rule-based scanner for authorized configuration, debugging, and metadata inspection.
    Does NOT include any routines for bypassing licensing, purchases, or subscriptions.
    """
    findings: list[dict[str, Any]] = []
    summary = manifest_data.get("summary") or {}

    # 1. Debuggable status
    if summary.get("debuggable") is True:
        findings.append({
            "id": "manifest_debuggable_true",
            "category": "Debug Settings",
            "name": "Application is Debuggable (android:debuggable=\"true\")",
            "location": "AndroidManifest.xml -> <application>",
            "explanation": "The APK has android:debuggable enabled, allowing JDWP debugger attachment. For release builds of your own app, this should be disabled; for local QA testing, it can be toggled.",
            "confidence": "High",
            "impact": "High",
            "modification_supported": True,
            "rebuild_required": True,
            "reversible": True,
            "suggested_action": {"type": "manifest_bool", "tag": "application", "attr": "debuggable", "value": False},
        })
    elif manifest_data.get("present"):
        findings.append({
            "id": "manifest_debuggable_false",
            "category": "Debug Settings",
            "name": "Debuggable Flag Disabled (android:debuggable=\"false\" or omitted)",
            "location": "AndroidManifest.xml -> <application>",
            "explanation": "Debugger attachment is disabled. If this is your own test build and you need JDWP debugging, you can enable it if the attribute is present in binary XML.",
            "confidence": "High",
            "impact": "Medium",
            "modification_supported": 'android:debuggable="' in (manifest_data.get("xml") or ""),
            "rebuild_required": True,
            "reversible": True,
            "suggested_action": {"type": "manifest_bool", "tag": "application", "attr": "debuggable", "value": True},
        })

    # 2. allowBackup
    if summary.get("allow_backup") is True:
        findings.append({
            "id": "manifest_allow_backup",
            "category": "Manifest Configuration",
            "name": "ADB Backup Allowed (android:allowBackup=\"true\")",
            "location": "AndroidManifest.xml -> <application>",
            "explanation": "Application data may be backed up via adb backup on older Android versions. Consider setting allowBackup=\"false\" for sensitive apps.",
            "confidence": "High",
            "impact": "Medium",
            "modification_supported": 'android:allowBackup="' in (manifest_data.get("xml") or ""),
            "rebuild_required": True,
            "reversible": True,
            "suggested_action": {"type": "manifest_bool", "tag": "application", "attr": "allowBackup", "value": False},
        })

    # 3. Cleartext traffic
    if summary.get("uses_cleartext_traffic") is True:
        findings.append({
            "id": "manifest_cleartext_traffic",
            "category": "Network Configuration",
            "name": "Cleartext HTTP Traffic Permitted",
            "location": "AndroidManifest.xml -> <application>",
            "explanation": "android:usesCleartextTraffic=\"true\" permits unencrypted HTTP requests. Recommended to disable for production builds.",
            "confidence": "High",
            "impact": "High",
            "modification_supported": True,
            "rebuild_required": True,
            "reversible": True,
            "suggested_action": {"type": "manifest_bool", "tag": "application", "attr": "usesCleartextTraffic", "value": False},
        })

    # 4. Exported components
    exported = summary.get("exported_components") or []
    if exported:
        findings.append({
            "id": "manifest_exported_components",
            "category": "Manifest Configuration",
            "name": f"{len(exported)} Exported Component(s) Detected",
            "location": "AndroidManifest.xml",
            "explanation": "Exported activities, services, receivers, or providers can be invoked by other apps on the device. Verify each is intentionally exported.",
            "confidence": "High",
            "impact": "Medium",
            "modification_supported": False,
            "rebuild_required": True,
            "reversible": True,
        })

    # 5. Hardcoded development/local URLs in DEX strings
    dev_urls: list[str] = []
    for dex in dex_reports:
        for s in dex.get("strings_sample", []):
            if URL_REGEX.search(s) and DEV_HOST_REGEX.search(s):
                if s not in dev_urls:
                    dev_urls.append(s)
                if len(dev_urls) >= 10:
                    break
    if dev_urls:
        findings.append({
            "id": "dex_dev_endpoints",
            "category": "Development Endpoints",
            "name": f"Hardcoded Development/Local URLs ({len(dev_urls)} found)",
            "location": "classes*.dex string pool",
            "explanation": f"Detected development or local network URLs: {', '.join(dev_urls[:3])}. Verify these are removed before production release.",
            "confidence": "Medium",
            "impact": "Medium",
            "modification_supported": False,
            "rebuild_required": True,
            "reversible": True,
        })

    # 6. Signing scheme check
    sig_entries = zip_info.get("signing_entries") or []
    sig_block = zip_info.get("signing_block") or {}
    if not sig_entries and not sig_block.get("has_v2_v3_block"):
        findings.append({
            "id": "apk_unsigned",
            "category": "App Metadata",
            "name": "APK Appears Unsigned",
            "location": "META-INF / APK Signing Block",
            "explanation": "No v1 JAR signature or v2/v3 APK Signing Block was detected. Android will reject installation until signed.",
            "confidence": "High",
            "impact": "High",
            "modification_supported": True,
            "rebuild_required": False,
            "reversible": False,
        })

    # 7. Multi-DEX structure info
    dex_files = zip_info.get("dex_files") or []
    if len(dex_files) > 1:
        findings.append({
            "id": "dex_multidex",
            "category": "DEX Structural Information",
            "name": f"Multi-DEX Application ({len(dex_files)} DEX files)",
            "location": ", ".join(dex_files),
            "explanation": "Application is split across multiple DEX files. Full code inspection should cover all classesN.dex archives.",
            "confidence": "High",
            "impact": "Low",
            "modification_supported": False,
            "rebuild_required": False,
            "reversible": True,
        })

    return findings
