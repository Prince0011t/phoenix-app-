# PHOENIX APK WORKBENCH

An offline, modular desktop APK analysis and authorized modification workbench built for Android reverse-engineering, educational study, QA testing, and app inspection.

> **Scope & Ethics**: Phoenix APK Workbench is strictly for educational project building, authorized security testing, and inspecting applications you own or have permission to test. It intentionally excludes routines for defeating third-party purchase verification, subscription enforcement, paid access controls, or software licensing.

---

## 1. Architecture & Dependency Choices

- **Desktop Shell**: `pywebview` native desktop window (with `--browser` and `--headless` fallback modes) backed by Python `ThreadingHTTPServer`.
- **Frontend**: Modular ES6 JavaScript (`phoenix/ui/js/`), HTML5, and dark-theme CSS (`phoenix/ui/css/style.css`) — zero Node.js build step required, 100% offline.
- **Core APK Engines (Pure Python)**:
  - `phoenix/core/zip_engine.py`: Streaming ZIP/APK central directory inspector, duplicate/corruption detector, APK Signing Block (v2/v3) detector, and incremental chunked APK rebuilder with 4-byte / 4096-byte `STORED` entry alignment.
  - `phoenix/core/axml.py`: Binary Android XML (AXML) parser, readable XML exporter, and safe in-place boolean attribute patcher.
  - `phoenix/core/dex_parser.py`: DEX header-only (`112` bytes) and full-structure parser (strings, types, methods, class definitions, `ACC_NATIVE` method flags).
  - `phoenix/core/arsc_parser.py`: `resources.arsc` parser (global string pool, packages, types, keys, values).
  - `phoenix/core/elf_parser.py`: ELF32/ELF64 parser for `lib/<abi>/*.so` (CPU architecture, bitness, `.dynsym` exported symbols).
- **Signing & Verification**:
  - Uses `apksigner` / `jarsigner` + `keytool` when installed on `PATH` (supports v1/v2/v3).
  - Includes a built-in `cryptography` PKCS#7 SHA-256 JAR v1 signer and debug X.509 key generator for offline environments without Android SDK tools.
- **Persistence & Caching**: SQLite (`~/.phoenix_apk_workbench/phoenix.db`) storing project history, SHA-256 analysis cache, modification changelogs, and rebuild/signing benchmarks.
- **Background Workers**: `ThreadPoolExecutor` (`phoenix/tasks.py`) with progress reporting and task cancellation.

---

## 2. Installation & Running

### Prerequisites
- Python 3.11+ (tested on Python 3.14.7)
- `pip install cryptography pywebview`
- Optional external tools on `PATH` for extended workflows: `apksigner`, `keytool`, `jarsigner`, `jadx`, `apktool`, `adb`.

### Launch Desktop Application
```bash
python run.py
```
Other launch modes:
```bash
python run.py --browser   # Open in default web browser
python run.py --headless  # Run local API server only
```

---

## 3. Running Tests & Benchmarks

```bash
python -m unittest discover -s tests -v
```

### Verified Test & Benchmark Results
- `test_full_analysis_multidex_and_native`: **PASS**
- `test_header_only_dex_mode`: **PASS**
- `test_corrupted_apk_rejected`: **PASS**
- `test_modify_undo_redo_rebuild_and_sign`: **PASS**
- `test_benchmark_medium_apk` (5 MB multi-DEX APK): **PASS**
  - Full Analysis: **18.36 ms**
  - Incremental Rebuild: **95.57 ms**
- HTTP REST API + UI end-to-end smoke test: **PASS**

---

## 4. Implemented Features vs. Planned / Limitations

### Implemented
- Drag-and-drop & local APK import with working-copy isolation (original APK untouched).
- Automatic analysis pipeline: ZIP central directory, AXML `AndroidManifest.xml`, multi-DEX headers & structure, `resources.arsc`, ELF32/64 native `.so` inspection, and rule-based Discovery findings.
- Fast Header-Only DEX mode for large APKs.
- Beginner Mode & Advanced Mode (searchable APK archive tree + entry viewer).
- Modification Workspace: safe binary AXML boolean patching (`debuggable`, `allowBackup`, `usesCleartextTraffic`), asset/file replacement & removal, undo/redo stack, restore original, before/after preview.
- Incremental APK rebuilder with CRC verification and `STORED` alignment.
- Real APK signing (`apksigner` / `jarsigner` / `cryptography` PKCS#7 v1) and verification, with clear signing-identity change warnings.
- SQLite project history, SHA-256 analysis cache, performance metrics, and optional JADX/APKTool CLI integration.

### Planned / Known Limitations
- **Android 11+ (API 30+) Signing**: Built-in `cryptography` fallback produces JAR v1 PKCS#7 signatures; Android 11+ requires `apksigner` (Android SDK Build-Tools) on `PATH` for APK Signature Scheme v2/v3.
- **Full Java/Smali Editing**: Requires external `jadx` / `apktool` on `PATH` for full Java decompilation or Smali round-trip assembly; built-in engine handles binary AXML, DEX structure, and asset/resource replacement natively.
- **Complex AXML Tag Insertion**: Built-in binary AXML patcher safely modifies existing boolean attributes in-place; adding brand-new XML elements/attributes requires `apktool`.

---

## 5. Comparison: PHOENIX APK WORKBENCH vs. Lucky Patcher

| Dimension | PHOENIX APK WORKBENCH | Lucky Patcher |
| :--- | :--- | :--- |
| **Primary Purpose** | Educational reverse-engineering, authorized QA testing, & developer APK inspection | End-user Android app patching, ad removal, and license/billing emulation |
| **Platform** | Desktop (Windows/macOS/Linux) offline workbench | On-device Android app (often requires root / Magisk for system features) |
| **Code & Binary Inspection** | Deep inspection: ZIP central dir, binary AXML, multi-DEX tables, `resources.arsc`, ELF64 `.so` symbols, JADX/APKTool integration | Minimal inspection; focuses on applying predefined patch patterns |
| **Modification Workflow** | Interactive split-pane workspace, before/after diff, undo/redo, working-copy isolation, CRC & signature verification | Automated one-tap patch scripts and custom patch files |
| **License / IAP Bypass** | **Intentionally excluded** (normal secured educational/testing scope) | Core feature (LVLS / InApp billing emulation & signature spoofing) |
| **Auditability & Reproducibility** | SQLite changelog, SHA-256 caching, JSON report export, performance benchmarks | Limited to on-device patch logs |
