"""Automated test suite and performance benchmark for PHOENIX APK WORKBENCH."""

from __future__ import annotations

import base64
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

from phoenix.core.analyzer import run_full_analysis
from phoenix.core.axml import parse_axml
from phoenix.core.modifier import ModificationSession
from phoenix.core.signer import sign_apk, verify_apk_signature
from phoenix.core.zip_engine import ApkValidationError, inspect_apk_zip, rebuild_apk, read_entry_bytes
from tests.sample_apk_builder import create_sample_apk


class PhoenixWorkbenchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_full_analysis_multidex_and_native(self) -> None:
        apk = create_sample_apk(self.tmp_dir / "sample_multidex.apk", multidex=True)
        report = run_full_analysis(apk)

        self.assertEqual(report["manifest"]["summary"]["package"], "com.phoenix.testapp")
        self.assertTrue(report["manifest"]["summary"]["debuggable"])
        self.assertEqual(len(report["dex"]), 2)
        self.assertEqual(report["dex"][0]["header"]["version"], "035")
        self.assertEqual(report["native_libs"][0]["architecture"], "AArch64 (arm64-v8a)")
        self.assertTrue(any(f["id"] == "dex_multidex" for f in report["findings"]))
        self.assertTrue(any(f["id"] == "dex_dev_endpoints" for f in report["findings"]))

    def test_header_only_dex_mode(self) -> None:
        apk = create_sample_apk(self.tmp_dir / "header_only.apk", multidex=False)
        report = run_full_analysis(apk, header_only_dex=True)
        self.assertEqual(report["dex"][0]["mode"], "header_only")
        self.assertEqual(report["dex"][0]["header"]["class_defs_count"], 1)

    def test_corrupted_apk_rejected(self) -> None:
        bad = self.tmp_dir / "corrupt.apk"
        bad.write_bytes(b"NOT_A_ZIP_FILE_1234567890")
        with self.assertRaises(ApkValidationError):
            inspect_apk_zip(bad)

    def test_modify_undo_redo_rebuild_and_sign(self) -> None:
        orig_apk = create_sample_apk(self.tmp_dir / "orig.apk", multidex=True)
        orig_bytes = orig_apk.read_bytes()

        session = ModificationSession("test_proj", orig_apk)
        res = session.stage_manifest_boolean("application", "debuggable", False)
        self.assertTrue(res["modified"])

        # Replace asset
        session.stage_file_replacement(
            "assets/config.json",
            base64.b64encode(b'{"env":"prod"}').decode("ascii"),
            "Update config.json",
        )
        # Undo & Redo
        self.assertIsNotNone(session.undo())
        self.assertIsNotNone(session.redo())

        replacements, removals = session.compile_changes()
        out_apk = self.tmp_dir / "rebuilt_signed.apk"
        rb = rebuild_apk(orig_apk, out_apk, replacements=replacements, removals=removals)
        self.assertTrue(rb["crc_verified"])

        # Original untouched
        self.assertEqual(orig_apk.read_bytes(), orig_bytes)

        # Sign and verify
        sign_res = sign_apk(out_apk)
        self.assertTrue(sign_res["signed"])
        self.assertTrue(sign_res["verified"])
        verify_res = verify_apk_signature(out_apk)
        self.assertTrue(verify_res["verified"])

        # Confirm manifest & asset changes in rebuilt APK
        parsed_manifest = parse_axml(read_entry_bytes(out_apk, "AndroidManifest.xml"))
        self.assertFalse(parsed_manifest["manifest"]["debuggable"])
        self.assertEqual(read_entry_bytes(out_apk, "assets/config.json"), b'{"env":"prod"}')

        # Confirm 4-byte alignment of resources.arsc
        with zipfile.ZipFile(out_apk, "r") as zf:
            info = zf.getinfo("resources.arsc")
            self.assertEqual(info.compress_type, zipfile.ZIP_STORED)

    def test_benchmark_medium_apk(self) -> None:
        apk = create_sample_apk(self.tmp_dir / "bench_5mb.apk", multidex=True, padding_bytes=5 * 1024 * 1024)
        t0 = time.perf_counter()
        report = run_full_analysis(apk)
        analysis_ms = (time.perf_counter() - t0) * 1000.0

        t1 = time.perf_counter()
        out_apk = self.tmp_dir / "bench_out.apk"
        rebuild_apk(apk, out_apk, replacements={"assets/config.json": b'{"bench":true}'})
        rebuild_ms = (time.perf_counter() - t1) * 1000.0

        print(f"\n[BENCHMARK] 5MB APK Analysis: {analysis_ms:.2f} ms | Incremental Rebuild: {rebuild_ms:.2f} ms | Entries: {report['zip']['entry_count']}")
        self.assertLess(analysis_ms, 5000.0)
        self.assertLess(rebuild_ms, 5000.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
