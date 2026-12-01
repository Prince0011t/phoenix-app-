"""Streaming ZIP/APK central directory inspector, validator, and incremental rebuilder."""

from __future__ import annotations

import hashlib
import os
import struct
import zipfile
from pathlib import Path
from typing import Any, Callable

APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
CHUNK_SIZE = 1024 * 1024  # 1 MiB streaming chunks


class ApkValidationError(Exception):
    """Raised when an APK fails structural ZIP or Android package validation."""


def compute_sha256(file_path: Path, progress_cb: Callable[[float], None] | None = None) -> str:
    """Compute SHA-256 hash using chunked streaming without loading the file into memory."""
    total = file_path.stat().st_size
    h = hashlib.sha256()
    read_bytes = 0
    with file_path.open("rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            h.update(chunk)
            read_bytes += len(chunk)
            if progress_cb and total > 0:
                progress_cb(min(100.0, (read_bytes / total) * 100.0))
    return h.hexdigest()


def detect_apk_signing_block(file_path: Path) -> dict[str, Any]:
    """Check for APK Signature Scheme v2/v3/v3.1 Signing Block before Central Directory."""
    result: dict[str, Any] = {
        "has_v2_v3_block": False,
        "block_size": 0,
        "scheme_ids": [],
    }
    try:
        with zipfile.ZipFile(file_path, "r") as zf:
            cd_offset = zf.start_dir
        if cd_offset < 32:
            return result
        with file_path.open("rb") as f:
            f.seek(cd_offset - 24)
            tail = f.read(24)
            if len(tail) < 24:
                return result
            size_of_block_2, magic = struct.unpack("<Q16s", tail)
            if magic != APK_SIG_BLOCK_MAGIC:
                return result
            block_start = cd_offset - size_of_block_2 - 8
            if block_start < 0:
                return result
            f.seek(block_start)
            size_of_block_1 = struct.unpack("<Q", f.read(8))[0]
            if size_of_block_1 != size_of_block_2:
                return result
            result["has_v2_v3_block"] = True
            result["block_size"] = size_of_block_2
            # Parse ID-value pairs inside the signing block (bounded)
            pos = block_start + 8
            end = cd_offset - 24
            while pos + 12 <= end:
                f.seek(pos)
                pair_len, pair_id = struct.unpack("<QI", f.read(12))
                if pair_len < 4 or pos + 8 + pair_len > end:
                    break
                result["scheme_ids"].append(hex(pair_id))
                pos += 8 + pair_len
    except Exception:
        pass
    return result


def inspect_apk_zip(file_path: Path) -> dict[str, Any]:
    """Inspect APK ZIP central directory, entry metadata, duplicates, and categories."""
    if not file_path.exists():
        raise ApkValidationError(f"APK file not found: {file_path}")
    file_size = file_path.stat().st_size
    if file_size < 22:
        raise ApkValidationError("File is too small to be a valid ZIP/APK archive.")

    try:
        zf = zipfile.ZipFile(file_path, "r")
    except zipfile.BadZipFile as exc:
        raise ApkValidationError(f"Invalid or corrupted ZIP/APK archive: {exc}") from exc

    entries: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    duplicates: list[str] = []
    dex_files: list[str] = []
    native_libs: list[str] = []
    assets: list[str] = []
    resources: list[str] = []
    signing_entries: list[str] = []
    has_manifest = False
    has_arsc = False
    is_zip64 = False
    total_compressed = 0
    total_uncompressed = 0

    with zf:
        for info in zf.infolist():
            name = info.filename
            if name in seen_names:
                duplicates.append(name)
            seen_names.add(name)

            if info.file_size >= 0xFFFFFFFF or info.compress_size >= 0xFFFFFFFF or info.header_offset >= 0xFFFFFFFF:
                is_zip64 = True

            comp_method = "STORED" if info.compress_type == zipfile.ZIP_STORED else (
                "DEFLATED" if info.compress_type == zipfile.ZIP_DEFLATED else f"METHOD_{info.compress_type}"
            )
            total_compressed += info.compress_size
            total_uncompressed += info.file_size

            entry = {
                "name": name,
                "compressed_size": info.compress_size,
                "uncompressed_size": info.file_size,
                "compression": comp_method,
                "compress_type": info.compress_type,
                "offset": info.header_offset,
                "crc": f"{info.CRC:08x}",
                "flag_bits": info.flag_bits,
            }
            entries.append(entry)

            if name == "AndroidManifest.xml":
                has_manifest = True
            elif name == "resources.arsc":
                has_arsc = True
            elif name.startswith("classes") and name.endswith(".dex"):
                dex_files.append(name)
            elif name.startswith("lib/") and name.endswith(".so"):
                native_libs.append(name)
            elif name.startswith("assets/"):
                assets.append(name)
            elif name.startswith("res/"):
                resources.append(name)
            elif name.startswith("META-INF/") and (
                name.endswith(".SF") or name.endswith(".RSA") or name.endswith(".DSA") or name.endswith(".EC") or name == "META-INF/MANIFEST.MF"
            ):
                signing_entries.append(name)

    sig_block = detect_apk_signing_block(file_path)

    return {
        "file_size": file_size,
        "entry_count": len(entries),
        "total_compressed_size": total_compressed,
        "total_uncompressed_size": total_uncompressed,
        "is_zip64": is_zip64,
        "has_manifest": has_manifest,
        "has_resources_arsc": has_arsc,
        "duplicates": duplicates,
        "dex_files": sorted(dex_files),
        "native_libs": sorted(native_libs),
        "assets_count": len(assets),
        "resources_count": len(resources),
        "signing_entries": sorted(signing_entries),
        "signing_block": sig_block,
        "entries": entries,
    }


def read_entry_bytes(apk_path: Path, entry_name: str, max_bytes: int | None = None) -> bytes:
    """Read a single entry from an APK without extracting the whole archive."""
    with zipfile.ZipFile(apk_path, "r") as zf:
        with zf.open(entry_name, "r") as f:
            if max_bytes is not None:
                return f.read(max_bytes)
            return f.read()


def _should_store_uncompressed(name: str, original_compress_type: int | None = None) -> bool:
    """Android requires resources.arsc (API 30+) and native .so (when extractNativeLibs=false) uncompressed & aligned."""
    if name == "resources.arsc":
        return True
    if original_compress_type == zipfile.ZIP_STORED:
        return True
    if name.endswith((".so", ".png", ".jpg", ".jpeg", ".webp", ".ogg", ".mp3", ".mp4")):
        return original_compress_type == zipfile.ZIP_STORED
    return False


def rebuild_apk(
    source_apk: Path,
    output_apk: Path,
    replacements: dict[str, bytes] | None = None,
    removals: set[str] | None = None,
    strip_v1_signature: bool = True,
    progress_cb: Callable[[float, str], None] | None = None,
) -> dict[str, Any]:
    """
    Rebuild an APK into `output_apk` incrementally:
    - Streams unchanged entries in chunks without holding the whole APK in RAM.
    - Applies `replacements` (new/modified entries) and `removals`.
    - Strips old META-INF v1 signature files when modifying so re-signing is clean.
    - Aligns STORED entries (resources.arsc, .so) using ZIP extra-field padding (4-byte zipalign).
    - Validates the resulting archive's CRC and central directory.
    """
    replacements = dict(replacements or {})
    removals = set(removals or set())

    output_apk.parent.mkdir(parents=True, exist_ok=True)
    tmp_out = output_apk.with_suffix(".apk.tmp")

    preserved_count = 0
    modified_count = 0
    added_count = 0
    removed_count = 0
    written_names: set[str] = set()

    with zipfile.ZipFile(source_apk, "r") as src_zf:
        infos = src_zf.infolist()
        total_items = max(1, len(infos) + len(replacements))

        with zipfile.ZipFile(tmp_out, "w", allowZip64=True) as dst_zf:
            for idx, info in enumerate(infos):
                name = info.filename
                if progress_cb and idx % 20 == 0:
                    progress_cb((idx / total_items) * 85.0, f"Processing {name}")

                if name in removals:
                    removed_count += 1
                    continue

                if strip_v1_signature and name.startswith("META-INF/") and (
                    name.endswith(".SF") or name.endswith(".RSA") or name.endswith(".DSA")
                    or name.endswith(".EC") or name == "META-INF/MANIFEST.MF"
                ):
                    removed_count += 1
                    continue

                if name in written_names:
                    continue
                written_names.add(name)

                if name in replacements:
                    data = replacements.pop(name)
                    compress_type = (
                        zipfile.ZIP_STORED
                        if _should_store_uncompressed(name, info.compress_type)
                        else zipfile.ZIP_DEFLATED
                    )
                    new_info = zipfile.ZipInfo(filename=name, date_time=info.date_time)
                    new_info.compress_type = compress_type
                    new_info.external_attr = info.external_attr
                    _write_aligned_entry(dst_zf, new_info, data, compress_type)
                    modified_count += 1
                else:
                    # Stream unchanged entry in chunks
                    new_info = zipfile.ZipInfo(filename=name, date_time=info.date_time)
                    new_info.compress_type = info.compress_type
                    new_info.external_attr = info.external_attr
                    if info.compress_type == zipfile.ZIP_STORED:
                        data = src_zf.read(name)
                        _write_aligned_entry(dst_zf, new_info, data, zipfile.ZIP_STORED)
                    else:
                        with src_zf.open(info, "r") as src_f, dst_zf.open(new_info, "w") as dst_f:
                            while True:
                                chunk = src_f.read(CHUNK_SIZE)
                                if not chunk:
                                    break
                                dst_f.write(chunk)
                    preserved_count += 1

            # Write any newly added entries
            for name, data in replacements.items():
                if name in written_names:
                    continue
                written_names.add(name)
                compress_type = (
                    zipfile.ZIP_STORED if _should_store_uncompressed(name) else zipfile.ZIP_DEFLATED
                )
                new_info = zipfile.ZipInfo(filename=name)
                new_info.compress_type = compress_type
                _write_aligned_entry(dst_zf, new_info, data, compress_type)
                added_count += 1

    if progress_cb:
        progress_cb(90.0, "Validating rebuilt APK integrity")

    # Verify rebuilt archive
    with zipfile.ZipFile(tmp_out, "r") as verify_zf:
        bad = verify_zf.testzip()
        if bad is not None:
            tmp_out.unlink(missing_ok=True)
            raise ApkValidationError(f"CRC verification failed on rebuilt entry: {bad}")
        total_entries = len(verify_zf.infolist())

    os.replace(tmp_out, output_apk)
    if progress_cb:
        progress_cb(100.0, "Rebuild complete")

    return {
        "output_path": str(output_apk),
        "output_size": output_apk.stat().st_size,
        "total_entries": total_entries,
        "preserved_entries": preserved_count,
        "modified_entries": modified_count,
        "added_entries": added_count,
        "removed_entries": removed_count,
        "crc_verified": True,
    }


def _write_aligned_entry(
    dst_zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    data: bytes,
    compress_type: int,
) -> None:
    """Write a ZIP entry, applying 4-byte alignment padding for STORED entries."""
    if compress_type == zipfile.ZIP_STORED and not info.filename.endswith("/"):
        # Local file header is 30 bytes + len(filename_bytes) + len(extra)
        # Align data start offset to 4 bytes (or 4096 for .so if needed; 4-byte standard zipalign)
        align = 4096 if info.filename.endswith(".so") else 4
        current_pos = dst_zf.fp.tell() if dst_zf.fp else 0
        fn_len = len(info.filename.encode("utf-8"))
        data_offset = current_pos + 30 + fn_len
        pad = (align - (data_offset % align)) % align
        if pad > 0:
            info.extra = b"\x00" * pad
    dst_zf.writestr(info, data, compress_type=compress_type)
