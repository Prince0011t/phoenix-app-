"""Synthetic valid & corrupted APK generator for controlled offline testing and benchmarking."""

from __future__ import annotations

import struct
import zipfile
from pathlib import Path


def _build_string_pool(strings: list[str]) -> bytes:
    """Build a valid UTF-16LE RES_STRING_POOL_TYPE chunk."""
    encoded = []
    offsets = []
    cur = 0
    for s in strings:
        offsets.append(cur)
        u16 = s.encode("utf-16-le")
        entry = struct.pack("<H", len(s)) + u16 + b"\x00\x00"
        encoded.append(entry)
        cur += len(entry)
    blob = b"".join(encoded)
    while len(blob) % 4 != 0:
        blob += b"\x00"

    header_size = 28
    strings_start = header_size + len(strings) * 4
    chunk_size = strings_start + len(blob)
    hdr = struct.pack(
        "<HHIIIIII",
        0x0001,  # RES_STRING_POOL_TYPE
        header_size,
        chunk_size,
        len(strings),
        0,       # style_count
        0,       # flags (UTF-16)
        strings_start,
        0,       # styles_start
    )
    off_table = struct.pack(f"<{len(offsets)}I", *offsets)
    return hdr + off_table + blob


def build_binary_manifest(
    package: str = "com.phoenix.testapp",
    debuggable: bool = True,
    allow_backup: bool = True,
) -> bytes:
    """Build a valid minimal binary AXML AndroidManifest.xml."""
    strings = [
        "http://schemas.android.com/apk/res/android",  # 0
        "android",       # 1
        "manifest",      # 2
        "package",       # 3
        "versionCode",   # 4
        "versionName",   # 5
        "uses-sdk",      # 6
        "minSdkVersion", # 7
        "targetSdkVersion", # 8
        "application",   # 9
        "label",         # 10
        "debuggable",    # 11
        "allowBackup",   # 12
        "activity",      # 13
        "name",          # 14
        "exported",      # 15
        package,         # 16
        "1.0.0",         # 17
        "PhoenixTestApp",# 18
        "com.phoenix.testapp.MainActivity", # 19
    ]
    sp_chunk = _build_string_pool(strings)

    def start_ns(prefix_idx: int, uri_idx: int) -> bytes:
        return struct.pack("<HHIIII", 0x0100, 16, 24, 1, 0xFFFFFFFF, prefix_idx) + struct.pack("<I", uri_idx)

    def end_ns(prefix_idx: int, uri_idx: int) -> bytes:
        return struct.pack("<HHIIII", 0x0101, 16, 24, 1, 0xFFFFFFFF, prefix_idx) + struct.pack("<I", uri_idx)

    def attr(ns_idx: int, name_idx: int, raw_idx: int, v_type: int, v_data: int) -> bytes:
        return struct.pack("<IIIHBBI", ns_idx, name_idx, raw_idx, 8, 0, v_type, v_data)

    def start_elem(tag_idx: int, attrs: list[bytes]) -> bytes:
        # 16-byte header (type, hdr_size=16, chunk_size) + line/comment (8) + ext (20) + attrs
        ext = struct.pack("<IIHHHHHH", 0xFFFFFFFF, tag_idx, 0x14, 0x14, len(attrs), 0, 0, 0)
        payload = struct.pack("<II", 1, 0xFFFFFFFF) + ext + b"".join(attrs)
        return struct.pack("<HHI", 0x0102, 16, 8 + len(payload)) + payload

    def end_elem(tag_idx: int) -> bytes:
        return struct.pack("<HHIIIIII", 0x0103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, tag_idx, 0)[:24]

    # Build elements
    chunks = [
        sp_chunk,
        start_ns(1, 0),
        start_elem(2, [
            attr(0xFFFFFFFF, 3, 16, 0x03, 16),  # package
            attr(0, 4, 0xFFFFFFFF, 0x10, 1),    # versionCode=1
            attr(0, 5, 17, 0x03, 17),           # versionName="1.0.0"
        ]),
        start_elem(6, [
            attr(0, 7, 0xFFFFFFFF, 0x10, 24),   # minSdkVersion=24
            attr(0, 8, 0xFFFFFFFF, 0x10, 34),   # targetSdkVersion=34
        ]),
        end_elem(6),
        start_elem(9, [
            attr(0, 10, 18, 0x03, 18),          # label
            attr(0, 11, 0xFFFFFFFF, 0x12, 0xFFFFFFFF if debuggable else 0),
            attr(0, 12, 0xFFFFFFFF, 0x12, 0xFFFFFFFF if allow_backup else 0),
        ]),
        start_elem(13, [
            attr(0, 14, 19, 0x03, 19),
            attr(0, 15, 0xFFFFFFFF, 0x12, 0xFFFFFFFF),
        ]),
        end_elem(13),
        end_elem(9),
        end_elem(2),
        end_ns(1, 0),
    ]
    payload = b"".join(chunks)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(payload)) + payload


def build_minimal_dex(class_desc: str = "Lcom/phoenix/testapp/MainActivity;", dev_url: str = "http://127.0.0.1:8080/api") -> bytes:
    """Build a valid minimal DEX v035 binary with header, string_ids, type_ids, and class_defs."""
    strings = [class_desc, "Ljava/lang/Object;", "MainActivity.java", dev_url]
    # Header is 112 bytes; place string_ids at 112
    str_ids_off = 112
    type_ids_off = str_ids_off + len(strings) * 4
    class_defs_off = type_ids_off + 2 * 4
    data_off = class_defs_off + 32

    str_data_chunks = []
    str_offsets = []
    cur = data_off
    for s in strings:
        str_offsets.append(cur)
        b = s.encode("utf-8")
        chunk = bytes([len(s)]) + b + b"\x00"
        str_data_chunks.append(chunk)
        cur += len(chunk)
    while cur % 4 != 0:
        str_data_chunks.append(b"\x00")
        cur += 1

    file_size = cur
    header = struct.pack(
        "<8sI20sIIIIIIIIIIIIIIIIIIII",
        b"dex\n035\x00",
        0x12345678,
        b"\xab" * 20,
        file_size,
        112,
        0x12345678,
        0, 0, 0,
        len(strings), str_ids_off,
        2, type_ids_off,
        0, 0,
        0, 0,
        0, 0,
        1, class_defs_off,
        file_size - data_off, data_off,
    )
    str_ids = struct.pack(f"<{len(strings)}I", *str_offsets)
    type_ids = struct.pack("<II", 0, 1)
    class_def = struct.pack("<IIIIIIII", 0, 0x0001, 1, 0, 2, 0, 0, 0)
    return header + str_ids + type_ids + class_def + b"".join(str_data_chunks)


def build_minimal_arsc() -> bytes:
    """Build a valid minimal resources.arsc binary."""
    sp = _build_string_pool(["PhoenixTestApp", "hello_world"])
    pkg_name = "com.phoenix.testapp".encode("utf-16-le").ljust(256, b"\x00")
    pkg_hdr_size = 288
    pkg_chunk = struct.pack("<HHII", 0x0200, pkg_hdr_size, pkg_hdr_size, 0x7F) + pkg_name + struct.pack("<IIIII", 0, 0, 0, 0, 0)
    total_size = 12 + len(sp) + len(pkg_chunk)
    return struct.pack("<HHII", 0x0002, 12, total_size, 1) + sp + pkg_chunk


def build_minimal_elf64() -> bytes:
    """Build a minimal valid ELF64 AArch64 shared object header."""
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    return e_ident + struct.pack("<HHIQQQIHHHHHH", 3, 0xB7, 1, 0, 0, 0, 0, 64, 0, 0, 64, 0, 0)


def create_sample_apk(dest: Path, multidex: bool = False, padding_bytes: int = 0) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dest, "w") as zf:
        zf.writestr("AndroidManifest.xml", build_binary_manifest(), compress_type=zipfile.ZIP_DEFLATED)
        zf.writestr("classes.dex", build_minimal_dex(), compress_type=zipfile.ZIP_DEFLATED)
        if multidex:
            zf.writestr("classes2.dex", build_minimal_dex("Lcom/phoenix/testapp/Helper;", "https://staging.example.com"), compress_type=zipfile.ZIP_DEFLATED)
        zf.writestr("resources.arsc", build_minimal_arsc(), compress_type=zipfile.ZIP_STORED)
        zf.writestr("lib/arm64-v8a/libnative.so", build_minimal_elf64(), compress_type=zipfile.ZIP_STORED)
        zf.writestr("assets/config.json", b'{"env":"dev"}', compress_type=zipfile.ZIP_DEFLATED)
        if padding_bytes > 0:
            zf.writestr("assets/large_blob.bin", b"A" * padding_bytes, compress_type=zipfile.ZIP_DEFLATED)
    return dest
