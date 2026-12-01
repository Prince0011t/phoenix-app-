"""Pure-Python DEX header and structure parser (no full-file decompression for header-only mode)."""

from __future__ import annotations

import struct
from typing import Any

DEX_MAGIC_PREFIX = b"dex\n"
ACC_NATIVE = 0x0100


class DexParseError(Exception):
    """Raised when a DEX file has an invalid header or structure."""


def parse_dex_header(header_bytes: bytes) -> dict[str, Any]:
    """Parse only the 112-byte DEX header without reading the full DEX file."""
    if len(header_bytes) < 112:
        raise DexParseError("DEX header is shorter than 112 bytes.")
    magic = header_bytes[:8]
    if not magic.startswith(DEX_MAGIC_PREFIX) or magic[7:8] != b"\x00":
        raise DexParseError(f"Invalid DEX magic: {magic!r}")

    version = magic[4:7].decode("ascii", errors="replace")
    (
        checksum,
        signature,
        file_size,
        header_size,
        endian_tag,
        link_size,
        link_off,
        map_off,
        string_ids_size,
        string_ids_off,
        type_ids_size,
        type_ids_off,
        proto_ids_size,
        proto_ids_off,
        field_ids_size,
        field_ids_off,
        method_ids_size,
        method_ids_off,
        class_defs_size,
        class_defs_off,
        data_size,
        data_off,
    ) = struct.unpack_from("<I20sIIIIIIIIIIIIIIIIIIII", header_bytes, 8)

    return {
        "version": version,
        "checksum": f"0x{checksum:08x}",
        "sha1_signature": signature.hex(),
        "file_size": file_size,
        "header_size": header_size,
        "endian_tag": f"0x{endian_tag:08x}",
        "string_ids_count": string_ids_size,
        "type_ids_count": type_ids_size,
        "proto_ids_count": proto_ids_size,
        "field_ids_count": field_ids_size,
        "method_ids_count": method_ids_size,
        "class_defs_count": class_defs_size,
        "data_size": data_size,
        "_offsets": {
            "string_ids_off": string_ids_off,
            "type_ids_off": type_ids_off,
            "field_ids_off": field_ids_off,
            "method_ids_off": method_ids_off,
            "class_defs_off": class_defs_off,
        },
    }


def _read_uleb128(data: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while pos < len(data):
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
    return result, pos


def _read_mutf8_string(data: bytes, string_data_off: int) -> str:
    if string_data_off >= len(data):
        return ""
    _utf16_len, pos = _read_uleb128(data, string_data_off)
    end = data.find(b"\x00", pos)
    if end == -1:
        end = len(data)
    return data[pos:end].decode("utf-8", errors="replace")


def _dex_type_to_java(desc: str) -> str:
    if not desc:
        return ""
    if desc.startswith("L") and desc.endswith(";"):
        return desc[1:-1].replace("/", ".")
    if desc.startswith("["):
        return _dex_type_to_java(desc[1:]) + "[]"
    primitives = {
        "V": "void",
        "Z": "boolean",
        "B": "byte",
        "S": "short",
        "C": "char",
        "I": "int",
        "J": "long",
        "F": "float",
        "D": "double",
    }
    return primitives.get(desc, desc)


def parse_dex_structure(
    data: bytes,
    max_strings: int = 5000,
    max_classes: int = 3000,
    max_methods: int = 5000,
) -> dict[str, Any]:
    """Parse DEX header + string/type/method/class tables for code browsing and search."""
    header = parse_dex_header(data[:112])
    offs = header.pop("_offsets")

    # Parse strings
    str_count = header["string_ids_count"]
    str_off = offs["string_ids_off"]
    strings: list[str] = []
    if str_off > 0 and str_off + str_count * 4 <= len(data):
        str_data_offs = struct.unpack_from(f"<{str_count}I", data, str_off)
        for s_off in str_data_offs:
            strings.append(_read_mutf8_string(data, s_off))

    # Parse type_ids
    type_count = header["type_ids_count"]
    type_off = offs["type_ids_off"]
    types: list[str] = []
    if type_off > 0 and type_off + type_count * 4 <= len(data):
        type_str_idxs = struct.unpack_from(f"<{type_count}I", data, type_off)
        for s_idx in type_str_idxs:
            types.append(strings[s_idx] if s_idx < len(strings) else f"type_{s_idx}")

    # Parse class_defs
    cls_count = header["class_defs_count"]
    cls_off = offs["class_defs_off"]
    classes: list[dict[str, Any]] = []
    native_methods: list[dict[str, str]] = []

    limit_cls = min(cls_count, max_classes)
    for i in range(limit_cls):
        c_pos = cls_off + i * 32
        if c_pos + 32 > len(data):
            break
        class_idx, access_flags, super_idx, _ifaces_off, source_idx, _ann_off, class_data_off, _static_off = struct.unpack_from(
            "<IIIIIIII", data, c_pos
        )
        cls_desc = types[class_idx] if class_idx < len(types) else ""
        super_desc = types[super_idx] if super_idx != 0xFFFFFFFF and super_idx < len(types) else ""
        src_file = strings[source_idx] if source_idx != 0xFFFFFFFF and source_idx < len(strings) else ""

        cls_name = _dex_type_to_java(cls_desc)
        pkg = cls_name.rsplit(".", 1)[0] if "." in cls_name else "(default)"

        # Inspect class_data_off for native methods
        method_count_in_cls = 0
        if class_data_off > 0 and class_data_off < len(data):
            p = class_data_off
            static_fields, p = _read_uleb128(data, p)
            inst_fields, p = _read_uleb128(data, p)
            direct_methods, p = _read_uleb128(data, p)
            virtual_methods, p = _read_uleb128(data, p)
            method_count_in_cls = direct_methods + virtual_methods
            for _ in range(static_fields + inst_fields):
                _, p = _read_uleb128(data, p)
                _, p = _read_uleb128(data, p)
            for m_total in (direct_methods, virtual_methods):
                m_idx_acc = 0
                for _ in range(m_total):
                    m_diff, p = _read_uleb128(data, p)
                    m_flags, p = _read_uleb128(data, p)
                    _code_off, p = _read_uleb128(data, p)
                    m_idx_acc += m_diff
                    if m_flags & ACC_NATIVE:
                        native_methods.append({
                            "class": cls_name,
                            "method_index": str(m_idx_acc),
                        })

        classes.append({
            "name": cls_name,
            "package": pkg,
            "superclass": _dex_type_to_java(super_desc),
            "source_file": src_file,
            "access_flags": f"0x{access_flags:04x}",
            "method_count": method_count_in_cls,
        })

    # Parse method_ids (bounded)
    meth_count = header["method_ids_count"]
    meth_off = offs["method_ids_off"]
    methods: list[dict[str, str]] = []
    limit_m = min(meth_count, max_methods)
    for i in range(limit_m):
        m_pos = meth_off + i * 8
        if m_pos + 8 > len(data):
            break
        cls_idx, _proto_idx, name_idx = struct.unpack_from("<HHI", data, m_pos)
        m_cls = _dex_type_to_java(types[cls_idx]) if cls_idx < len(types) else ""
        m_name = strings[name_idx] if name_idx < len(strings) else ""
        methods.append({"class": m_cls, "name": m_name})

    # Resolve native method names if within parsed method_ids
    for nm in native_methods:
        idx = int(nm["method_index"])
        nm["name"] = methods[idx]["name"] if idx < len(methods) else f"method#{idx}"

    return {
        "header": header,
        "classes": classes,
        "methods": methods,
        "native_methods": native_methods,
        "strings_sample": strings[:max_strings],
        "total_strings": len(strings),
    }
