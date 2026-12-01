"""Pure-Python resources.arsc parser for Android compiled resource tables."""

from __future__ import annotations

import struct
from typing import Any

from .axml import RES_STRING_POOL_TYPE, parse_string_pool

RES_TABLE_TYPE = 0x0002
RES_TABLE_PACKAGE_TYPE = 0x0200
RES_TABLE_TYPE_TYPE = 0x0201
RES_TABLE_TYPE_SPEC_TYPE = 0x0202


def parse_resources_arsc(data: bytes, max_entries: int = 2000) -> dict[str, Any]:
    """Parse resources.arsc header, global string pool, packages, and resource entries."""
    if len(data) < 12:
        return {"error": "resources.arsc too small", "packages": [], "strings_count": 0, "entries": []}

    chunk_type, header_size, total_size = struct.unpack_from("<HHI", data, 0)
    if chunk_type != RES_TABLE_TYPE:
        return {"error": f"Invalid resources.arsc magic: {chunk_type:#x}", "packages": [], "strings_count": 0, "entries": []}

    package_count = struct.unpack_from("<I", data, 8)[0]
    pos = header_size
    global_strings: list[str] = []
    packages: list[dict[str, Any]] = []
    entries: list[dict[str, Any]] = []

    end_limit = min(len(data), total_size)
    while pos + 8 <= end_limit:
        c_type, c_hdr, c_size = struct.unpack_from("<HHI", data, pos)
        if c_size < 8 or pos + c_size > len(data):
            break

        if c_type == RES_STRING_POOL_TYPE:
            global_strings, _ = parse_string_pool(data, pos)
        elif c_type == RES_TABLE_PACKAGE_TYPE:
            pkg_id = struct.unpack_from("<I", data, pos + 8)[0]
            raw_name = data[pos + 12 : pos + 12 + 256]
            pkg_name = raw_name.decode("utf-16-le", errors="ignore").split("\x00", 1)[0]
            type_strings_off, _last_pub_type, key_strings_off, _last_pub_key = struct.unpack_from(
                "<IIII", data, pos + 268
            )
            type_strings: list[str] = []
            key_strings: list[str] = []
            if type_strings_off > 0 and pos + type_strings_off + 8 <= pos + c_size:
                type_strings, _ = parse_string_pool(data, pos + type_strings_off)
            if key_strings_off > 0 and pos + key_strings_off + 8 <= pos + c_size:
                key_strings, _ = parse_string_pool(data, pos + key_strings_off)

            packages.append({
                "id": f"0x{pkg_id:02x}",
                "name": pkg_name,
                "type_count": len(type_strings),
                "key_count": len(key_strings),
                "types": type_strings,
            })

            # Walk subchunks inside package for RES_TABLE_TYPE_TYPE
            sub_pos = pos + c_hdr
            pkg_end = pos + c_size
            while sub_pos + 8 <= pkg_end and len(entries) < max_entries:
                sc_type, sc_hdr, sc_size = struct.unpack_from("<HHI", data, sub_pos)
                if sc_size < 8 or sub_pos + sc_size > pkg_end:
                    break
                if sc_type == RES_TABLE_TYPE_TYPE and sub_pos + 20 <= pkg_end:
                    type_id = data[sub_pos + 8]
                    entry_count, entries_start = struct.unpack_from("<II", data, sub_pos + 12)
                    type_name = type_strings[type_id - 1] if 0 < type_id <= len(type_strings) else f"type_{type_id}"
                    offsets_pos = sub_pos + sc_hdr
                    data_base = sub_pos + entries_start
                    for e_idx in range(min(entry_count, max_entries - len(entries))):
                        if offsets_pos + (e_idx + 1) * 4 > pkg_end:
                            break
                        e_off = struct.unpack_from("<I", data, offsets_pos + e_idx * 4)[0]
                        if e_off == 0xFFFFFFFF:
                            continue
                        e_pos = data_base + e_off
                        if e_pos + 16 > pkg_end:
                            continue
                        e_size, e_flags, key_idx = struct.unpack_from("<HHI", data, e_pos)
                        key_name = key_strings[key_idx] if key_idx < len(key_strings) else f"key_{key_idx}"
                        res_id = (pkg_id << 24) | (type_id << 16) | e_idx
                        val_str = ""
                        if not (e_flags & 0x0001) and e_pos + 16 <= pkg_end:
                            _v_size, _r0, v_type, v_data = struct.unpack_from("<HBBI", data, e_pos + 8)
                            if v_type == 0x03 and v_data < len(global_strings):
                                val_str = global_strings[v_data]
                            elif 0x1C <= v_type <= 0x1F:
                                val_str = f"#{v_data:08x}"
                            elif v_type == 0x12:
                                val_str = "true" if v_data else "false"
                            elif v_type == 0x10:
                                val_str = str(struct.unpack("<i", struct.pack("<I", v_data))[0])
                            else:
                                val_str = f"0x{v_data:08x}"
                        entries.append({
                            "id": f"0x{res_id:08x}",
                            "type": type_name,
                            "name": key_name,
                            "value": val_str[:200],
                        })
                sub_pos += sc_size

        pos += c_size

    return {
        "package_count": package_count,
        "strings_count": len(global_strings),
        "strings_sample": global_strings[:1000],
        "packages": packages,
        "entries": entries,
    }
