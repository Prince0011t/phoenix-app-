"""Pure-Python Android Binary XML (AXML) parser, readable XML exporter, and attribute editor."""

from __future__ import annotations

import struct
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape
from typing import Any

RES_NULL_TYPE = 0x0000
RES_STRING_POOL_TYPE = 0x0001
RES_XML_TYPE = 0x0003
RES_XML_FIRST_CHUNK_TYPE = 0x0100
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_CDATA_TYPE = 0x0104
RES_XML_RESOURCE_MAP_TYPE = 0x0180

UTF8_FLAG = 1 << 8

# Attribute value types
TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_ATTRIBUTE = 0x02
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_DIMENSION = 0x05
TYPE_FRACTION = 0x06
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12
TYPE_FIRST_COLOR_INT = 0x1C
TYPE_LAST_COLOR_INT = 0x1F


class AxmlError(Exception):
    """Raised when binary Android XML cannot be parsed."""


def _read_len_utf8(buf: bytes, pos: int) -> tuple[int, int]:
    val = buf[pos]
    if val & 0x80:
        val = ((val & 0x7F) << 8) | buf[pos + 1]
        return val, pos + 2
    return val, pos + 1


def _read_len_utf16(buf: bytes, pos: int) -> tuple[int, int]:
    val = struct.unpack_from("<H", buf, pos)[0]
    if val & 0x8000:
        low = struct.unpack_from("<H", buf, pos + 2)[0]
        return ((val & 0x7FFF) << 16) | low, pos + 4
    return val, pos + 2


def parse_string_pool(data: bytes, offset: int) -> tuple[list[str], int]:
    """Parse a RES_STRING_POOL_TYPE chunk and return (strings, chunk_size)."""
    chunk_type, header_size, chunk_size = struct.unpack_from("<HHI", data, offset)
    if chunk_type != RES_STRING_POOL_TYPE:
        raise AxmlError(f"Expected string pool chunk, got {chunk_type:#x}")
    string_count, style_count, flags, strings_start, _styles_start = struct.unpack_from(
        "<IIIII", data, offset + 8
    )
    is_utf8 = bool(flags & UTF8_FLAG)
    offsets = struct.unpack_from(f"<{string_count}I", data, offset + header_size)
    pool_base = offset + strings_start
    strings: list[str] = []

    for rel in offsets:
        pos = pool_base + rel
        if is_utf8:
            _u16len, pos = _read_len_utf8(data, pos)
            byte_len, pos = _read_len_utf8(data, pos)
            raw = data[pos : pos + byte_len]
            strings.append(raw.decode("utf-8", errors="replace"))
        else:
            u16len, pos = _read_len_utf16(data, pos)
            raw = data[pos : pos + u16len * 2]
            strings.append(raw.decode("utf-16-le", errors="replace"))
    return strings, chunk_size


def _format_attr_value(val_type: int, raw_val: int, strings: list[str]) -> str:
    if val_type == TYPE_STRING:
        return strings[raw_val] if 0 <= raw_val < len(strings) else f"@str/{raw_val}"
    if val_type == TYPE_REFERENCE:
        return f"@0x{raw_val:08x}"
    if val_type == TYPE_ATTRIBUTE:
        return f"?0x{raw_val:08x}"
    if val_type == TYPE_INT_BOOLEAN:
        return "true" if raw_val != 0 else "false"
    if val_type == TYPE_INT_DEC:
        return str(struct.unpack("<i", struct.pack("<I", raw_val))[0])
    if val_type == TYPE_INT_HEX:
        return f"0x{raw_val:x}"
    if val_type == TYPE_FLOAT:
        return f"{struct.unpack('<f', struct.pack('<I', raw_val))[0]:.4g}"
    if TYPE_FIRST_COLOR_INT <= val_type <= TYPE_LAST_COLOR_INT:
        return f"#{raw_val:08x}"
    return f"0x{raw_val:08x}"


def parse_axml(data: bytes) -> dict[str, Any]:
    """
    Parse Android Binary XML (AXML) into:
    - xml: readable formatted XML string
    - manifest: structured manifest summary (if AndroidManifest.xml)
    - strings: string pool list
    """
    if len(data) < 8:
        raise AxmlError("Data too short to be binary XML.")

    # Some APKs might already have plain text XML in rare cases
    stripped = data.lstrip()
    if stripped.startswith(b"<?xml") or stripped.startswith(b"<manifest"):
        xml_text = data.decode("utf-8", errors="replace")
        return {
            "is_binary": False,
            "xml": xml_text,
            "strings": [],
            "manifest": extract_manifest_summary_from_xml(xml_text),
        }

    file_type, header_size, file_size = struct.unpack_from("<HHI", data, 0)
    if file_type != RES_XML_TYPE:
        raise AxmlError(f"Invalid AXML magic: {file_type:#06x} (expected 0x0003)")

    pos = header_size
    strings: list[str] = []
    ns_map: dict[str, str] = {}
    lines: list[str] = ['<?xml version="1.0" encoding="utf-8"?>']
    depth = 0
    end_limit = min(len(data), file_size)

    while pos + 8 <= end_limit:
        chunk_type, chunk_hdr_size, chunk_size = struct.unpack_from("<HHI", data, pos)
        if chunk_size < 8 or pos + chunk_size > len(data):
            break

        if chunk_type == RES_STRING_POOL_TYPE:
            strings, _ = parse_string_pool(data, pos)
        elif chunk_type == RES_XML_START_NAMESPACE_TYPE:
            prefix_idx, uri_idx = struct.unpack_from("<II", data, pos + 16)
            prefix = strings[prefix_idx] if 0 <= prefix_idx < len(strings) else ""
            uri = strings[uri_idx] if 0 <= uri_idx < len(strings) else ""
            if uri:
                ns_map[uri] = prefix
        elif chunk_type == RES_XML_START_ELEMENT_TYPE:
            ns_idx, name_idx, attr_start, attr_size, attr_count = struct.unpack_from(
                "<IIHHH", data, pos + 16
            )
            tag_name = strings[name_idx] if 0 <= name_idx < len(strings) else f"tag_{name_idx}"
            attrs_str: list[str] = []
            if depth == 0 and ns_map:
                for uri, pref in ns_map.items():
                    if pref:
                        attrs_str.append(f'xmlns:{pref}="{escape(uri)}"')

            attr_pos = pos + 16 + attr_start
            for _ in range(attr_count):
                if attr_pos + 20 > pos + chunk_size:
                    break
                a_ns_idx, a_name_idx, a_raw_val_idx, a_val_size, _res0, a_val_type, a_val_data = struct.unpack_from(
                    "<IIIHBBI", data, attr_pos
                )
                a_name = strings[a_name_idx] if 0 <= a_name_idx < len(strings) else f"attr_{a_name_idx}"
                if a_ns_idx != 0xFFFFFFFF and 0 <= a_ns_idx < len(strings):
                    uri = strings[a_ns_idx]
                    pref = ns_map.get(uri, "android" if "android" in uri else "")
                    full_name = f"{pref}:{a_name}" if pref else a_name
                else:
                    full_name = a_name

                if a_val_type == TYPE_STRING and a_raw_val_idx != 0xFFFFFFFF and a_raw_val_idx < len(strings):
                    val_str = strings[a_raw_val_idx]
                else:
                    val_str = _format_attr_value(a_val_type, a_val_data, strings)

                attrs_str.append(f'{full_name}="{escape(val_str)}"')
                attr_pos += max(20, attr_size)

            indent = "  " * depth
            if attrs_str:
                joined = " ".join(attrs_str)
                lines.append(f"{indent}<{tag_name} {joined}>")
            else:
                lines.append(f"{indent}<{tag_name}>")
            depth += 1
        elif chunk_type == RES_XML_END_ELEMENT_TYPE:
            depth = max(0, depth - 1)
            _ns_idx, name_idx = struct.unpack_from("<II", data, pos + 16)
            tag_name = strings[name_idx] if 0 <= name_idx < len(strings) else f"tag_{name_idx}"
            indent = "  " * depth
            lines.append(f"{indent}</{tag_name}>")
        elif chunk_type == RES_XML_CDATA_TYPE:
            data_idx = struct.unpack_from("<I", data, pos + 16)[0]
            text = strings[data_idx] if 0 <= data_idx < len(strings) else ""
            if text.strip():
                lines.append(f"{'  ' * depth}{escape(text)}")

        pos += chunk_size

    xml_text = "\n".join(lines)
    return {
        "is_binary": True,
        "xml": xml_text,
        "strings": strings,
        "manifest": extract_manifest_summary_from_xml(xml_text),
    }


def extract_manifest_summary_from_xml(xml_text: str) -> dict[str, Any]:
    """Extract structured AndroidManifest.xml fields from decoded XML."""
    summary: dict[str, Any] = {
        "package": "",
        "version_name": "",
        "version_code": None,
        "min_sdk": None,
        "target_sdk": None,
        "app_name": "",
        "debuggable": False,
        "allow_backup": True,
        "uses_cleartext_traffic": None,
        "permissions": [],
        "activities": [],
        "services": [],
        "receivers": [],
        "providers": [],
        "exported_components": [],
    }
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return summary

    def _attr(elem: ET.Element, key: str, default: str = "") -> str:
        for k, v in elem.attrib.items():
            if k == key or k.endswith("}" + key) or k.endswith(":" + key):
                return v
        return default

    summary["package"] = root.attrib.get("package", _attr(root, "package"))
    summary["version_name"] = _attr(root, "versionName")
    vc = _attr(root, "versionCode")
    if vc.isdigit():
        summary["version_code"] = int(vc)

    uses_sdk = root.find("uses-sdk")
    if uses_sdk is not None:
        ms = _attr(uses_sdk, "minSdkVersion")
        ts = _attr(uses_sdk, "targetSdkVersion")
        if ms.isdigit():
            summary["min_sdk"] = int(ms)
        if ts.isdigit():
            summary["target_sdk"] = int(ts)

    for perm in root.findall("uses-permission"):
        pname = _attr(perm, "name")
        if pname:
            summary["permissions"].append(pname)

    app = root.find("application")
    if app is not None:
        summary["app_name"] = _attr(app, "label")
        dbg = _attr(app, "debuggable").lower()
        summary["debuggable"] = dbg == "true"
        ab = _attr(app, "allowBackup").lower()
        summary["allow_backup"] = ab != "false"
        ct = _attr(app, "usesCleartextTraffic").lower()
        if ct in ("true", "false"):
            summary["uses_cleartext_traffic"] = ct == "true"

        comp_map = {
            "activity": "activities",
            "activity-alias": "activities",
            "service": "services",
            "receiver": "receivers",
            "provider": "providers",
        }
        for tag, bucket in comp_map.items():
            for elem in app.findall(tag):
                cname = _attr(elem, "name")
                exported = _attr(elem, "exported").lower()
                has_intent = elem.find("intent-filter") is not None
                is_exported = exported == "true" or (exported == "" and has_intent)
                item = {
                    "name": cname,
                    "exported": is_exported,
                    "explicit_exported": exported or "implicit",
                    "has_intent_filter": has_intent,
                }
                summary[bucket].append(item)
                if is_exported:
                    summary["exported_components"].append({"type": tag, **item})

    return summary


def patch_axml_boolean_attribute(
    data: bytes,
    target_tag: str,
    attr_name: str,
    new_value: bool,
) -> tuple[bytes, bool]:
    """
    Safely patch an existing boolean attribute (e.g. debuggable, allowBackup, exported)
    in binary AXML in-place without corrupting chunk offsets.
    Returns (patched_bytes, was_modified).
    """
    if len(data) < 8:
        return data, False
    file_type, header_size, file_size = struct.unpack_from("<HHI", data, 0)
    if file_type != RES_XML_TYPE:
        return data, False

    buf = bytearray(data)
    pos = header_size
    strings: list[str] = []
    end_limit = min(len(buf), file_size)
    modified = False

    while pos + 8 <= end_limit:
        chunk_type, _hdr, chunk_size = struct.unpack_from("<HHI", buf, pos)
        if chunk_size < 8 or pos + chunk_size > len(buf):
            break
        if chunk_type == RES_STRING_POOL_TYPE:
            strings, _ = parse_string_pool(bytes(buf), pos)
        elif chunk_type == RES_XML_START_ELEMENT_TYPE:
            _ns_idx, name_idx, attr_start, attr_size, attr_count = struct.unpack_from(
                "<IIHHH", buf, pos + 16
            )
            tag = strings[name_idx] if 0 <= name_idx < len(strings) else ""
            if tag == target_tag:
                attr_pos = pos + 16 + attr_start
                for _ in range(attr_count):
                    if attr_pos + 20 > pos + chunk_size:
                        break
                    _a_ns, a_name_idx, _raw, _sz, _r0, a_type, _a_data = struct.unpack_from(
                        "<IIIHBBI", buf, attr_pos
                    )
                    aname = strings[a_name_idx] if 0 <= a_name_idx < len(strings) else ""
                    if aname == attr_name and a_type == TYPE_INT_BOOLEAN:
                        val_int = 0xFFFFFFFF if new_value else 0x00000000
                        struct.pack_into("<I", buf, attr_pos + 16, val_int)
                        modified = True
                    attr_pos += max(20, attr_size)
        pos += chunk_size

    return bytes(buf), modified
