"""Pure-Python ELF32/ELF64 parser for Android native .so libraries."""

from __future__ import annotations

import struct
from typing import Any

ELF_MAGIC = b"\x7fELF"

MACHINE_MAP = {
    0x03: "x86",
    0x28: "ARM (armeabi-v7a)",
    0x3E: "x86_64",
    0xB7: "AArch64 (arm64-v8a)",
    0xF3: "RISC-V",
}


def parse_elf(data: bytes, max_symbols: int = 300) -> dict[str, Any]:
    """Parse ELF header, CPU architecture, bitness, and exported dynamic symbols."""
    if len(data) < 52 or data[:4] != ELF_MAGIC:
        return {"valid": False, "error": "Not a valid ELF binary"}

    ei_class = data[4]  # 1 = 32-bit, 2 = 64-bit
    ei_data = data[5]   # 1 = little-endian, 2 = big-endian
    endian = "<" if ei_data == 1 else ">"
    bits = 32 if ei_class == 1 else (64 if ei_class == 2 else 0)
    if bits == 0:
        return {"valid": False, "error": f"Unsupported ELF class: {ei_class}"}

    e_type, e_machine = struct.unpack_from(f"{endian}HH", data, 16)
    arch = MACHINE_MAP.get(e_machine, f"Unknown (0x{e_machine:x})")

    symbols: list[str] = []
    try:
        if bits == 64 and len(data) >= 64:
            e_shoff = struct.unpack_from(f"{endian}Q", data, 40)[0]
            e_shentsize, e_shnum = struct.unpack_from(f"{endian}HH", data, 58)
            if e_shoff > 0 and e_shnum > 0 and e_shoff + e_shnum * e_shentsize <= len(data):
                sections = []
                for i in range(e_shnum):
                    off = e_shoff + i * e_shentsize
                    sh_name, sh_type, _flags, _addr, sh_offset, sh_size, sh_link, _info, _align, sh_entsize = struct.unpack_from(
                        f"{endian}IIQQQQIIQQ", data, off
                    )
                    sections.append((sh_type, sh_offset, sh_size, sh_link, sh_entsize))
                for sh_type, sh_offset, sh_size, sh_link, sh_entsize in sections:
                    if sh_type == 11 and sh_entsize >= 24 and sh_link < len(sections):  # SHT_DYNSYM
                        _, str_off, str_size, _, _ = sections[sh_link]
                        strtab = data[str_off : str_off + str_size]
                        count = sh_size // sh_entsize
                        for j in range(min(count, max_symbols)):
                            sym_pos = sh_offset + j * sh_entsize
                            st_name, st_info, _other, st_shndx = struct.unpack_from(f"{endian}IBBH", data, sym_pos)
                            if st_shndx != 0 and (st_info >> 4) in (1, 2) and st_name < len(strtab):
                                end = strtab.find(b"\x00", st_name)
                                name = strtab[st_name:end].decode("utf-8", errors="replace")
                                if name:
                                    symbols.append(name)
        elif bits == 32 and len(data) >= 52:
            e_shoff = struct.unpack_from(f"{endian}I", data, 32)[0]
            e_shentsize, e_shnum = struct.unpack_from(f"{endian}HH", data, 46)
            if e_shoff > 0 and e_shnum > 0 and e_shoff + e_shnum * e_shentsize <= len(data):
                sections = []
                for i in range(e_shnum):
                    off = e_shoff + i * e_shentsize
                    sh_name, sh_type, _flags, _addr, sh_offset, sh_size, sh_link, _info, _align, sh_entsize = struct.unpack_from(
                        f"{endian}IIIIIIIIII", data, off
                    )
                    sections.append((sh_type, sh_offset, sh_size, sh_link, sh_entsize))
                for sh_type, sh_offset, sh_size, sh_link, sh_entsize in sections:
                    if sh_type == 11 and sh_entsize >= 16 and sh_link < len(sections):
                        _, str_off, str_size, _, _ = sections[sh_link]
                        strtab = data[str_off : str_off + str_size]
                        count = sh_size // sh_entsize
                        for j in range(min(count, max_symbols)):
                            sym_pos = sh_offset + j * sh_entsize
                            st_name, _val, _sz, st_info, _other, st_shndx = struct.unpack_from(f"{endian}IIIBBH", data, sym_pos)
                            if st_shndx != 0 and (st_info >> 4) in (1, 2) and st_name < len(strtab):
                                end = strtab.find(b"\x00", st_name)
                                name = strtab[st_name:end].decode("utf-8", errors="replace")
                                if name:
                                    symbols.append(name)
    except Exception:
        pass

    return {
        "valid": True,
        "bits": bits,
        "endian": "little" if ei_data == 1 else "big",
        "architecture": arch,
        "type": "Shared Object (DYN)" if e_type == 3 else f"Type {e_type}",
        "exported_symbols": symbols,
        "exported_symbol_count": len(symbols),
    }
