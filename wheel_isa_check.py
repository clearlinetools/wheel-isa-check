#!/usr/bin/env python3
"""
wheel_isa_check.py — Zero-dependency MIT CLI for checking Linux x86-64 and aarch64 Python wheels
(.whl) and ELF64 shared libraries (.so) for unguarded AVX/AVX2/AVX-512 (x86-64) or
LSE / DotProd / I8MM / BF16 / SVE (aarch64) instructions (SIGILL risk) and GLIBC version floors
exceeding manylinux wheel tags.

Every executable code section is scanned (.text, .text.hot, .text.startup, ... and any other
SHF_EXECINSTR section except .plt*/.init/.fini) with a linear-sweep x86-64 instruction-length
decoder, so VEX/EVEX prefixes are only counted at instruction boundaries (v0.2.0 matched raw bytes).
Runtime-dispatch evidence is CPUID, XGETBV, STT_GNU_IFUNC symbols, R_X86_64_IRELATIVE relocations
and imported CPU-feature symbols such as libgcc's __cpu_model.

aarch64 (EM_AARCH64, v0.4.0): instructions are fixed 32-bit words, so each word of the same code
sections is matched against the A64 encodings of LSE atomics (ARMv8.1: CAS/CASP/SWP/LD<op>), DotProd
(SDOT/UDOT), I8MM, BF16 and the SVE/SVE2 encoding space. LSE inside the libgcc/compiler-rt
"outline atomics" helpers (guarded by a flag test, CBZ/CBNZ on x16) is counted separately and never
reported. Runtime-dispatch evidence is an imported getauxval-style symbol, an MRS read of an ID
register, STT_GNU_IFUNC symbols and R_AARCH64_IRELATIVE relocations. NEON (Advanced SIMD) is the
aarch64 baseline and is not reported.

Mach-O, PE and other ELF machines are counted as skipped, never as checked.

Exit codes: 0 = no blocking finding, 1 = flagged or unreadable archive, 2 = usage error.
`--fail-on-warning` also blocks on warnings and on binaries that could not be analyzed.

Requires only Python 3.9+ standard library (zipfile, struct, json, argparse).
Clearline Tools · MIT License · https://clearlinetools.github.io/wheel-native-abi-guard-lab.html
"""
from __future__ import annotations

import argparse
import array
import hashlib
import json
import pathlib
import re
import struct
import sys
import urllib.parse
import zipfile
import zlib
from typing import Any

__version__ = "0.4.0"

INFO_URI = "https://github.com/clearlinetools/wheel-isa-check"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

ELF_MAGIC = b"\x7fELF"
EM_X86_64 = 62
EM_AARCH64 = 183
SHT_RELA = 4
SHT_NOBITS = 8
SHT_DYNSYM = 11
SHT_GNU_VERNEED = 0x6FFFFFFE  # 0x6FFFFFFF is SHT_GNU_versym
SHF_EXECINSTR = 0x4
PT_LOAD = 1
PF_X = 0x1
STT_GNU_IFUNC = 10
R_X86_64_IRELATIVE = 37
R_AARCH64_IRELATIVE = 1032
MAX_VERNEED_RECORDS = 65536

# Rule thresholds.
WIDESPREAD_MIN_MODERN = 24  # v0.1.0 value, unchanged
WIDESPREAD_RATIO_PCT = 80  # v0.1.0 value, unchanged
LOCALIZED_EVEX_MIN = 8  # v0.1.0 value, unchanged
# v0.3.0 warning for binaries with no OS-support guard: the 75 % / 32-instruction rule that the
# 2026-12-20 prebuild test fixed for its objdump comparator before scoring.
NO_OS_GUARD_RATIO_PCT = 75
NO_OS_GUARD_MIN_MODERN = 32

# Undefined dynamic symbols that deliver CPU features checked elsewhere (the provider runs CPUID and
# XGETBV): libgcc (__builtin_cpu_supports, target_clones), glibc, FFmpeg and OpenSSL.
CPU_FEATURE_IMPORTS = (
    "__cpu_model", "__cpu_indicator_init", "__cpu_features2",
    "__x86_get_cpuid_feature_leaf", "_dl_x86_get_cpu_features", "av_get_cpu_flags", "OPENSSL_ia32cap_P",
)

# aarch64 (v0.4.0). Undefined dynamic symbols through which a binary learns the CPU features at run time.
# `getauxval` and `__getauxval` (libgcc outline atomics) are the two seen in the 2026-12-23 PyPI corpus;
# the others are documented entry points of compiler-rt, libgcc, FreeBSD, Android, OpenSSL and FFmpeg.
A64_CPU_FEATURE_IMPORTS = (
    "getauxval", "__getauxval", "elf_aux_info", "android_getCpuFeatures",
    "__aarch64_cpu_features", "__init_cpu_features", "__init_cpu_features_resolver",
    "__aarch64_have_lse_atomics", "OPENSSL_armcap_P", "av_get_cpu_flags",
)
# A family counts only from 2 instructions (one stray data word in .text can match an encoding), SVE only
# when at least 8 words of the SVE space come with a PTRUE/WHILE predicate setup, and the blocking verdict
# needs 24 such instructions (the same count as WIDESPREAD_MIN_MODERN).
A64_FAMILY_MIN = 2
A64_SVE_MIN = 8
A64_FLAG_MIN = 24
A64_OUTLINE_WINDOW = 3  # a CBZ/CBNZ on x16 at most this many words before an LSE instruction, no RET between

MACHO_THIN = {b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"}
MACHO_FAT = {b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"}
ELF_MACHINES = {3: "x86", 21: "ppc64", 22: "s390x", 40: "arm", 62: "x86-64", 183: "aarch64", 243: "riscv"}

SIBLING_RE = re.compile(r"[_-](?:avx(?:2|512)?|sse\d+)(?=\.)", re.IGNORECASE)
BINARY_NAME_RE = re.compile(r"\.(?:so(?:\.\d+)*|pyd|dll|dylib)$", re.IGNORECASE)
GLIBC_RE = re.compile(r"^GLIBC_([0-9]{1,4})\.([0-9]{1,4})(?:\.([0-9]{1,4}))?$")
MANYLINUX_RE = re.compile(r"manylinux_(\d{1,4})_(\d{1,4})_(?:x86_64|aarch64)", re.IGNORECASE)
LEGACY_MANYLINUX = {"manylinux1_x86_64": "2.5", "manylinux2010_x86_64": "2.12", "manylinux2014_x86_64": "2.17",
                    "manylinux2014_aarch64": "2.17"}
# Failures zipfile raises for damaged, encrypted or unsupported members.
ZIP_ERRORS = (zipfile.BadZipFile, zlib.error, EOFError, OSError, RuntimeError, ValueError)

RULES: list[tuple[str, str, str, str]] = [
    (
        "widespread-avx", "error",
        "Widespread AVX/AVX2/AVX-512 code",
        "Most vector code uses VEX/EVEX encodings, so the binary is likely to crash with SIGILL on CPUs "
        "without AVX. Build for the x86-64 baseline, or move this code behind runtime dispatch. "
        "This is a static heuristic; confirm on a CPU or emulator without AVX.",
    ),
    (
        "avx-without-os-guard", "warning",
        "Mostly AVX code in a binary that cannot check for AVX",
        "At least 75% of the vector code is VEX/EVEX encoded and the binary has no XGETBV, no IFUNC or "
        "IRELATIVE resolver and no imported CPU-feature symbol, so it cannot verify that the CPU and OS "
        "support AVX. Unless the importing code checks first, it crashes with SIGILL on CPUs without AVX. "
        "This is a static heuristic; confirm on a CPU or emulator without AVX.",
    ),
    (
        "localized-avx", "warning",
        "AVX/AVX-512 code without a detected runtime guard",
        "VEX/EVEX code was found, but no CPUID, XGETBV, IFUNC/IRELATIVE dispatch or CPU-feature import was "
        "detected in the same binary. "
        "Check that the caller tests CPU support first.",
    ),
    (
        "glibc-floor", "warning",
        "GLIBC requirement exceeds the manylinux tag",
        "The binary needs a newer GLIBC symbol version than the wheel's manylinux tag promises. "
        "Rebuild on an older baseline or retag the wheel.",
    ),
    (
        "unreadable-binary", "warning",
        "The archive or binary could not be analyzed",
        "The file is truncated, damaged or has no scannable code. This is not evidence that it is safe.",
    ),
    # v0.4.0 rules are appended so that the ruleIndex of every v0.3.0 rule stays the same.
    (
        "aarch64-unguarded-ext", "error",
        "Widespread aarch64 extension code in a binary that cannot check the CPU",
        "The binary holds at least 24 LSE, DotProd, I8MM, BF16 or SVE instructions outside the compiler's "
        "guarded outline-atomics helpers, and nothing in it can ask the CPU for these features (no getauxval-style "
        "import, no ID-register read, no IFUNC/IRELATIVE resolver). It is likely to crash with SIGILL on ARMv8.0 "
        "CPUs such as Cortex-A72 (Raspberry Pi 4, Graviton1). Build for the armv8-a baseline (no -mcpu=native), "
        "or dispatch at run time. This is a static heuristic; confirm on such a CPU or under qemu -cpu cortex-a72.",
    ),
    (
        "aarch64-ext-without-guard", "warning",
        "aarch64 extension code without a detected runtime guard",
        "A few LSE, DotProd, I8MM, BF16 or SVE instructions were found and nothing in the binary can ask the CPU "
        "for these features. Check that the caller tests CPU support first.",
    ),
]


def _glibc_key(ver: str) -> tuple[int, int, int]:
    parts = [int(p) for p in ver.split(".")]
    while len(parts) < 3:
        parts.append(0)
    return (parts[0], parts[1], parts[2])


def _read_cstr(buf: bytes, off: int) -> str:
    if off < 0 or off >= len(buf):
        return ""
    end = buf.find(b"\x00", off)
    if end < 0:
        end = len(buf)
    return buf[off:end].decode("utf-8", errors="replace")


# --------------------------------------------------------------------------- format detection

def is_elf64_x86_64(data: bytes) -> bool:
    if len(data) < 64:
        return False
    if data[:4] != ELF_MAGIC or data[4] != 2 or data[5] != 1:
        return False
    return struct.unpack_from("<H", data, 18)[0] == EM_X86_64


def classify_binary(data: bytes) -> tuple[str, str]:
    """Return (kind, label). kind: elf64-x86-64 | elf64-aarch64 | elf-truncated | elf-other | macho | pe | unknown."""
    magic = data[:4]
    if magic == ELF_MAGIC:
        if len(data) < 20:
            return "elf-truncated", "ELF (truncated header)"
        order = ">" if data[5] == 2 else "<"
        machine = struct.unpack_from(order + "H", data, 18)[0]
        if data[4] == 2 and data[5] == 1 and machine == EM_X86_64:
            return ("elf64-x86-64", "ELF64 x86-64") if len(data) >= 64 else ("elf-truncated", "ELF (truncated header)")
        if data[4] == 2 and data[5] == 1 and machine == EM_AARCH64:
            return ("elf64-aarch64", "ELF64 aarch64") if len(data) >= 64 else ("elf-truncated", "ELF (truncated header)")
        bits = {1: "32", 2: "64"}.get(data[4], "?")
        return "elf-other", f"ELF{bits} {ELF_MACHINES.get(machine, f'machine {machine}')}"
    if magic in MACHO_THIN:
        return "macho", "Mach-O"
    # Java class files share 0xCAFEBABE; there the next word is a version >= 45, not an arch count.
    if magic in MACHO_FAT and len(data) >= 8 and 0 < struct.unpack_from(">I", data, 4)[0] < 45:
        return "macho", "Mach-O universal"
    if data[:2] == b"MZ" and len(data) >= 64:
        pe = struct.unpack_from("<I", data, 60)[0]
        if data[pe : pe + 4] == b"PE\x00\x00":
            return "pe", "Windows PE"
    return "unknown", "unrecognized format"


# --------------------------------------------------------------------------- ELF parsing

def _is_code_section(sec: dict[str, Any]) -> bool:
    name = sec["name"]
    if sec["type"] in (0, SHT_NOBITS) or not sec["size"]:
        return False
    if name in (".init", ".fini", ".iplt") or name == ".plt" or name.startswith(".plt."):
        return False
    return bool(sec["flags"] & SHF_EXECINSTR) or name == ".text" or name.startswith(".text.")


def _read_section_table(data: bytes) -> list[dict[str, Any]]:
    """Return section headers with names, or [] when the table is absent or unusable."""
    shoff = struct.unpack_from("<Q", data, 40)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
    if not shoff or shentsize < 64 or shoff + shentsize > len(data):
        return []
    if shnum == 0:  # extended numbering: the real count is in section 0
        shnum = struct.unpack_from("<Q", data, shoff + 32)[0]
    if shstrndx == 0xFFFF:
        shstrndx = struct.unpack_from("<I", data, shoff + 40)[0]
    if not shnum or shoff + shnum * shentsize > len(data):
        return []

    secs: list[dict[str, Any]] = []
    for i in range(shnum):
        o = shoff + i * shentsize
        sh_name, sh_type, flags, _addr, offset, size, link = struct.unpack_from("<IIQQQQI", data, o)
        secs.append({
            "name_off": sh_name, "type": sh_type, "flags": flags, "offset": offset, "size": size,
            "link": link, "entsize": struct.unpack_from("<Q", data, o + 56)[0],
        })
    names = _section_bytes(data, secs[shstrndx]) if shstrndx < shnum else b""
    for s in secs:
        s["name"] = _read_cstr(names, s["name_off"])
    return secs


def _section_bytes(data: bytes, sec: dict[str, Any]) -> bytes:
    end = sec["offset"] + sec["size"]
    return data[sec["offset"] : end] if end <= len(data) else b""


def _exec_segments(data: bytes) -> list[tuple[str, int, int]]:
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    out: list[tuple[str, int, int]] = []
    if not phoff or phentsize < 56:
        return out
    for i in range(phnum):
        o = phoff + i * phentsize
        if o + 56 > len(data):
            break
        p_type, p_flags, p_offset, _va, _pa, filesz = struct.unpack_from("<IIQQQQ", data, o)
        if p_type == PT_LOAD and p_flags & PF_X and filesz:
            out.append((f"LOAD[{i}]", p_offset, filesz))
    return out


def _count_dynsym(data: bytes, sec: dict[str, Any], strings: bytes,
                  feature_names: tuple[str, ...] | None = None) -> tuple[int, list[str], list[str]]:
    if feature_names is None:
        feature_names = CPU_FEATURE_IMPORTS
    ifunc_count = 0
    pyinit: list[str] = []
    cpu_imports: set[str] = set()
    end = min(sec["offset"] + sec["size"], len(data))
    for so in range(sec["offset"], end - 23, sec["entsize"]):
        if data[so + 4] & 0x0F == STT_GNU_IFUNC:
            ifunc_count += 1
        st_name, _info, _other, shndx = struct.unpack_from("<IBBH", data, so)
        if shndx == 0 and st_name:  # undefined: provided by another library
            name = _read_cstr(strings, st_name)
            if name in feature_names:
                cpu_imports.add(name)
        if strings.startswith(b"PyInit_", st_name):
            pyinit.append(_read_cstr(strings, st_name))
    return ifunc_count, pyinit, sorted(cpu_imports)


def _count_rela_type(data: bytes, sec: dict[str, Any], rtype: int) -> int:
    end = min(sec["offset"] + sec["size"], len(data))
    count = 0
    for o in range(sec["offset"], end - 23, sec["entsize"]):
        if struct.unpack_from("<I", data, o + 8)[0] == rtype:
            count += 1
    return count


def _count_irelative(data: bytes, sec: dict[str, Any]) -> int:
    """Count R_X86_64_IRELATIVE entries: how hidden/static IFUNC resolvers appear in .rela.plt/.rela.dyn."""
    return _count_rela_type(data, sec, R_X86_64_IRELATIVE)


def _read_verneed(data: bytes, sec: dict[str, Any], strings: bytes) -> set[str]:
    found: set[str] = set()
    limit = sec["offset"] + sec["size"]
    if limit > len(data):
        return found
    pos = sec["offset"]
    budget = MAX_VERNEED_RECORDS  # bounds hostile, overlapping vn_next/vna_next chains
    while budget > 0 and pos + 16 <= limit:
        budget -= 1
        vn_cnt = struct.unpack_from("<H", data, pos + 2)[0]
        vn_aux, vn_next = struct.unpack_from("<II", data, pos + 8)
        aux = pos + vn_aux
        for _ in range(vn_cnt):
            if budget <= 0 or aux + 16 > limit:
                break
            budget -= 1
            vna_name, vna_next = struct.unpack_from("<II", data, aux + 8)
            m = GLIBC_RE.match(_read_cstr(strings, vna_name))
            if m:
                found.add(".".join(g for g in m.groups() if g))
            if not vna_next:
                break
            aux += vna_next
        if not vn_next:
            break
        pos += vn_next
    return found


def parse_elf64_sections(data: bytes, machine: int = EM_X86_64) -> dict[str, Any]:
    """Return code ranges, dispatch evidence and GLIBC versions.

    code_source is "sections", "segments" (no usable section table) or None (nothing to scan).
    truncated is True when any code range extends past the end of the file.
    """
    secs = _read_section_table(data)
    ranges = [(s["name"] or "(unnamed)", s["offset"], s["size"]) for s in secs if _is_code_section(s)]
    source = "sections"
    if not ranges:
        ranges = _exec_segments(data)
        source = "segments"

    code: list[tuple[str, bytes]] = []
    truncated = False
    covered = 0
    for name, off, size in sorted(ranges, key=lambda r: (r[1], -r[2])):
        if off + size > len(data):
            truncated = True
            continue
        if off < covered:  # overlapping headers are malformed; never scan the same bytes twice
            size -= covered - off
            off = covered
            if size <= 0:
                continue
        code.append((name, data[off : off + size]))
        covered = off + size

    ifunc_count = 0
    irelative_count = 0
    pyinit_symbols: list[str] = []
    cpu_feature_imports: list[str] = []
    glibc_set: set[str] = set()
    for sec in secs:
        if sec["type"] == SHT_RELA and sec["entsize"] >= 24:
            if machine == EM_AARCH64:
                irelative_count += _count_rela_type(data, sec, R_AARCH64_IRELATIVE)
            else:
                irelative_count += _count_irelative(data, sec)
    for sec_type in (SHT_DYNSYM, SHT_GNU_VERNEED):
        sec = next((s for s in secs if s["type"] == sec_type and s["link"] < len(secs)), None)
        if sec is None:
            continue
        strings = _section_bytes(data, secs[sec["link"]])
        if sec_type == SHT_GNU_VERNEED:
            glibc_set = _read_verneed(data, sec, strings)
        elif sec["entsize"] >= 24:
            ifunc_count, pyinit_symbols, cpu_feature_imports = _count_dynsym(
                data, sec, strings, A64_CPU_FEATURE_IMPORTS if machine == EM_AARCH64 else None)

    return {
        "code": code,
        "code_source": source if code else None,
        "truncated": truncated,
        "ifunc_count": ifunc_count,
        "irelative_count": irelative_count,
        "cpu_feature_imports": cpu_feature_imports,
        "pyinit_symbols": pyinit_symbols,
        "glibc_versions": sorted(glibc_set, key=_glibc_key),
    }


# --------------------------------------------------------------------------- instruction decoder
#
# Table entry bits: 1 = has ModRM, 0x80 = invalid in 64-bit mode, bits 1..3 = immediate kind:
#   1 imm8 · 2 imm16 · 3 imm32 (imm16 with 66) · 4 imm32/imm64(REX.W)/imm16(66) · 5 moffs64 (moffs32 with 67)
#   6 imm16+imm8 · 7 group 3 (TEST imm only for /0 and /1)
# 0x10 = rel32 branch displacement (always 4 bytes in 64-bit mode).
# The same tables are built by the same statements in check.mjs.

_M = 1
_INVALID = 0x80
_I8 = 1 << 1
_I16 = 2 << 1
_IZ = 3 << 1
_IV = 4 << 1
_MOFFS = 5 << 1
_I16_8 = 6 << 1
_GRP3 = 7 << 1
_REL32 = 0x10


def _build_one_byte_table() -> list[int]:
    t = [0] * 256
    for base in range(0, 0x40, 8):
        for k in range(4):
            t[base + k] = _M
        t[base + 4] = _I8
        t[base + 5] = _IZ
    for op in (0x06, 0x07, 0x0E, 0x16, 0x17, 0x1E, 0x1F, 0x27, 0x2F, 0x37, 0x3F, 0x60, 0x61, 0x62, 0x82,
               0x9A, 0xC4, 0xC5, 0xCE, 0xD4, 0xD5, 0xD6, 0xEA):
        t[op] = _INVALID
    t[0x63] = _M
    t[0x68] = _IZ
    t[0x69] = _M | _IZ
    t[0x6A] = _I8
    t[0x6B] = _M | _I8
    for op in range(0x70, 0x80):
        t[op] = _I8
    t[0x80] = _M | _I8
    t[0x81] = _M | _IZ
    t[0x83] = _M | _I8
    for op in range(0x84, 0x90):
        t[op] = _M
    for op in range(0xA0, 0xA4):
        t[op] = _MOFFS
    t[0xA8] = _I8
    t[0xA9] = _IZ
    for op in range(0xB0, 0xB8):
        t[op] = _I8
    for op in range(0xB8, 0xC0):
        t[op] = _IV
    t[0xC0] = _M | _I8
    t[0xC1] = _M | _I8
    t[0xC2] = _I16
    t[0xC6] = _M | _I8
    t[0xC7] = _M | _IZ
    t[0xC8] = _I16_8
    t[0xCA] = _I16
    t[0xCD] = _I8
    for op in range(0xD0, 0xD4):
        t[op] = _M
    for op in range(0xD8, 0xE0):
        t[op] = _M
    for op in range(0xE0, 0xE8):
        t[op] = _I8
    t[0xE8] = _REL32
    t[0xE9] = _REL32
    t[0xEB] = _I8
    t[0xF6] = _M | _GRP3
    t[0xF7] = _M | _GRP3
    t[0xFE] = _M
    t[0xFF] = _M
    return t


def _build_two_byte_table() -> list[int]:
    t = [_M] * 256
    for op in (0x05, 0x06, 0x07, 0x08, 0x09, 0x0B, 0x0E, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x37, 0x77,
               0xA0, 0xA1, 0xA2, 0xA8, 0xA9, 0xAA):
        t[op] = 0
    for op in range(0xC8, 0xD0):  # bswap
        t[op] = 0
    for op in range(0x80, 0x90):  # jcc rel32
        t[op] = _REL32
    for op in (0x0F, 0x70, 0x71, 0x72, 0x73, 0xA4, 0xAC, 0xBA, 0xC2, 0xC4, 0xC5, 0xC6):
        t[op] = _M | _I8
    for op in (0x04, 0x0A, 0x0C, 0x24, 0x25, 0x26, 0x27, 0x36, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
               0x7A, 0x7B, 0xA6, 0xA7):
        t[op] = _INVALID
    return t


def _build_sse_table() -> list[int]:
    """Legacy-SSE classes for the 0F map: 1 = XMM operand with any prefix, 2 = XMM operand only with a
    66/F2/F3 prefix (the unprefixed form is MMX or not a vector instruction)."""
    t = [0] * 256
    for lo, hi in ((0x10, 0x17), (0x28, 0x2F), (0x50, 0x5F)):
        for op in range(lo, hi + 1):
            t[op] = 1
    t[0xC2] = 1
    t[0xC6] = 1
    for lo, hi in ((0x60, 0x76), (0x7C, 0x7F), (0xD0, 0xFE)):
        for op in range(lo, hi + 1):
            t[op] = 2
    t[0xC4] = 2
    t[0xC5] = 2
    return t


def _build_vex_special_tables() -> list[list[int]]:
    """VEX-encoded instructions that are not AVX vector code: 1 = opmask (AVX-512), 2 = general-purpose/state."""
    map1, map2, map3 = [0] * 256, [0] * 256, [0] * 256
    for op in (0x41, 0x42, 0x44, 0x45, 0x46, 0x47, 0x4A, 0x4B, 0x90, 0x91, 0x92, 0x93, 0x98, 0x99):
        map1[op] = 1
    map1[0x77] = 2  # vzeroupper / vzeroall
    map1[0xAE] = 2  # vldmxcsr / vstmxcsr
    for op in (0xF2, 0xF3, 0xF5, 0xF6, 0xF7):  # BMI1/BMI2
        map2[op] = 2
    for op in (0x30, 0x31, 0x32, 0x33):  # kshift
        map3[op] = 1
    map3[0xF0] = 2  # rorx
    return [[], map1, map2, map3]


_ONE_BYTE = _build_one_byte_table()
_TWO_BYTE = _build_two_byte_table()
_SSE_CLASS = _build_sse_table()
_VEX_SPECIAL = _build_vex_special_tables()
# Opcodes of the 0F-style maps (legacy map 1, VEX/EVEX map 1 and EVEX map 5) that end with an imm8.
_MAP1_IMM8 = [int(op in (0x70, 0x71, 0x72, 0x73, 0xC2, 0xC4, 0xC5, 0xC6)) for op in range(256)]
_IS_PREFIX = [int(b in (0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3)) for b in range(256)]


def scan_x86_64_code(code: bytes) -> dict[str, Any]:
    """Linear-sweep decode of one executable section.

    Counts, at instruction boundaries only: legacy SSE instructions with an XMM operand, VEX-encoded
    vector instructions, EVEX-encoded and opmask instructions (AVX-512; evex_total includes the
    mask_total opmask instructions), CPUID and XGETBV. Regions are 4 KiB windows of the section.
    """
    n = len(code)
    region_legacy = [0] * ((n >> 12) + 1)
    region_modern = [0] * ((n >> 12) + 1)
    legacy_total = vex_total = evex_total = mask_total = 0
    cpuid_count = xgetbv_count = insn_count = invalid_count = 0
    one_byte, two_byte, sse_class, vex_special = _ONE_BYTE, _TWO_BYTE, _SSE_CLASS, _VEX_SPECIAL
    map1_imm8, is_prefix = _MAP1_IMM8, _IS_PREFIX

    i = 0
    while i < n:
        start = i
        b = code[i]
        p66 = p67 = rep = rex_w = False
        if is_prefix[b]:
            guard = 0
            while is_prefix[b] and guard < 14:
                if b == 0x66:
                    p66 = True
                elif b == 0x67:
                    p67 = True
                elif b == 0xF2 or b == 0xF3:
                    rep = True
                guard += 1
                i += 1
                if i >= n:
                    break
                b = code[i]
            if i >= n:
                break
        if b & 0xF0 == 0x40:
            rex_w = b & 0x08 != 0
            i += 1
            if i >= n:
                break
            b = code[i]

        cls = 0  # 1 legacy SSE, 2 VEX vector, 3 EVEX, 4 VEX-encoded opmask (AVX-512)
        special = 0  # 1 cpuid, 2 candidate xgetbv
        pos = i + 1
        if b == 0xC5 or b == 0xC4:
            if i + (2 if b == 0xC5 else 3) >= n:
                break
            if b == 0xC5:
                vmap = 1
                op = code[i + 2]
                pos = i + 3
            else:
                vmap = code[i + 1] & 0x1F
                op = code[i + 3]
                pos = i + 4
            if vmap < 1 or vmap > 3:
                info = _INVALID
            else:
                sp = vex_special[vmap][op]
                cls = 4 if sp == 1 else 0 if sp == 2 else 2
                if vmap == 1:
                    info = 0 if op == 0x77 else 3 if map1_imm8[op] else 1
                else:
                    info = 1 if vmap == 2 else 3
        elif b == 0x62:
            if i + 4 >= n:
                break
            p0 = code[i + 1]
            vmap = p0 & 0x07
            if p0 & 0x08 or not code[i + 2] & 0x04 or vmap == 0 or vmap == 4 or vmap == 7:
                info = _INVALID
            else:
                op = code[i + 4]
                pos = i + 5
                cls = 3
                if vmap == 1 or vmap == 5:
                    info = 3 if map1_imm8[op] else 1
                else:
                    info = 3 if vmap == 3 else 1
        elif b == 0x8F and i + 1 < n and code[i + 1] & 0x1F >= 8:  # AMD XOP
            vmap = code[i + 1] & 0x1F
            if i + 3 >= n:
                break
            if vmap > 10:
                info = _INVALID
            else:
                pos = i + 4
                cls = 2
                info = 3 if vmap == 8 else 1 if vmap == 9 else _M | _IZ
        elif b == 0x0F:
            if i + 1 >= n:
                break
            b1 = code[i + 1]
            if b1 == 0x38:
                if i + 2 >= n:
                    break
                op = code[i + 2]
                pos = i + 3
                info = 1
                if (op < 0xF0 and (op < 0x80 or op > 0x82)) if p66 else (not rep and 0xC8 <= op <= 0xCD):
                    cls = 1
            elif b1 == 0x3A:
                if i + 2 >= n:
                    break
                pos = i + 3
                info = 3
                if p66 or code[i + 2] == 0xCC:
                    cls = 1
            else:
                pos = i + 2
                info = two_byte[b1]
                sse = sse_class[b1]
                if sse == 1 or (sse == 2 and (p66 or rep)):
                    cls = 1
                elif b1 == 0xA2:
                    special = 1
                elif b1 == 0x01:
                    special = 2
        else:
            info = one_byte[b]

        if info & 0x80:
            invalid_count += 1
            i = start + 1
            continue

        reg = 0
        if info & 1:
            if pos >= n:
                break
            modrm = code[pos]
            pos += 1
            if modrm < 0xC0:
                rm = modrm & 0x07
                if rm == 4:
                    if pos >= n:
                        break
                    if modrm < 0x40 and code[pos] & 0x07 == 5:
                        pos += 4
                    pos += 1
                elif modrm < 0x40 and rm == 5:
                    pos += 4
                if modrm >= 0x80:
                    pos += 4
                elif modrm >= 0x40:
                    pos += 1
            elif special == 2 and modrm == 0xD0:
                special = 3  # 0F 01 D0 = xgetbv
            reg = (modrm >> 3) & 0x07
        imm = info & 0x0E
        if imm:
            if imm == _I8:
                pos += 1
            elif imm == _IZ:
                pos += 2 if p66 and not rex_w else 4
            elif imm == _IV:
                pos += 8 if rex_w else 2 if p66 else 4
            elif imm == _I16:
                pos += 2
            elif imm == _MOFFS:
                pos += 4 if p67 else 8
            elif imm == _I16_8:
                pos += 3
            elif reg < 2:  # group 3: TEST r/m, imm
                pos += 1 if b == 0xF6 else 2 if p66 and not rex_w else 4
        if info & 0x10:
            pos += 4
        if pos > n:
            break  # instruction runs past the end of the section

        insn_count += 1
        if cls:
            if cls == 1:
                legacy_total += 1
                region_legacy[start >> 12] += 1
            elif cls == 2:
                vex_total += 1
                region_modern[start >> 12] += 1
            else:
                evex_total += 1
                if cls == 4:
                    mask_total += 1
                region_modern[start >> 12] += 1
        elif special == 1:
            cpuid_count += 1
        elif special == 3:
            xgetbv_count += 1
        i = pos

    active_regions = 0
    dominant_regions = 0
    for leg, mod in zip(region_legacy, region_modern):
        if mod + leg >= 4:
            active_regions += 1
            if mod >= 4 * leg:
                dominant_regions += 1

    return _with_totals({
        "legacy_total": legacy_total,
        "vex_total": vex_total,
        "evex_total": evex_total,
        "mask_total": mask_total,
        "active_regions": active_regions,
        "dominant_regions": dominant_regions,
        "cpuid_count": cpuid_count,
        "xgetbv_count": xgetbv_count,
        "insn_count": insn_count,
        "invalid_count": invalid_count,
    })


def _with_totals(counts: dict[str, int]) -> dict[str, Any]:
    modern = counts["vex_total"] + counts["evex_total"]
    vector = modern + counts["legacy_total"]
    return {
        **counts,
        "modern_total": modern,
        "vector_total": vector,
        # Rounded half up with integers so that check.mjs produces the identical value.
        "modern_ratio": (modern * 20000 + vector) // (2 * vector) / 10000 if vector else 0.0,
    }


def _percent(stats: dict[str, Any]) -> int:
    """VEX/EVEX share of the vector instructions, rounded half up (integer arithmetic, as in check.mjs)."""
    vector = stats["vector_total"]
    return (stats["modern_total"] * 200 + vector) // (2 * vector) if vector else 0


def _merge_stats(stats: list[dict[str, Any]]) -> dict[str, Any]:
    keys = ("legacy_total", "vex_total", "evex_total", "mask_total", "active_regions", "dominant_regions",
            "cpuid_count", "xgetbv_count", "insn_count", "invalid_count")
    return _with_totals({k: sum(s[k] for s in stats) for k in keys})


def _is_widespread(stats: dict[str, Any]) -> bool:
    """v0.1.0 rule, unchanged: >= 80 % VEX/EVEX and two thirds of the active 4 KiB regions dominated by it."""
    return (
        stats["modern_total"] >= WIDESPREAD_MIN_MODERN
        and stats["active_regions"] > 0
        and stats["dominant_regions"] * 3 >= stats["active_regions"] * 2
        and stats["modern_total"] * 100 >= stats["vector_total"] * WIDESPREAD_RATIO_PCT
    )


def _is_avx_majority(stats: dict[str, Any]) -> bool:
    """v0.3.0 rule: at least 75 % VEX/EVEX (only evaluated when the binary has no OS-support guard)."""
    return (
        stats["modern_total"] >= NO_OS_GUARD_MIN_MODERN
        and stats["modern_total"] * 100 >= stats["vector_total"] * NO_OS_GUARD_RATIO_PCT
    )


# --------------------------------------------------------------------------- aarch64 (v0.4.0)
#
# A64 instructions are 32-bit little-endian words. The masks below are the fixed bits of the encodings in
# the Arm A-profile A64 instruction set; each was derived from LLVM 18 `llvm-mc --show-encoding` output and
# checked against `llvm-objdump` on every aarch64 binary of the 2026-12-23 PyPI corpus (see REPORT.md).
# The same masks are applied by the same statements in check.mjs.

_A64_RET = 0xD65F03C0


def _build_a64_top_table() -> list[int]:
    """Candidate class by the top byte of the word; 0 = not a candidate (skipped at once)."""
    t = [0] * 256
    for b in range(256):
        if b & 0x1E == 0x04:
            t[b] = 1  # SVE/SVE2 encoding space (bits 28:25 = 0010)
        elif b & 0x3F == 0x38:
            t[b] = 2  # atomic memory operations share this byte with register-offset loads
        elif b & 0x3F == 0x08:
            t[b] = 3  # CAS/CASP share this byte with the exclusive loads and stores
        elif b & 0x9F == 0x0E:
            t[b] = 4  # Advanced SIMD three-same
        elif b & 0x9F == 0x0F:
            t[b] = 5  # Advanced SIMD by element
        elif b == 0xD5:
            t[b] = 6  # system instructions (MRS)
        elif b == 0x1E:
            t[b] = 7  # scalar floating point (BFCVT)
    return t


_A64_TOP = _build_a64_top_table()
_A64_KEYS = ("lse_total", "lse_outlined", "lse_inline", "dotprod_total", "i8mm_total", "bf16_total",
             "sve_total", "sve_pred_total", "mrs_id_count", "word_count")


def scan_aarch64_code(code: bytes) -> dict[str, int]:
    """Classify every 32-bit word of one executable section.

    lse_total = CAS/CASP/SWP/LD<op> (ST<op> aliases included); lse_outlined = those with a CBZ/CBNZ on
    w16/x16 in the three words before and no RET in between (the libgcc/compiler-rt outline-atomics
    helper shape);
    sve_total = words in the SVE/SVE2 encoding space (allocated or not); sve_pred_total = PTRUE(S)/WHILE*;
    mrs_id_count = MRS of an ID register (op0=3, op1=0, CRn=0), the trapped-and-emulated feature probe.
    """
    n = len(code) >> 2
    words = array.array("I")
    if words.itemsize != 4:  # pragma: no cover - platforms where C unsigned int is not 32 bits
        words = array.array("L")
    words.frombytes(code[: n << 2])
    if sys.byteorder == "big":  # pragma: no cover
        words.byteswap()
    top = _A64_TOP
    lse = outlined = dot = i8mm = bf16 = sve = sve_pred = mrs = 0
    for i, w in enumerate(words):
        k = top[w >> 24]
        if not k:
            continue
        if k == 1:
            sve += 1
            if w & 0xFF3EFC10 == 0x2518E000 or w & 0xFF20E000 == 0x25200000:
                sve_pred += 1
        elif k == 2 or k == 3:
            if k == 2:
                # size 111 0 00 A R 1 Rs o3 opc 00 Rn Rt: o3=0 is LD<op>, o3=1 with opc=000 is SWP
                hit = w & 0x3F200C00 == 0x38200000 and (not w & 0x8000 or not w & 0x7000)
            else:
                # CAS; CASP (its register pairs start at an even register: bit 16 of Rs and bit 0 of Rt are 0)
                hit = w & 0x3FA07C00 == 0x08A07C00 or w & 0xBFA17C01 == 0x08207C00
            if hit:
                lse += 1
                j = i - 1
                stop = i - A64_OUTLINE_WINDOW
                if stop < 0:
                    stop = 0
                while j >= stop:
                    x = words[j]
                    if x == _A64_RET:  # another function ends here: its flag test does not guard this one
                        break
                    if x & 0x7E00001F == 0x34000010:  # CBZ/CBNZ w16|x16
                        outlined += 1
                        break
                    j -= 1
        elif k == 4:
            if w & 0x9FE0FC00 == 0x0E809400:  # SDOT/UDOT (vector)
                dot += 1
            elif w & 0xBFE0FC00 == 0x0E809C00 or w & 0xDFE0FC00 == 0x4E80A400 or w & 0xFFE0FC00 == 0x4E80AC00:
                i8mm += 1  # USDOT (vector), SMMLA/UMMLA, USMMLA
            elif (w & 0xBFE0FC00 == 0x2E40FC00 or w & 0xFFE0FC00 == 0x6E40EC00 or w & 0xBFE0FC00 == 0x2EC0FC00
                  or w & 0xBFFFFC00 == 0x0EA16800):
                bf16 += 1  # BFDOT (vector), BFMMLA, BFMLALB/T (vector), BFCVTN(2)
        elif k == 5:
            if w & 0x9FC0F400 == 0x0F80E000:  # SDOT/UDOT (by element)
                dot += 1
            elif w & 0xBF00F400 == 0x0F00F000:  # opcode 1111, U=0: SUDOT/USDOT or BFDOT/BFMLAL (by element)
                if w & 0x00400000:
                    bf16 += 1
                else:
                    i8mm += 1
        elif k == 6:
            if w & 0xFFFFF000 == 0xD5380000:
                mrs += 1
        elif w & 0xFFFFFC00 == 0x1E634000:  # BFCVT
            bf16 += 1
    return {
        "lse_total": lse, "lse_outlined": outlined, "lse_inline": lse - outlined, "dotprod_total": dot,
        "i8mm_total": i8mm, "bf16_total": bf16, "sve_total": sve, "sve_pred_total": sve_pred,
        "mrs_id_count": mrs, "word_count": n,
    }


def _a64_unguarded(stats: dict[str, int]) -> tuple[int, list[str]]:
    """Extension instructions that count for the aarch64 rules, and the families they belong to."""
    total = 0
    families: list[str] = []
    if stats["lse_inline"] >= A64_FAMILY_MIN:
        total += stats["lse_inline"]
        families.append(f"LSE={stats['lse_inline']}")
    for label, key in (("DotProd", "dotprod_total"), ("I8MM", "i8mm_total"), ("BF16", "bf16_total")):
        if stats[key] >= A64_FAMILY_MIN:
            total += stats[key]
            families.append(f"{label}={stats[key]}")
    if stats["sve_total"] >= A64_SVE_MIN and stats["sve_pred_total"] > 0:
        total += stats["sve_total"]
        families.append(f"SVE={stats['sve_total']}")
    return total, families


def _analyze_aarch64(filename: str, parsed: dict[str, Any], info: dict[str, Any]) -> dict[str, Any]:
    scans = [scan_aarch64_code(blob) for _, blob in parsed["code"]]
    a64 = {k: sum(s[k] for s in scans) for k in _A64_KEYS}
    ext_total, families = _a64_unguarded(a64)
    a64["ext_total"] = ext_total
    # The x86-64 counters stay present (all zero) so that consumers of v0.3.0 reports keep working.
    stats = info["stats"] = {**_merge_stats([]), **a64}
    imports = parsed["cpu_feature_imports"]
    has_guard = bool(imports or a64["mrs_id_count"] or parsed["ifunc_count"] or parsed["irelative_count"])
    signals = (
        f"CPU-feature imports={'+'.join(imports) if imports else 0}, MRS ID reads={a64['mrs_id_count']}, "
        f"IFUNC={parsed['ifunc_count']}, IRELATIVE={parsed['irelative_count']}"
    )

    status, rule = "clean", None
    reason = "Baseline aarch64 code (no LSE/DotProd/I8MM/BF16/SVE outside guarded outline-atomics helpers)."
    if ext_total and not has_guard:
        if ext_total >= A64_FLAG_MIN:
            status, rule = "flagged", "aarch64-unguarded-ext"
            tail = "— high risk of SIGILL on ARMv8.0 CPUs (Cortex-A72: Raspberry Pi 4, Graviton1)."
        else:
            status, rule = "warning", "aarch64-ext-without-guard"
            tail = "— unless the importer checks the CPU first, it crashes with SIGILL on CPUs without them."
        reason = (
            f"{ext_total} aarch64 extension instructions ({', '.join(families)}) and nothing in this binary can "
            f"check the CPU for them ({signals}) {tail}"
        )
    elif parsed["truncated"]:
        status, rule = "unreadable", "unreadable-binary"
        reason = "Some executable code extends past the end of the file (truncated); the rest looks baseline."
    elif ext_total:
        reason = f"aarch64 extension code ({', '.join(families)}) with runtime detection ({signals})."
    elif stats["lse_outlined"]:
        reason = (f"Baseline aarch64 code; {stats['lse_outlined']} LSE instruction(s) sit in guarded "
                  "outline-atomics helpers.")
    if parsed["code_source"] == "segments":
        reason += (" Section headers are unavailable: executable segments were scanned; "
                   "GLIBC, IFUNC, IRELATIVE and imports were not checked.")
    return _member(filename, status, reason, rule, **info)


# --------------------------------------------------------------------------- reports

def _member(filename: str, status: str, reason: str, rule: str | None = None, **extra: Any) -> dict[str, Any]:
    return {
        "filename": filename, "status": status, "reason": reason, "rule": rule,
        "glibc_max": None, "ifunc_count": 0, "irelative_count": 0, "cpu_feature_imports": [],
        "code_source": None, "sections_scanned": [], "pyinit_symbols": [], "stats": None, "arch": None,
        **extra,
    }


def analyze_elf64(filename: str, data: bytes) -> dict[str, Any] | None:
    """Analyze one binary. Returns None when it is not an ELF64 x86-64 or aarch64 file."""
    kind, label = classify_binary(data)
    if kind == "elf-truncated":
        return _member(filename, "unreadable", f"{label}; not analyzed.", "unreadable-binary")
    if kind not in ("elf64-x86-64", "elf64-aarch64"):
        return None
    aarch64 = kind == "elf64-aarch64"
    arch = "aarch64" if aarch64 else "x86-64"
    try:
        parsed = parse_elf64_sections(data, EM_AARCH64 if aarch64 else EM_X86_64)
    except (struct.error, IndexError, ValueError, OverflowError) as exc:
        return _member(filename, "unreadable", f"Malformed ELF structure: {exc}", "unreadable-binary", arch=arch)

    code = parsed["code"]
    info = {
        "arch": arch,
        "glibc_max": parsed["glibc_versions"][-1] if parsed["glibc_versions"] else None,
        "ifunc_count": parsed["ifunc_count"],
        "irelative_count": parsed["irelative_count"],
        "cpu_feature_imports": parsed["cpu_feature_imports"],
        "code_source": parsed["code_source"],
        "sections_scanned": [name for name, _ in code],
        "pyinit_symbols": parsed["pyinit_symbols"],
    }
    if not code:
        reason = ("Executable code extends past the end of the file (truncated)." if parsed["truncated"]
                  else "No executable code found (section and program headers are missing or unusable).")
        return _member(filename, "unreadable", reason, "unreadable-binary", **info)
    if aarch64:
        return _analyze_aarch64(filename, parsed, info)

    per_section = [(name, scan_x86_64_code(blob)) for name, blob in code]
    stats = info["stats"] = _merge_stats([s for _, s in per_section])
    imports = parsed["cpu_feature_imports"]
    # A correct AVX check needs XGETBV (OS-enabled YMM/ZMM state). IFUNC/IRELATIVE resolvers and imported
    # CPU-feature symbols get it from another library. CPUID alone cannot establish that AVX is usable.
    has_os_guard = bool(stats["xgetbv_count"] or parsed["ifunc_count"] or parsed["irelative_count"] or imports)
    has_dispatch = has_os_guard or stats["cpuid_count"] > 0
    avx_sections = [name for name, s in per_section if _is_widespread(s)]
    signals = (
        f"CPUID={stats['cpuid_count']}, XGETBV={stats['xgetbv_count']}, IFUNC={parsed['ifunc_count']}, "
        f"IRELATIVE={parsed['irelative_count']}, CPU-feature imports={'+'.join(imports) if imports else 0}"
    )
    pct = _percent(stats)

    status, rule = "clean", None
    reason = "Baseline x86-64 vector encoding (no widespread AVX/AVX-512 dominance detected)."
    if _is_widespread(stats):
        status, rule = "flagged", "widespread-avx"
        reason = (
            f"Widespread VEX/EVEX vector encoding ({pct}% modern across "
            f"{stats['dominant_regions']}/{stats['active_regions']} active 4 KiB regions in "
            f"{', '.join(info['sections_scanned'])}) — high risk of SIGILL on x86-64-v2 CPUs."
        )
    elif not has_os_guard and _is_avx_majority(stats):
        status, rule = "warning", "avx-without-os-guard"
        reason = (
            f"VEX/EVEX is {pct}% of the vector code ({stats['modern_total']} instructions) and nothing in this "
            f"binary can check that AVX is usable ({signals}) — unless the importer checks the CPU first, "
            "it crashes with SIGILL on CPUs without AVX."
        )
    elif avx_sections and not has_dispatch:
        status, rule = "warning", "localized-avx"
        reason = (
            f"AVX/AVX-512 dominates section(s) {', '.join(avx_sections)} without detected "
            "CPUID/XGETBV/IFUNC/IRELATIVE guards or CPU-feature imports — inspect the callers of this code."
        )
    elif stats["evex_total"] >= LOCALIZED_EVEX_MIN and not has_dispatch:
        status, rule = "warning", "localized-avx"
        reason = (
            f"Localized AVX-512 (EVEX) instructions ({stats['evex_total']}) without detected "
            "CPUID/XGETBV/IFUNC/IRELATIVE guards or CPU-feature imports — inspect initialization path."
        )
    elif parsed["truncated"]:
        status, rule = "unreadable", "unreadable-binary"
        reason = "Some executable code extends past the end of the file (truncated); the rest looks baseline."
    elif stats["modern_total"] > 0 and has_dispatch:
        reason = (
            f"AVX/AVX-512 ({stats['modern_total']}) alongside legacy SSE ({stats['legacy_total']}) "
            f"with runtime dispatch ({signals})."
        )
    if parsed["code_source"] == "segments":
        reason += (" Section headers are unavailable: executable segments were scanned; "
                   "GLIBC, IFUNC and IRELATIVE were not checked.")
    return _member(filename, status, reason, rule, **info)


def analyze_path(target: pathlib.Path) -> dict[str, Any]:
    """Analyze a wheel or a single binary. Raises ValueError when the file is neither."""
    raw = target.read_bytes()
    name = target.name
    members: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    siblings = 0

    def visit(filename: str, data: bytes) -> bool:
        """Record one candidate binary; False when its format is not recognized."""
        rep = analyze_elf64(filename, data)
        if rep:
            members.append(rep)
            return True
        kind, label = classify_binary(data)
        if kind == "unknown":
            return False
        skipped.append({"filename": filename, "kind": kind, "format": label})
        return True

    if visit(name, raw):
        return _summarize(name, members, siblings, skipped)
    if not zipfile.is_zipfile(target):
        if BINARY_NAME_RE.search(name):  # e.g. a linker script or placeholder named *.so
            skipped.append({"filename": name, "kind": "unknown", "format": "unrecognized format"})
            return _summarize(name, members, siblings, skipped)
        raise ValueError("not a valid .whl (ZIP) archive or a recognized native binary")

    try:
        with zipfile.ZipFile(target) as zf:
            all_names = set(zf.namelist())
            for info in zf.infolist():
                fname = info.filename
                lower = fname.lower()
                named_binary = bool(BINARY_NAME_RE.search(fname))
                if info.is_dir() or not (named_binary or ".so" in lower or ".libs/" in lower):
                    continue
                sibling = SIBLING_RE.sub("", fname)
                if sibling != fname and sibling in all_names:
                    siblings += 1
                    continue
                try:
                    payload = zf.read(info)
                except ZIP_ERRORS as exc:
                    members.append(_member(fname, "unreadable", f"Cannot read archive member: {exc}", "unreadable-binary"))
                    continue
                if not visit(fname, payload) and named_binary:
                    skipped.append({"filename": fname, "kind": "unknown", "format": "unrecognized format"})
    except ZIP_ERRORS as exc:
        raise ValueError(f"damaged ZIP archive: {exc}") from exc
    return _summarize(name, members, siblings, skipped)


def _claimed_glibc(archive_name: str) -> str | None:
    """Lowest GLIBC promised by the wheel's manylinux tags (compressed tag sets list several)."""
    claims = [f"{m.group(1)}.{m.group(2)}" for m in MANYLINUX_RE.finditer(archive_name)]
    claims += [ver for tag, ver in LEGACY_MANYLINUX.items() if tag in archive_name.lower()]
    return min(claims, key=_glibc_key) if claims else None


def _summarize(
    archive_name: str,
    members: list[dict[str, Any]],
    siblings: int,
    skipped: list[dict[str, str]],
) -> dict[str, Any]:
    def count(status: str) -> int:
        return sum(m["status"] == status for m in members)

    glibcs = [m["glibc_max"] for m in members if m["glibc_max"]]
    max_glibc = max(glibcs, key=_glibc_key) if glibcs else None
    claimed = _claimed_glibc(archive_name)
    verdict = next((s for s in ("flagged", "warning", "unreadable") if count(s)), "clean") if members else "no_elf"
    non_linux = [s for s in skipped if s["kind"] in ("macho", "pe")]
    return {
        "archive": archive_name,
        "verdict": verdict,
        "elf_count": len(members),
        "flagged_count": count("flagged"),
        "warning_count": count("warning"),
        "unreadable_count": count("unreadable"),
        "skipped_siblings": siblings,
        "skipped_non_linux_binaries": len(non_linux),
        "skipped_other_binaries": len(skipped) - len(non_linux),
        "skipped_members": skipped,
        "claimed_manylinux": claimed,
        "max_glibc": max_glibc,
        "glibc_mismatch": bool(claimed and max_glibc and _glibc_key(max_glibc) > _glibc_key(claimed)),
        "members": members,
    }


def _error_report(target: pathlib.Path, exc: Exception) -> dict[str, Any]:
    return {**_summarize(target.name, [], 0, []), "verdict": "error", "error": str(exc)}


# --------------------------------------------------------------------------- SARIF 2.1.0

def _artifact_location(path: pathlib.Path) -> dict[str, str]:
    """URI relative to the working directory, or an absolute file: URI outside it."""
    p = path.resolve()
    try:
        rel = p.relative_to(pathlib.Path.cwd().resolve())
    except ValueError:
        return {"uri": p.as_uri()}
    return {"uri": urllib.parse.quote(rel.as_posix()), "uriBaseId": "%SRCROOT%"}


def to_sarif(reports: list[tuple[pathlib.Path, dict[str, Any]]]) -> dict[str, Any]:
    rule_index = {rule[0]: i for i, rule in enumerate(RULES)}
    results: list[dict[str, Any]] = []

    def add(path: pathlib.Path, rule: str, level: str, text: str, member: str | None = None) -> None:
        location: dict[str, Any] = {
            "physicalLocation": {
                "artifactLocation": _artifact_location(path),
                "region": {"startLine": 1},  # binaries have no lines; code scanning needs a region
            },
        }
        if member:
            location["logicalLocations"] = [{"fullyQualifiedName": f"{path.name}/{member}", "kind": "module"}]
        # Every result sits on line 1, so give each one its own identity.
        identity = "\0".join((rule, path.name, member or ""))
        results.append({
            "ruleId": rule,
            "ruleIndex": rule_index[rule],
            "level": level,
            "message": {"text": text},
            "locations": [location],
            "partialFingerprints": {
                "primaryLocationLineHash": hashlib.sha256(identity.encode("utf-8", "replace")).hexdigest()[:16] + ":1",
            },
        })

    for path, rep in reports:
        if rep["verdict"] == "error":
            add(path, "unreadable-binary", "error", f"{rep['archive']}: {rep['error']}")
        for m in rep["members"]:
            if m["rule"]:
                level = "error" if m["status"] == "flagged" else "warning"
                add(path, m["rule"], level, f"{m['filename']}: {m['reason']}", m["filename"])
        if rep["glibc_mismatch"]:
            worst = next(m["filename"] for m in rep["members"] if m["glibc_max"] == rep["max_glibc"])
            add(path, "glibc-floor", "warning",
                f"{worst} requires GLIBC_{rep['max_glibc']}, but the wheel tag promises "
                f"GLIBC {rep['claimed_manylinux']}.", worst)

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "wheel-isa-check",
                    "version": __version__,
                    "semanticVersion": __version__,
                    "informationUri": INFO_URI,
                    "rules": [
                        {
                            "id": rid,
                            "name": "".join(part.capitalize() for part in rid.split("-")),
                            "shortDescription": {"text": short},
                            "fullDescription": {"text": full},
                            "help": {"text": full},
                            "helpUri": INFO_URI,
                            "defaultConfiguration": {"level": level},
                            "properties": {"tags": ["python-wheel", "portability"]},
                        }
                        for rid, level, short, full in RULES
                    ],
                },
            },
            "originalUriBaseIds": {
                "%SRCROOT%": {
                    "uri": pathlib.Path.cwd().resolve().as_uri().rstrip("/") + "/",
                    "description": {"text": "The working directory of the scan."},
                },
            },
            "results": results,
            "properties": {
                "skipped_non_linux_binaries": sum(r["skipped_non_linux_binaries"] for _, r in reports),
                "skipped_other_binaries": sum(r["skipped_other_binaries"] for _, r in reports),
            },
        }],
    }


def write_sarif(doc: dict[str, Any], dest: str) -> None:
    text = json.dumps(doc, indent=2) + "\n"
    if dest == "-":
        sys.stdout.write(text)
        return
    out = pathlib.Path(dest)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")


# --------------------------------------------------------------------------- CLI

def collect_targets(paths: list[str]) -> list[pathlib.Path]:
    found: list[pathlib.Path] = []
    for raw in paths:
        p = pathlib.Path(raw)
        if p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and (child.suffix == ".whl" or BINARY_NAME_RE.search(child.name)):
                    found.append(child)
        elif p.is_file():
            found.append(p)
        else:
            raise FileNotFoundError(f"path not found: {raw}")
    return found


def _print_summary(reports: list[dict[str, Any]], stream: Any) -> None:
    for rep in reports:
        if rep["verdict"] == "error":
            print(f"[ERROR] {rep['archive']} — {rep['error']}", file=stream)
            continue
        extra = []
        if rep["max_glibc"]:
            extra.append(f"GLIBC<={rep['max_glibc']}")
        if rep["glibc_mismatch"]:
            extra.append(f"EXCEEDS manylinux_{rep['claimed_manylinux']}")
        if rep["skipped_siblings"]:
            extra.append(f"skipped {rep['skipped_siblings']} ISA sibling(s)")
        for kinds, what in ((("macho", "pe"), "non-Linux"), (("elf-other", "unknown"), "other")):
            formats = sorted({s["format"] for s in rep["skipped_members"] if s["kind"] in kinds})
            if formats:
                n = sum(s["kind"] in kinds for s in rep["skipped_members"])
                extra.append(f"skipped {n} {what} binary(ies): {', '.join(formats)}")
        suffix = f" ({'; '.join(extra)})" if extra else ""
        print(f"[{rep['verdict'].upper()}] {rep['archive']} — {rep['elf_count']} ELF64 checked{suffix}", file=stream)
        for m in rep["members"]:
            if m["status"] != "clean":
                print(f"  - {m['status'].upper()}: {m['filename']} — {m['reason']}", file=stream)
    non_linux = sum(r["skipped_non_linux_binaries"] for r in reports)
    if non_linux:
        print(f"{non_linux} macOS/Windows binary(ies) were not analyzed: this tool checks Linux x86-64 and aarch64 only.",
              file=stream)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Zero-dependency Linux x86-64 / aarch64 Python wheel (.whl) & ELF64 (.so) SIGILL / ISA / GLIBC checker."
    )
    parser.add_argument("paths", nargs="+", help=".whl file(s), .so file(s), or directory to scan")
    parser.add_argument("--json", action="store_true", help="Emit JSON report to stdout")
    parser.add_argument("--sarif", metavar="PATH", help="Write SARIF 2.1.0 to PATH, or '-' for stdout (summary goes to stderr)")
    parser.add_argument("--fail-on-warning", action="store_true", help="Exit non-zero on warnings and unreadable binaries too")
    parser.add_argument("--fail-on-glibc-mismatch", action="store_true", help="Exit non-zero when GLIBC exceeds manylinux tag")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)
    if args.json and args.sarif == "-":
        parser.error("--json and --sarif - both write to stdout; give --sarif a file path")

    try:
        targets = collect_targets(args.paths)
    except FileNotFoundError as exc:
        parser.error(str(exc))
    reports: list[tuple[pathlib.Path, dict[str, Any]]] = []
    for target in targets:
        try:
            reports.append((target, analyze_path(target)))
        except (OSError, ValueError) as exc:
            reports.append((target, _error_report(target, exc)))

    blocking = {"flagged", "error"} | ({"warning", "unreadable"} if args.fail_on_warning else set())
    exit_code = int(any(
        rep["verdict"] in blocking or (args.fail_on_glibc_mismatch and rep["glibc_mismatch"])
        for _, rep in reports
    ))

    results = [rep for _, rep in reports]
    if args.sarif:
        write_sarif(to_sarif(reports), args.sarif)
    if args.json:
        print(json.dumps({"checked": len(results), "results": results}, indent=2))
    else:
        _print_summary(results, sys.stderr if args.sarif == "-" else sys.stdout)
    if not targets:
        print("No .whl or native binary files found.", file=sys.stderr)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
