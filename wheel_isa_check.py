#!/usr/bin/env python3
"""
wheel_isa_check.py — Zero-dependency MIT CLI for checking Linux x86-64 Python wheels (.whl)
and ELF64 shared libraries (.so) for unguarded AVX/AVX2/AVX-512 instructions (SIGILL risk)
and GLIBC version floors exceeding manylinux wheel tags.

Every executable code section is scanned (.text, .text.hot, .text.startup, ... and any other
SHF_EXECINSTR section except .plt*/.init/.fini). Mach-O, PE and non-x86-64 ELF files are counted
as skipped, never as checked.

Exit codes: 0 = no blocking finding, 1 = flagged or unreadable archive, 2 = usage error.
`--fail-on-warning` also blocks on warnings and on binaries that could not be analyzed.

Requires only Python 3.9+ standard library (zipfile, struct, json, argparse).
Clearline Tools · MIT License · https://clearlinetools.github.io/wheel-native-abi-guard-lab.html
"""
from __future__ import annotations

import argparse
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

__version__ = "0.2.0"

INFO_URI = "https://github.com/clearlinetools/wheel-isa-check"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

ELF_MAGIC = b"\x7fELF"
EM_X86_64 = 62
SHT_NOBITS = 8
SHT_DYNSYM = 11
SHT_GNU_VERNEED = 0x6FFFFFFE  # 0x6FFFFFFF is SHT_GNU_versym
SHF_EXECINSTR = 0x4
PT_LOAD = 1
PF_X = 0x1
STT_GNU_IFUNC = 10
MAX_VERNEED_RECORDS = 65536

MACHO_THIN = {b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"}
MACHO_FAT = {b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"}
ELF_MACHINES = {3: "x86", 21: "ppc64", 22: "s390x", 40: "arm", 62: "x86-64", 183: "aarch64", 243: "riscv"}

SIBLING_RE = re.compile(r"[_-](?:avx(?:2|512)?|sse\d+)(?=\.)", re.IGNORECASE)
BINARY_NAME_RE = re.compile(r"\.(?:so(?:\.\d+)*|pyd|dll|dylib)$", re.IGNORECASE)
GLIBC_RE = re.compile(r"^GLIBC_([0-9]{1,4})\.([0-9]{1,4})(?:\.([0-9]{1,4}))?$")
MANYLINUX_RE = re.compile(r"manylinux_(\d{1,4})_(\d{1,4})_x86_64", re.IGNORECASE)
LEGACY_MANYLINUX = {"manylinux1_x86_64": "2.5", "manylinux2010_x86_64": "2.12", "manylinux2014_x86_64": "2.17"}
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
        "localized-avx", "warning",
        "AVX/AVX-512 code without a detected runtime guard",
        "VEX/EVEX code was found, but no CPUID, XGETBV or IFUNC dispatch was detected in the same binary. "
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
    """Return (kind, label). kind: elf64-x86-64 | elf-truncated | elf-other | macho | pe | unknown."""
    magic = data[:4]
    if magic == ELF_MAGIC:
        if len(data) < 20:
            return "elf-truncated", "ELF (truncated header)"
        order = ">" if data[5] == 2 else "<"
        machine = struct.unpack_from(order + "H", data, 18)[0]
        if data[4] == 2 and data[5] == 1 and machine == EM_X86_64:
            return ("elf64-x86-64", "ELF64 x86-64") if len(data) >= 64 else ("elf-truncated", "ELF (truncated header)")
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


def _count_dynsym(data: bytes, sec: dict[str, Any], strings: bytes) -> tuple[int, list[str]]:
    ifunc_count = 0
    pyinit: list[str] = []
    end = min(sec["offset"] + sec["size"], len(data))
    for so in range(sec["offset"], end - 23, sec["entsize"]):
        if data[so + 4] & 0x0F == STT_GNU_IFUNC:
            ifunc_count += 1
        st_name = struct.unpack_from("<I", data, so)[0]
        if strings.startswith(b"PyInit_", st_name):
            pyinit.append(_read_cstr(strings, st_name))
    return ifunc_count, pyinit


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


def parse_elf64_sections(data: bytes) -> dict[str, Any]:
    """Return code ranges, dispatch symbols and GLIBC versions.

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
    pyinit_symbols: list[str] = []
    glibc_set: set[str] = set()
    for sec_type in (SHT_DYNSYM, SHT_GNU_VERNEED):
        sec = next((s for s in secs if s["type"] == sec_type and s["link"] < len(secs)), None)
        if sec is None:
            continue
        strings = _section_bytes(data, secs[sec["link"]])
        if sec_type == SHT_GNU_VERNEED:
            glibc_set = _read_verneed(data, sec, strings)
        elif sec["entsize"] >= 24:
            ifunc_count, pyinit_symbols = _count_dynsym(data, sec, strings)

    return {
        "code": code,
        "code_source": source if code else None,
        "truncated": truncated,
        "ifunc_count": ifunc_count,
        "pyinit_symbols": pyinit_symbols,
        "glibc_versions": sorted(glibc_set, key=_glibc_key),
    }


# --------------------------------------------------------------------------- instruction heuristic

def scan_x86_64_code(code: bytes) -> dict[str, Any]:
    n = len(code)
    regions: dict[int, list[int]] = {}  # region_id -> [legacy, vex, evex]
    legacy_total = 0
    vex_total = 0
    evex_total = 0
    cpuid_count = 0
    xgetbv_count = 0

    i = 0
    while i < n:
        b0 = code[i]

        if b0 == 0x0F and i + 1 < n:
            b1 = code[i + 1]
            if b1 == 0xA2:
                cpuid_count += 1
                i += 2
                continue
            if b1 == 0x01 and i + 2 < n and code[i + 2] == 0xD0:
                xgetbv_count += 1
                i += 3
                continue
            if (0x10 <= b1 <= 0x17) or (0x28 <= b1 <= 0x2F) or (0x50 <= b1 <= 0x5F) or b1 in (0xC2, 0xC6):
                legacy_total += 1
                r = regions.get(i >> 12)
                if r is None:
                    regions[i >> 12] = [1, 0, 0]
                else:
                    r[0] += 1
                i += 3
                continue

        if b0 in (0x66, 0xF2, 0xF3) and i + 2 < n:
            p = i + 1
            if (code[p] & 0xF0) == 0x40 and p + 2 < n:
                p += 1
            if code[p] == 0x0F and p + 1 < n:
                op = code[p + 1]
                if (
                    (0x10 <= op <= 0x17)
                    or (0x28 <= op <= 0x2F)
                    or (0x50 <= op <= 0x7F)
                    or (0xD0 <= op <= 0xFF)
                    or op in (0x38, 0x3A)
                ):
                    legacy_total += 1
                    r = regions.get(i >> 12)
                    if r is None:
                        regions[i >> 12] = [1, 0, 0]
                    else:
                        r[0] += 1
                    i = p + 3
                    continue

        if b0 == 0xC5 and i + 3 < n:
            op = code[i + 2]
            if (
                (0x10 <= op <= 0x17)
                or (0x28 <= op <= 0x2F)
                or (0x50 <= op <= 0x7F)
                or (0xC2 <= op <= 0xC6)
                or (0xD0 <= op <= 0xFF)
            ):
                vex_total += 1
                r = regions.get(i >> 12)
                if r is None:
                    regions[i >> 12] = [0, 1, 0]
                else:
                    r[1] += 1
                i += 4
                continue

        if b0 == 0xC4 and i + 4 < n:
            map_sel = code[i + 1] & 0x1F
            if 1 <= map_sel <= 3:
                vex_total += 1
                r = regions.get(i >> 12)
                if r is None:
                    regions[i >> 12] = [0, 1, 0]
                else:
                    r[1] += 1
                i += 5
                continue

        if b0 == 0x62 and i + 5 < n:
            b1 = code[i + 1]
            b2 = code[i + 2]
            map_sel = b1 & 0x07
            if (b1 & 0x0C) == 0 and (b2 & 0x04) == 0x04 and map_sel in (1, 2, 3, 5, 6):
                evex_total += 1
                r = regions.get(i >> 12)
                if r is None:
                    regions[i >> 12] = [0, 0, 1]
                else:
                    r[2] += 1
                i += 6
                continue

        i += 1

    active_regions = 0
    dominant_regions = 0
    for leg, vx, evx in regions.values():
        mod = vx + evx
        tot = mod + leg
        if tot >= 4:
            active_regions += 1
            if mod >= 4 * leg:
                dominant_regions += 1

    return _with_totals({
        "legacy_total": legacy_total,
        "vex_total": vex_total,
        "evex_total": evex_total,
        "active_regions": active_regions,
        "dominant_regions": dominant_regions,
        "cpuid_count": cpuid_count,
        "xgetbv_count": xgetbv_count,
    })


def _with_totals(counts: dict[str, int]) -> dict[str, Any]:
    modern = counts["vex_total"] + counts["evex_total"]
    vector = modern + counts["legacy_total"]
    return {
        **counts,
        "modern_total": modern,
        "vector_total": vector,
        "modern_ratio": round(modern / vector, 4) if vector else 0.0,
    }


def _merge_stats(stats: list[dict[str, Any]]) -> dict[str, Any]:
    keys = ("legacy_total", "vex_total", "evex_total", "active_regions", "dominant_regions",
            "cpuid_count", "xgetbv_count")
    return _with_totals({k: sum(s[k] for s in stats) for k in keys})


def _is_widespread(stats: dict[str, Any]) -> bool:
    return (
        stats["modern_total"] >= 24
        and stats["active_regions"] > 0
        and stats["dominant_regions"] * 3 >= stats["active_regions"] * 2
        and stats["modern_ratio"] >= 0.80
    )


# --------------------------------------------------------------------------- reports

def _member(filename: str, status: str, reason: str, rule: str | None = None, **extra: Any) -> dict[str, Any]:
    return {
        "filename": filename, "status": status, "reason": reason, "rule": rule,
        "glibc_max": None, "ifunc_count": 0, "code_source": None, "sections_scanned": [], "stats": None,
        **extra,
    }


def analyze_elf64(filename: str, data: bytes) -> dict[str, Any] | None:
    """Analyze one binary. Returns None when it is not an ELF64 x86-64 file."""
    kind, label = classify_binary(data)
    if kind == "elf-truncated":
        return _member(filename, "unreadable", f"{label}; not analyzed.", "unreadable-binary")
    if kind != "elf64-x86-64":
        return None
    try:
        parsed = parse_elf64_sections(data)
    except (struct.error, IndexError, ValueError, OverflowError) as exc:
        return _member(filename, "unreadable", f"Malformed ELF structure: {exc}", "unreadable-binary")

    code = parsed["code"]
    info = {
        "glibc_max": parsed["glibc_versions"][-1] if parsed["glibc_versions"] else None,
        "ifunc_count": parsed["ifunc_count"],
        "code_source": parsed["code_source"],
        "sections_scanned": [name for name, _ in code],
    }
    if not code:
        reason = ("Executable code extends past the end of the file (truncated)." if parsed["truncated"]
                  else "No executable code found (section and program headers are missing or unusable).")
        return _member(filename, "unreadable", reason, "unreadable-binary", **info)

    per_section = [(name, scan_x86_64_code(blob)) for name, blob in code]
    stats = info["stats"] = _merge_stats([s for _, s in per_section])
    has_dispatch = parsed["ifunc_count"] > 0 or stats["cpuid_count"] > 0 or stats["xgetbv_count"] > 0
    avx_sections = [name for name, s in per_section if _is_widespread(s)]

    status, rule = "clean", None
    reason = "Baseline x86-64 vector encoding (no widespread AVX/AVX-512 dominance detected)."
    if _is_widespread(stats):
        status, rule = "flagged", "widespread-avx"
        pct = round(stats["modern_ratio"] * 100)
        reason = (
            f"Widespread VEX/EVEX vector encoding ({pct}% modern across "
            f"{stats['dominant_regions']}/{stats['active_regions']} active 4 KiB regions in "
            f"{', '.join(info['sections_scanned'])}) — high risk of SIGILL on x86-64-v2 CPUs."
        )
    elif avx_sections and not has_dispatch:
        status, rule = "warning", "localized-avx"
        reason = (
            f"AVX/AVX-512 dominates section(s) {', '.join(avx_sections)} without detected "
            "CPUID/XGETBV/IFUNC guards — inspect the callers of this code."
        )
    elif stats["evex_total"] >= 8 and not has_dispatch:
        status, rule = "warning", "localized-avx"
        reason = (
            f"Localized AVX-512 (EVEX) instructions ({stats['evex_total']}) without detected "
            "CPUID/XGETBV/IFUNC guards — inspect initialization path."
        )
    elif parsed["truncated"]:
        status, rule = "unreadable", "unreadable-binary"
        reason = "Some executable code extends past the end of the file (truncated); the rest looks baseline."
    elif stats["modern_total"] > 0 and has_dispatch:
        reason = (
            f"AVX/AVX-512 ({stats['modern_total']}) alongside legacy SSE ({stats['legacy_total']}) "
            f"with runtime dispatch (CPUID={stats['cpuid_count']}, XGETBV={stats['xgetbv_count']}, "
            f"IFUNC={parsed['ifunc_count']})."
        )
    if parsed["code_source"] == "segments":
        reason += " Section headers are unavailable: executable segments were scanned and GLIBC was not checked."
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
        print(f"{non_linux} macOS/Windows binary(ies) were not analyzed: this tool checks Linux x86-64 only.", file=stream)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Zero-dependency Linux x86-64 Python wheel (.whl) & ELF64 (.so) SIGILL / AVX / GLIBC checker."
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
