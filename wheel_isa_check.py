#!/usr/bin/env python3
"""
wheel_isa_check.py — Zero-dependency MIT CLI for checking Linux x86-64 Python wheels (.whl)
and ELF64 shared libraries (.so) for unguarded AVX/AVX2/AVX-512 instructions (SIGILL risk)
and GLIBC version floors exceeding manylinux wheel tags.

Requires only Python 3.9+ standard library (zipfile, struct, json, argparse).
Clearline Tools · MIT License · https://clearlinetools.github.io/wheel-native-abi-guard-lab.html
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import struct
import sys
import zipfile
from typing import Any

ELF_MAGIC = b"\x7fELF"
EM_X86_64 = 62
SHT_DYNSYM = 11
SHT_GNU_VERNEED = 0x6FFFFFFF
STT_GNU_IFUNC = 10

SIBLING_RE = re.compile(r"[_-](?:avx(?:2|512)?|sse\d+)(?=\.)", re.IGNORECASE)
GLIBC_RE = re.compile(r"^GLIBC_(\d+)\.(\d+)(?:\.(\d+))?$")
MANYLINUX_RE = re.compile(r"manylinux_(\d+)_(\d+)_x86_64", re.IGNORECASE)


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


def is_elf64_x86_64(data: bytes) -> bool:
    if len(data) < 64:
        return False
    if data[:4] != ELF_MAGIC or data[4] != 2 or data[5] != 1:
        return False
    return struct.unpack_from("<H", data, 18)[0] == EM_X86_64


def parse_elf64_sections(data: bytes) -> dict[str, Any]:
    shoff = struct.unpack_from("<Q", data, 40)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
    if not shoff or not shentsize or not shnum or shoff + shnum * shentsize > len(data):
        return {"text": b"", "ifunc_count": 0, "pyinit_symbols": [], "glibc_versions": []}

    raw_secs: list[dict[str, Any]] = []
    for i in range(shnum):
        o = shoff + i * shentsize
        sh_name, sh_type = struct.unpack_from("<II", data, o)
        sh_addr, sh_offset, sh_size = struct.unpack_from("<QQQ", data, o + 16)
        sh_link = struct.unpack_from("<I", data, o + 40)[0]
        sh_entsize = struct.unpack_from("<Q", data, o + 56)[0]
        raw_secs.append({
            "name_off": sh_name,
            "type": sh_type,
            "addr": sh_addr,
            "offset": sh_offset,
            "size": sh_size,
            "link": sh_link,
            "entsize": sh_entsize,
        })

    shstr_bytes = b""
    if shstrndx < shnum:
        s = raw_secs[shstrndx]
        if s["offset"] + s["size"] <= len(data):
            shstr_bytes = data[s["offset"] : s["offset"] + s["size"]]

    for s in raw_secs:
        s["name"] = _read_cstr(shstr_bytes, s["name_off"])

    text = b""
    ifunc_count = 0
    pyinit_symbols: list[str] = []
    glibc_set: set[str] = set()

    for s in raw_secs:
        off, size = s["offset"], s["size"]
        if s["name"] == ".text" and off + size <= len(data):
            text = data[off : off + size]
        elif s["type"] == SHT_DYNSYM and s["entsize"] >= 24 and s["link"] < len(raw_secs):
            str_sec = raw_secs[s["link"]]
            str_bytes = (
                data[str_sec["offset"] : str_sec["offset"] + str_sec["size"]]
                if str_sec["offset"] + str_sec["size"] <= len(data)
                else b""
            )
            count = size // s["entsize"]
            for i in range(count):
                so = off + i * s["entsize"]
                if so + 24 > len(data):
                    break
                st_name = struct.unpack_from("<I", data, so)[0]
                st_type = data[so + 4] & 0x0F
                if st_type == STT_GNU_IFUNC:
                    ifunc_count += 1
                sym = _read_cstr(str_bytes, st_name)
                if sym.startswith("PyInit_"):
                    pyinit_symbols.append(sym)
        elif s["type"] == SHT_GNU_VERNEED and s["link"] < len(raw_secs) and off + size <= len(data):
            str_sec = raw_secs[s["link"]]
            str_bytes = (
                data[str_sec["offset"] : str_sec["offset"] + str_sec["size"]]
                if str_sec["offset"] + str_sec["size"] <= len(data)
                else b""
            )
            pos = off
            limit = off + size
            for _ in range(1024):
                if pos + 16 > limit:
                    break
                vn_cnt = struct.unpack_from("<H", data, pos + 2)[0]
                vn_aux, vn_next = struct.unpack_from("<II", data, pos + 8)
                aux = pos + vn_aux
                for _ in range(vn_cnt):
                    if aux + 16 > limit:
                        break
                    vna_name, vna_next = struct.unpack_from("<II", data, aux + 8)
                    name = _read_cstr(str_bytes, vna_name)
                    m = GLIBC_RE.match(name)
                    if m:
                        ver = f"{m.group(1)}.{m.group(2)}" + (f".{m.group(3)}" if m.group(3) else "")
                        glibc_set.add(ver)
                    if not vna_next:
                        break
                    aux += vna_next
                if not vn_next:
                    break
                pos += vn_next

    return {
        "text": text,
        "ifunc_count": ifunc_count,
        "pyinit_symbols": pyinit_symbols,
        "glibc_versions": sorted(glibc_set, key=_glibc_key),
    }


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

    modern_total = vex_total + evex_total
    vector_total = modern_total + legacy_total
    modern_ratio = (modern_total / vector_total) if vector_total else 0.0

    return {
        "legacy_total": legacy_total,
        "vex_total": vex_total,
        "evex_total": evex_total,
        "modern_total": modern_total,
        "vector_total": vector_total,
        "modern_ratio": round(modern_ratio, 4),
        "active_regions": active_regions,
        "dominant_regions": dominant_regions,
        "cpuid_count": cpuid_count,
        "xgetbv_count": xgetbv_count,
    }


def analyze_elf64(filename: str, data: bytes) -> dict[str, Any] | None:
    if not is_elf64_x86_64(data):
        return None
    parsed = parse_elf64_sections(data)
    text = parsed["text"]
    glibc_max = parsed["glibc_versions"][-1] if parsed["glibc_versions"] else None
    if not text:
        return {
            "filename": filename,
            "status": "clean",
            "reason": "No executable .text section",
            "glibc_max": glibc_max,
            "ifunc_count": parsed["ifunc_count"],
            "stats": None,
        }

    stats = scan_x86_64_code(text)
    has_dispatch = parsed["ifunc_count"] > 0 or stats["cpuid_count"] > 0 or stats["xgetbv_count"] > 0
    widespread = (
        stats["modern_total"] >= 24
        and stats["active_regions"] > 0
        and stats["dominant_regions"] * 3 >= stats["active_regions"] * 2
        and stats["modern_ratio"] >= 0.80
    )
    unguarded_evex = stats["evex_total"] >= 8 and not has_dispatch

    status = "clean"
    reason = "Baseline x86-64 vector encoding (no widespread AVX/AVX-512 dominance detected)."
    if widespread:
        status = "flagged"
        pct = round(stats["modern_ratio"] * 100)
        reason = (
            f"Widespread VEX/EVEX vector encoding ({pct}% modern across "
            f"{stats['dominant_regions']}/{stats['active_regions']} active 4 KiB regions) "
            "— high risk of SIGILL on x86-64-v2 CPUs."
        )
    elif unguarded_evex:
        status = "warning"
        reason = (
            f"Localized AVX-512 (EVEX) instructions ({stats['evex_total']}) without detected "
            "CPUID/XGETBV/IFUNC guards — inspect initialization path."
        )
    elif stats["modern_total"] > 0 and has_dispatch:
        reason = (
            f"AVX/AVX-512 ({stats['modern_total']}) alongside legacy SSE ({stats['legacy_total']}) "
            f"with runtime dispatch (CPUID={stats['cpuid_count']}, XGETBV={stats['xgetbv_count']}, "
            f"IFUNC={parsed['ifunc_count']})."
        )

    return {
        "filename": filename,
        "status": status,
        "reason": reason,
        "glibc_max": glibc_max,
        "ifunc_count": parsed["ifunc_count"],
        "stats": stats,
    }


def analyze_path(target: pathlib.Path) -> dict[str, Any]:
    raw = target.read_bytes()
    name = target.name
    if is_elf64_x86_64(raw):
        res = analyze_elf64(name, raw)
        return _summarize(name, [res] if res else [], 0)

    if not zipfile.is_zipfile(target):
        raise ValueError(f"{target}: not a valid .whl (ZIP) archive or ELF64 x86-64 .so binary")

    members: list[dict[str, Any]] = []
    skipped = 0
    with zipfile.ZipFile(target) as zf:
        all_names = set(zf.namelist())
        for info in zf.infolist():
            if info.is_dir():
                continue
            lower = info.filename.lower()
            if ".so" not in lower and ".libs/" not in lower:
                continue
            sibling = SIBLING_RE.sub("", info.filename)
            if sibling != info.filename and sibling in all_names:
                skipped += 1
                continue
            with zf.open(info) as fp:
                head = fp.read(64)
                if not is_elf64_x86_64(head):
                    continue
                payload = head + fp.read()
            r = analyze_elf64(info.filename, payload)
            if r:
                members.append(r)

    return _summarize(name, members, skipped)


def _summarize(archive_name: str, members: list[dict[str, Any]], skipped: int) -> dict[str, Any]:
    flagged = [m for m in members if m["status"] == "flagged"]
    warnings = [m for m in members if m["status"] == "warning"]
    glibcs = sorted((m["glibc_max"] for m in members if m.get("glibc_max")), key=_glibc_key)
    max_glibc = glibcs[-1] if glibcs else None

    if not members:
        verdict = "no_elf"
    elif flagged:
        verdict = "flagged"
    elif warnings:
        verdict = "warning"
    else:
        verdict = "clean"

    m = MANYLINUX_RE.search(archive_name)
    if m:
        claimed = f"{m.group(1)}.{m.group(2)}"
    elif re.search(r"manylinux2014_x86_64", archive_name, re.IGNORECASE):
        claimed = "2.17"
    else:
        claimed = None

    glibc_mismatch = bool(claimed and max_glibc and _glibc_key(max_glibc) > _glibc_key(claimed))
    return {
        "archive": archive_name,
        "verdict": verdict,
        "elf_count": len(members),
        "flagged_count": len(flagged),
        "warning_count": len(warnings),
        "skipped_siblings": skipped,
        "claimed_manylinux": claimed,
        "max_glibc": max_glibc,
        "glibc_mismatch": glibc_mismatch,
        "members": members,
    }


def collect_targets(paths: list[str]) -> list[pathlib.Path]:
    found: list[pathlib.Path] = []
    for raw in paths:
        p = pathlib.Path(raw)
        if p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and (child.suffix == ".whl" or ".so" in child.name):
                    found.append(child)
        elif p.is_file():
            found.append(p)
        else:
            raise FileNotFoundError(f"Path not found: {raw}")
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Zero-dependency Linux x86-64 Python wheel (.whl) & ELF64 (.so) SIGILL / AVX / GLIBC checker."
    )
    parser.add_argument("paths", nargs="+", help=".whl file(s), .so file(s), or directory to scan")
    parser.add_argument("--json", action="store_true", help="Emit JSON report to stdout")
    parser.add_argument("--fail-on-warning", action="store_true", help="Exit non-zero on localized AVX-512 warnings too")
    parser.add_argument("--fail-on-glibc-mismatch", action="store_true", help="Exit non-zero when GLIBC exceeds manylinux tag")
    args = parser.parse_args(argv)

    targets = collect_targets(args.paths)
    reports: list[dict[str, Any]] = []
    exit_code = 0

    for target in targets:
        rep = analyze_path(target)
        reports.append(rep)
        if rep["verdict"] == "flagged":
            exit_code = 1
        elif args.fail_on_warning and rep["verdict"] == "warning":
            exit_code = 1
        if args.fail_on_glibc_mismatch and rep["glibc_mismatch"]:
            exit_code = 1

    if args.json:
        print(json.dumps({"checked": len(reports), "results": reports}, indent=2))
    else:
        for rep in reports:
            tag = rep["verdict"].upper()
            extra = []
            if rep["max_glibc"]:
                extra.append(f"GLIBC<={rep['max_glibc']}")
            if rep["glibc_mismatch"]:
                extra.append(f"EXCEEDS manylinux_{rep['claimed_manylinux']}")
            if rep["skipped_siblings"]:
                extra.append(f"skipped {rep['skipped_siblings']} ISA sibling(s)")
            suffix = f" ({', '.join(extra)})" if extra else ""
            print(f"[{tag}] {rep['archive']} — {rep['elf_count']} ELF64 checked{suffix}")
            for m in rep["members"]:
                if m["status"] != "clean":
                    print(f"  - {m['status'].upper()}: {m['filename']} — {m['reason']}")

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
