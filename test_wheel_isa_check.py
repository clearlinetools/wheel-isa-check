#!/usr/bin/env python3
"""Unit tests for wheel_isa_check.py (offline, deterministic, stdlib only)."""
from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import struct
import tempfile
import unittest
import zipfile

import wheel_isa_check as wic

SSE = b"\x66\x0f\x6f\x00"  # movdqa
AVX2 = b"\xc5\xfc\x28\x00"  # vmovaps ymm
AVX512 = b"\x62\xf1\x7e\x48\x6f\x00"  # vmovdqu32 zmm
CPUID = b"\x0f\xa2"
XGETBV = b"\x0f\x01\xd0"
CPUID_XGETBV = CPUID + XGETBV
# One instruction per entry: (hex bytes, class). Shared verbatim with check.test.mjs.
GOLDEN = [
    ("55", ""), ("4889e5", ""), ("4883ec20", ""), ("488b042578563412", ""),
    ("48b88877665544332211", ""), ("66b83412", ""), ("f6050000000001", ""), ("f7d8", ""),
    ("e800000000", ""), ("0f8400000000", ""), ("662e0f1f840000000000", ""), ("f30f1efa", ""),
    ("c5f877", ""), ("c4e278f2c1", ""), ("c5f890c8", "mask"), ("62f17c4858c1", "evex"),
    ("62f37d4825c1ff", "evex"), ("c5fc58c1", "vex"), ("c4e37d06c120", "vex"), ("c5f9d6442410", "vex"),
    ("660f3a0fc104", "legacy"), ("660f3800c1", "legacy"), ("0f58c1", "legacy"), ("f20f104c2408", "legacy"),
    ("0fa2", "cpuid"), ("0f01d0", "xgetbv"), ("c3", ""),
]
AX = 0x6  # SHF_ALLOC | SHF_EXECINSTR
SO = "demo/_native.cpython-312-x86_64-linux-gnu.so"
WHL = "demo-1.0-cp312-cp312-manylinux_2_17_x86_64.whl"


def make_elf64(code, ifunc: bool = False, glibc=("GLIBC_2.17",), segment: bool = False,
               irelative: int = 0, imports=()) -> bytes:
    """Build an ELF64 x86-64 .so. `code` is .text bytes or a list of (name, bytes, sh_flags).

    irelative adds a .rela.plt with that many R_X86_64_IRELATIVE entries (after one R_X86_64_RELATIVE);
    imports adds undefined dynamic symbols with those names.
    """
    if isinstance(code, bytes):
        code = [(".text", code, AX)]
    dynstr = bytearray(b"\x00")
    offsets = {}
    for s in ("PyInit_demo", *glibc, *imports):
        offsets[s] = len(dynstr)
        dynstr += s.encode() + b"\x00"

    dynsym = bytearray(24 * (3 if ifunc else 2))
    struct.pack_into("<IBBH", dynsym, 24, offsets["PyInit_demo"], 0x12, 0, 1)
    if ifunc:
        struct.pack_into("<IBBH", dynsym, 48, offsets["PyInit_demo"], 0x1A, 0, 1)
    for name in imports:
        dynsym += struct.pack("<IBBHQQ", offsets[name], 0x10, 0, 0, 0, 0)
    rela = struct.pack("<QQq", 0x1000, 8, 0) + b"".join(struct.pack("<QQq", 0x2000 + 8 * i, 37, 0x400) for i in range(irelative))

    verneed = bytearray(struct.pack("<HHIII", 1, len(glibc), 0, 16, 0))
    for i, g in enumerate(glibc):
        verneed += struct.pack("<IHHII", 0, 0, 0, offsets[g], 16 if i + 1 < len(glibc) else 0)

    n = len(code)
    sections = [("", 0, 0, b"", 0, 0)]
    sections += [(name, 1, flags, blob, 0, 0) for name, blob, flags in code]
    sections += [
        (".dynsym", 11, 2, bytes(dynsym), n + 2, 24),
        (".dynstr", 3, 2, bytes(dynstr), 0, 0),
        (".gnu.version_r", 0x6FFFFFFE, 2, bytes(verneed), n + 2, 0),
    ]
    if irelative:
        sections.append((".rela.plt", 4, 2, rela, n + 1, 24))
    names = bytearray()
    name_offs = []
    for name in [s[0] for s in sections] + [".shstrtab"]:
        name_offs.append(len(names))
        names += name.encode() + b"\x00"
    sections.append((".shstrtab", 3, 0, bytes(names), 0, 0))

    out = bytearray(64 + 56)
    headers = []
    for name_off, (_name, typ, flags, blob, link, entsize) in zip(name_offs, sections):
        headers.append(struct.pack("<IIQQQQIIQQ", name_off, typ, flags, 0, len(out), len(blob), link, 0, 1, entsize))
        out += blob
    shoff = len(out)
    out += b"".join(headers)
    if segment:
        size = sum(len(blob) for _, blob, _ in code)
        struct.pack_into("<IIQQQQQQ", out, 64, 1, 5, 120, 0, 0, size, size, 4096)
    struct.pack_into("<16sHHIQQQIHHHHHH", out, 0, b"\x7fELF\x02\x01\x01", 3, 62, 1, 0, 64 if segment else 0, shoff,
                     0, 64, 56, 1 if segment else 0, 64, len(headers), len(headers) - 1)
    return bytes(out)


def strip_section_headers(elf: bytes) -> bytes:
    """Like `sstrip`: drop the section table and clear the header fields that point to it."""
    out = bytearray(elf[: struct.unpack_from("<Q", elf, 40)[0]])
    struct.pack_into("<Q", out, 40, 0)
    struct.pack_into("<HH", out, 60, 0, 0)
    return bytes(out)


def make_pe() -> bytes:
    out = bytearray(256)
    out[:2] = b"MZ"
    struct.pack_into("<I", out, 60, 128)
    out[128:132] = b"PE\x00\x00"
    return bytes(out)


class WheelCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name)

    def wheel(self, members: dict[str, bytes], name: str = WHL) -> pathlib.Path:
        path = self.dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(path, "w") as zf:
            for member, data in members.items():
                zf.writestr(member, data)
        return path

    def analyze(self, elf: bytes) -> dict:
        return wic.analyze_path(self.wheel({SO: elf}))

    def run_cli(self, *args) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = wic.main([str(a) for a in args])
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()


class TestV010Behaviour(WheelCase):
    def test_flags_widespread_avx2(self):
        whl = self.wheel({SO: make_elf64(AVX2 * 60)})
        rep = wic.analyze_path(whl)
        self.assertEqual((rep["verdict"], rep["flagged_count"]), ("flagged", 1))
        self.assertEqual(self.run_cli(whl)[0], 1)

    def test_passes_runtime_dispatched_fat_binary(self):
        rep = self.analyze(make_elf64(SSE * 80 + CPUID_XGETBV + AVX2 * 14, ifunc=True))
        self.assertEqual(rep["verdict"], "clean")
        self.assertIn("runtime dispatch", rep["members"][0]["reason"])

    def test_warns_localized_unguarded_avx512(self):
        whl = self.wheel({SO: make_elf64(SSE * 90 + AVX512 * 12)})
        self.assertEqual(wic.analyze_path(whl)["verdict"], "warning")
        self.assertEqual(self.run_cli(whl)[0], 0)
        self.assertEqual(self.run_cli("--fail-on-warning", whl)[0], 1)

    def test_skips_avx2_sibling_only_when_baseline_exists(self):
        base, avx = make_elf64(SSE * 50), make_elf64(AVX2 * 60)
        rep = wic.analyze_path(self.wheel({"codec/core.so": base, "codec/core_avx2.so": avx}))
        self.assertEqual((rep["verdict"], rep["skipped_siblings"]), ("clean", 1))
        rep = wic.analyze_path(self.wheel({"codec/core_avx2.so": avx}))
        self.assertEqual((rep["verdict"], rep["skipped_siblings"]), ("flagged", 0))


class TestDecoder(unittest.TestCase):
    def test_golden_instruction_stream_lengths_and_classes(self):
        code = bytes.fromhex("".join(h for h, _ in GOLDEN))
        stats = wic.scan_x86_64_code(code)
        kinds = [k for _, k in GOLDEN]
        self.assertEqual((stats["insn_count"], stats["invalid_count"]), (len(GOLDEN), 0))
        self.assertEqual(stats["legacy_total"], kinds.count("legacy"))
        self.assertEqual(stats["vex_total"], kinds.count("vex"))
        self.assertEqual(stats["evex_total"], kinds.count("evex") + kinds.count("mask"))
        self.assertEqual(stats["mask_total"], kinds.count("mask"))
        self.assertEqual((stats["cpuid_count"], stats["xgetbv_count"]), (1, 1))
        # Every suffix that starts on an instruction boundary decodes to the remaining instructions.
        offset = 0
        for k, (h, _) in enumerate(GOLDEN):
            self.assertEqual(wic.scan_x86_64_code(code[offset:])["insn_count"], len(GOLDEN) - k, h)
            offset += len(h) // 2

    def test_vex_evex_lookalike_bytes_in_immediates_and_displacements_are_not_counted(self):
        # v0.2.0 matched raw bytes and reported 3 x 40 "AVX/AVX-512 instructions" here.
        lookalikes = (
            bytes.fromhex("b862f17c48")            # mov eax, 0x487cf162      (EVEX-like immediate)
            + bytes.fromhex("488d0562f17d48")      # lea rax, [rip+0x487df162] (EVEX-like displacement)
            + bytes.fromhex("b8c5fc2800")          # mov eax, 0x0028fcc5      (VEX-like immediate)
        )
        stats = wic.scan_x86_64_code(SSE * 40 + lookalikes * 40)
        self.assertEqual((stats["vex_total"], stats["evex_total"], stats["invalid_count"]), (0, 0, 0))
        self.assertEqual((stats["legacy_total"], stats["insn_count"]), (40, 160))

    def test_truncated_tail_and_invalid_opcodes_do_not_crash_or_count(self):
        for tail in (b"\x62", b"\x62\xf1\x7c", b"\xc5\xfc", b"\xc4\xe2", b"\x0f", b"\x66\x0f\x38", b"\x48", b"\xe8\x00"):
            stats = wic.scan_x86_64_code(SSE * 3 + tail)
            self.assertEqual((stats["legacy_total"], stats["vex_total"], stats["evex_total"]), (3, 0, 0), tail)
        stats = wic.scan_x86_64_code(b"\x06\x62\x00\x00\x00\x00\x00" + AVX2)  # push es is invalid in 64-bit mode
        self.assertGreaterEqual(stats["invalid_count"], 2)

    def test_ratio_is_rounded_half_up_with_integers(self):
        stats = wic._with_totals({"vex_total": 1, "evex_total": 0, "legacy_total": 7})
        self.assertEqual(stats["modern_ratio"], 0.125)
        stats = wic._with_totals({"vex_total": 12345, "evex_total": 0, "legacy_total": 87655})
        self.assertEqual(stats["modern_ratio"], 0.1235)  # 0.12345 rounds up; round() would give 0.1234 or 0.1235


class TestDispatchEvidence(WheelCase):
    LOCALIZED = SSE * 90 + AVX512 * 12  # 12 real EVEX instructions in baseline code

    def test_irelative_relocation_counts_as_dispatch(self):
        self.assertEqual(self.analyze(make_elf64(self.LOCALIZED))["verdict"], "warning")
        rep = self.analyze(make_elf64(self.LOCALIZED, irelative=3))
        member = rep["members"][0]
        self.assertEqual((rep["verdict"], member["irelative_count"], member["ifunc_count"]), ("clean", 3, 0))
        self.assertIn("IRELATIVE=3", member["reason"])

    def test_imported_cpu_feature_symbol_counts_as_dispatch(self):
        rep = self.analyze(make_elf64(self.LOCALIZED, imports=("__cpu_model", "memcpy")))
        member = rep["members"][0]
        self.assertEqual((rep["verdict"], member["cpu_feature_imports"]), ("clean", ["__cpu_model"]))
        self.assertEqual(self.analyze(make_elf64(self.LOCALIZED, imports=("memcpy",)))["verdict"], "warning")

    def test_avx_majority_without_os_guard_is_a_warning_even_with_cpuid(self):
        body = AVX2 * 78 + SSE * 22  # 78 % VEX: below the 80 % widespread rule
        whl = self.wheel({SO: make_elf64(CPUID * 5 + body)})
        rep = wic.analyze_path(whl)
        self.assertEqual((rep["verdict"], rep["members"][0]["rule"]), ("warning", "avx-without-os-guard"))
        self.assertIn("XGETBV=0", rep["members"][0]["reason"])
        self.assertEqual(self.run_cli(whl)[0], 0)
        self.assertEqual(self.run_cli("--fail-on-warning", whl)[0], 1)
        for guarded in (
            make_elf64(CPUID + XGETBV + body),
            make_elf64(CPUID + body, ifunc=True),
            make_elf64(CPUID + body, irelative=1),
            make_elf64(CPUID + body, imports=("__cpu_model",)),
        ):
            self.assertEqual(self.analyze(guarded)["verdict"], "clean")

    def test_cpuid_only_dispatch_below_75_percent_stays_clean(self):
        rep = self.analyze(make_elf64(CPUID * 3 + AVX2 * 62 + SSE * 38))
        self.assertEqual(rep["verdict"], "clean")
        rep = self.analyze(make_elf64(AVX2 * 20 + SSE * 5))  # 80 % but only 20 VEX instructions
        self.assertEqual(rep["verdict"], "clean")

    def test_os_guard_never_downgrades_a_widespread_flag(self):
        rep = self.analyze(make_elf64(CPUID_XGETBV + AVX2 * 95 + SSE * 5, ifunc=True, irelative=2, imports=("__cpu_model",)))
        self.assertEqual((rep["verdict"], rep["members"][0]["rule"]), ("flagged", "widespread-avx"))

    def test_sarif_reports_the_new_rule_as_warning(self):
        self.wheel({SO: make_elf64(CPUID + AVX2 * 78 + SSE * 22)})
        code, out, _ = self.run_cli(self.dir, "--sarif", "-")
        results = json.loads(out)["runs"][0]["results"]
        self.assertEqual(code, 0)
        self.assertEqual([(r["ruleId"], r["level"]) for r in results], [("avx-without-os-guard", "warning")])


class TestGlibc(WheelCase):
    def test_mismatch_uses_numeric_version_order(self):
        whl = self.wheel({SO: make_elf64(SSE * 50, glibc=["GLIBC_2.9", "GLIBC_2.28", "GLIBC_PRIVATE"])})
        rep = wic.analyze_path(whl)
        self.assertEqual((rep["max_glibc"], rep["claimed_manylinux"]), ("2.28", "2.17"))
        self.assertTrue(rep["glibc_mismatch"])
        self.assertEqual(self.run_cli(whl)[0], 0)
        self.assertEqual(self.run_cli("--fail-on-glibc-mismatch", whl)[0], 1)

    def test_verneed_constant_matches_elf_spec_not_versym(self):
        # v0.1.0 looked for 0x6fffffff (SHT_GNU_versym), so real binaries never reported a GLIBC floor.
        self.assertEqual(wic.SHT_GNU_VERNEED, 0x6FFFFFFE)

    def test_compressed_and_legacy_manylinux_tags(self):
        for name, expected in (
            ("a-1-py3-none-manylinux_2_28_x86_64.manylinux_2_17_x86_64.whl", "2.17"),
            ("a-1-py3-none-manylinux2014_x86_64.whl", "2.17"),
            ("a-1-py3-none-manylinux2010_x86_64.whl", "2.12"),
            ("a-1-py3-none-manylinux1_x86_64.whl", "2.5"),
            ("a-1-py3-none-linux_x86_64.whl", None),
        ):
            self.assertEqual(wic._claimed_glibc(name), expected, name)

    def test_hostile_version_strings_do_not_crash(self):
        rep = self.analyze(make_elf64(SSE * 50, glibc=["GLIBC_" + "9" * 5000 + ".1", "GLIBC_2.17"]))
        self.assertEqual((rep["verdict"], rep["max_glibc"]), ("clean", "2.17"))


class TestExecutableSections(WheelCase):
    def test_avx2_only_in_text_hot_is_flagged(self):
        rep = self.analyze(make_elf64([(".text", b"\xc3" * 16, AX), (".text.hot", AVX2 * 60, AX)]))
        self.assertEqual(rep["verdict"], "flagged")
        self.assertEqual(rep["members"][0]["sections_scanned"], [".text", ".text.hot"])

    def test_small_avx2_hot_section_beside_large_baseline_text(self):
        baseline = (".text", SSE * 5000, AX)
        rep = self.analyze(make_elf64([baseline, (".text.hot", AVX2 * 60, AX)]))
        self.assertEqual(rep["verdict"], "warning")
        self.assertIn(".text.hot", rep["members"][0]["reason"])
        rep = self.analyze(make_elf64([baseline, (".text.startup", CPUID_XGETBV, AX), (".text.avx2", AVX2 * 60, AX)]))
        self.assertEqual(rep["verdict"], "clean", "dispatch in another section counts as a guard")

    def test_text_prefixed_section_without_exec_flag_is_scanned(self):
        rep = self.analyze(make_elf64([(".text", SSE * 2, AX), (".text.unlikely", AVX2 * 60, 2)]))
        self.assertEqual(rep["verdict"], "flagged")

    def test_custom_exec_section_scanned_but_plt_init_fini_ignored(self):
        rep = self.analyze(make_elf64([(".text", SSE * 50, AX), ("my_kernels", AVX2 * 3000, AX)]))
        self.assertEqual(rep["verdict"], "flagged")
        ignored = [(n, AVX2 * 300, AX) for n in (".plt", ".plt.sec", ".plt.got", ".init", ".fini")]
        rep = self.analyze(make_elf64([(".text", SSE * 50, AX), *ignored, (".rodata", AVX2 * 300, 2)]))
        self.assertEqual(rep["verdict"], "clean")
        self.assertEqual(rep["members"][0]["sections_scanned"], [".text"])


class TestMalformedElf(WheelCase):
    def test_section_header_stripped_binary_falls_back_to_segments(self):
        elf = strip_section_headers(make_elf64(AVX2 * 60, segment=True))
        member = self.analyze(elf)["members"][0]
        self.assertEqual((member["status"], member["code_source"]), ("flagged", "segments"))
        self.assertIn("GLIBC, IFUNC and IRELATIVE were not checked", member["reason"])

    def test_no_code_at_all_is_unreadable_not_clean(self):
        whl = self.wheel({SO: strip_section_headers(make_elf64(AVX2 * 60))})
        self.assertEqual(wic.analyze_path(whl)["verdict"], "unreadable")
        self.assertEqual(self.run_cli(whl)[0], 0)
        self.assertEqual(self.run_cli("--fail-on-warning", whl)[0], 1)

    def test_every_truncation_length_is_survivable(self):
        elf = make_elf64(AVX2 * 60, segment=True)
        for size in range(4, len(elf)):
            rep = self.analyze(elf[:size])
            self.assertNotEqual(rep["verdict"], "clean", f"truncated to {size} bytes")
            self.assertEqual(rep["elf_count"], 1)

    def test_corrupted_header_and_section_bytes_do_not_crash(self):
        elf = make_elf64(SSE * 20, segment=True)
        shoff = struct.unpack_from("<Q", elf, 40)[0]
        for pos in [*range(16, 120), *range(shoff, len(elf))]:
            for value in (0x00, 0x7F, 0xFF):
                bad = bytearray(elf)
                bad[pos] = value
                wic.analyze_elf64("x.so", bytes(bad))

    def test_overlapping_section_headers_are_scanned_once(self):
        elf = bytearray(make_elf64([(f".text.{i}", SSE * 10, AX) for i in range(20)]))
        shoff = struct.unpack_from("<Q", elf, 40)[0]
        for i in range(1, 21):
            struct.pack_into("<QQ", elf, shoff + i * 64 + 24, 120, 800)
        self.assertEqual(sum(len(b) for _, b in wic.parse_elf64_sections(bytes(elf))["code"]), 800)

    def test_damaged_member_and_damaged_archive(self):
        whl = self.wheel({SO: make_elf64(SSE * 50)})
        raw = bytearray(whl.read_bytes())
        raw[raw.index(SSE * 4)] ^= 0xFF  # CRC mismatch
        whl.write_bytes(bytes(raw))
        rep = wic.analyze_path(whl)
        self.assertEqual(rep["verdict"], "unreadable")
        self.assertIn("CRC", rep["members"][0]["reason"])
        whl.write_bytes(b"not a zip")
        code, out, _ = self.run_cli(whl)
        self.assertEqual(code, 1)
        self.assertIn("[ERROR]", out)


class TestOtherFormats(WheelCase):
    def test_macho_and_pe_are_counted_not_checked(self):
        fat = struct.pack(">II", 0xCAFEBABE, 2) + bytes(64)
        rep = wic.analyze_path(self.wheel({
            "p/a.cpython-312-darwin.so": b"\xcf\xfa\xed\xfe" + bytes(64),
            "p/.dylibs/libz.dylib": fat,
            "p/b.cp312-win_amd64.pyd": make_pe(),
            "p/c.dll": make_pe(),
            "p/d.so": make_elf64(SSE * 50),
        }))
        self.assertEqual((rep["verdict"], rep["elf_count"]), ("clean", 1))
        self.assertEqual(rep["skipped_non_linux_binaries"], 4)
        self.assertEqual({s["format"] for s in rep["skipped_members"]}, {"Mach-O", "Mach-O universal", "Windows PE"})

    def test_mixed_dist_directory_summary(self):
        self.wheel({SO: make_elf64(SSE * 50)})
        self.wheel({"p/b.pyd": make_pe()}, "demo-1.0-cp312-cp312-win_amd64.whl")
        (self.dir / "loose.dylib").write_bytes(b"\xfe\xed\xfa\xcf" + bytes(64))
        code, out, _ = self.run_cli(self.dir)
        self.assertEqual(code, 0)
        self.assertIn("Windows PE", out)
        self.assertIn("2 macOS/Windows binary(ies) were not analyzed", out)
        data = json.loads(self.run_cli("--json", self.dir)[1])
        self.assertEqual(sum(r["skipped_non_linux_binaries"] for r in data["results"]), 2)
        self.assertEqual({r["verdict"] for r in data["results"]}, {"clean", "no_elf"})

    def test_lookalikes_are_not_reported_as_macho_or_pe(self):
        java = struct.pack(">IHH", 0xCAFEBABE, 0, 61) + bytes(64)
        self.assertEqual(wic.classify_binary(java)[0], "unknown")
        self.assertEqual(wic.classify_binary(b"MZ" + bytes(100))[0], "unknown")
        arm = bytearray(make_elf64(SSE))
        struct.pack_into("<H", arm, 18, 183)
        rep = wic.analyze_path(self.wheel({"p/arm.so": bytes(arm), "p/stub.so": b"INPUT(libfoo.so.1)", "p/x.sort.py": b"#"}))
        self.assertEqual((rep["skipped_non_linux_binaries"], rep["skipped_other_binaries"]), (0, 2))


class TestSarif(WheelCase):
    def setUp(self):
        super().setUp()
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.dir)

    def test_sarif_structure_locations_and_distinct_fingerprints(self):
        self.wheel({
            "demo/a.so": make_elf64(AVX2 * 60, glibc=["GLIBC_2.28"]),
            "demo/b.so": make_elf64(AVX2 * 60),
            "demo/c.so": b"\x7fELF",
            "demo/d.pyd": make_pe(),
        }, "dist/" + WHL)
        code, _, _ = self.run_cli("dist", "--sarif", "out/wheel.sarif")
        self.assertEqual(code, 1)
        doc = json.loads(pathlib.Path("out/wheel.sarif").read_text(encoding="utf-8"))
        self.assertEqual(doc["version"], "2.1.0")
        run = doc["runs"][0]
        rules = run["tool"]["driver"]["rules"]
        self.assertEqual(run["tool"]["driver"]["version"], "0.3.0")
        self.assertEqual([r["id"] for r in rules],
                         ["widespread-avx", "avx-without-os-guard", "localized-avx", "glibc-floor", "unreadable-binary"])
        self.assertEqual(
            [(r["ruleId"], r["level"]) for r in run["results"]],
            [("widespread-avx", "error"), ("widespread-avx", "error"),
             ("unreadable-binary", "warning"), ("glibc-floor", "warning")],
        )
        for r in run["results"]:
            self.assertEqual(rules[r["ruleIndex"]]["id"], r["ruleId"])
            loc = r["locations"][0]["physicalLocation"]
            self.assertEqual(loc["artifactLocation"]["uri"], "dist/" + WHL)
            self.assertEqual(loc["region"]["startLine"], 1)
            self.assertTrue(r["message"]["text"])
        prints = {r["partialFingerprints"]["primaryLocationLineHash"] for r in run["results"]}
        self.assertEqual(len(prints), 4)
        self.assertEqual(run["properties"]["skipped_non_linux_binaries"], 1)

    def test_sarif_stdout_is_pure_json_and_clean_run_has_empty_results(self):
        whl = self.wheel({SO: make_elf64(SSE * 50)})
        code, out, err = self.run_cli(whl, "--sarif", "-")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["runs"][0]["results"], [])
        self.assertIn("[CLEAN]", err)

    def test_usage_errors_exit_2(self):
        whl = self.wheel({SO: make_elf64(SSE * 50)})
        self.assertEqual(self.run_cli(whl, "--json", "--sarif", "-")[0], 2)
        self.assertEqual(self.run_cli("missing.whl")[0], 2)


if __name__ == "__main__":
    unittest.main()
