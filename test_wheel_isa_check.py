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
               irelative: int = 0, imports=(), machine: int = 62, irel_type: int = 37) -> bytes:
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
    rela = struct.pack("<QQq", 0x1000, 8, 0) + b"".join(struct.pack("<QQq", 0x2000 + 8 * i, irel_type, 0x400) for i in range(irelative))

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
    struct.pack_into("<16sHHIQQQIHHHHHH", out, 0, b"\x7fELF\x02\x01\x01", 3, machine, 1, 0, 64 if segment else 0, shoff,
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
        struct.pack_into("<H", arm, 18, 243)  # v0.4.0: aarch64 (183) is analyzed now, so use RISC-V here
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
        self.assertEqual(run["tool"]["driver"]["version"], "0.4.0")
        self.assertEqual([r["id"] for r in rules],
                         ["widespread-avx", "avx-without-os-guard", "localized-avx", "glibc-floor", "unreadable-binary",
                          "aarch64-unguarded-ext", "aarch64-ext-without-guard"])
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


# --------------------------------------------------------------------------- aarch64 (v0.4.0)

# One A64 instruction word per entry: (hex of the 32-bit word, class). Encodings are `llvm-mc` output
# (LLVM 18.1.3, see repro/logs/encodings_llvm_mc.log). Shared verbatim with check.test.mjs.
A64_GOLDEN = [
    # LSE atomics (ARMv8.1): LD<op>, ST<op> alias, SWP, CAS, CASP
    ("b8e10062", "lse"), ("f82103e2", "lse"), ("38211062", "lse"), ("78212062", "lse"), ("f8213062", "lse"),
    ("b8214062", "lse"), ("b8215062", "lse"), ("b8216062", "lse"), ("f8e17062", "lse"), ("b8218062", "lse"),
    ("38e18062", "lse"), ("b821007f", "lse"), ("88a17c62", "lse"), ("c8e1fc62", "lse"), ("08a17c62", "lse"),
    ("48a17c62", "lse"), ("48207c82", "lse"), ("0860fc82", "lse"),
    # neighbours in the same encoding groups that are ARMv8.0 or another extension: never LSE
    ("885f7c61", ""), ("c85ffc61", ""), ("88017c62", ""), ("c801fc62", ""), ("c87f0861", ""), ("c8210c82", ""),
    ("88218c82", ""), ("88dffc61", ""), ("889ffc61", ""), ("889f7c61", ""), ("88df7c61", ""), ("b8bfc061", ""),
    ("38bfc061", ""), ("f8bfc061", ""), ("38636841", ""), ("f8637841", ""), ("f8a36840", ""), ("3ce36841", ""),
    ("f8200441", ""),
    # DotProd: SDOT/UDOT vector and by element
    ("4e829420", "dot"), ("6e829420", "dot"), ("0e829420", "dot"), ("4fa2e020", "dot"), ("6fa2e820", "dot"),
    # I8MM: USDOT, SUDOT, SMMLA, UMMLA, USMMLA
    ("4e829c20", "i8mm"), ("4fa2f020", "i8mm"), ("4f22f020", "i8mm"), ("4e82a420", "i8mm"), ("6e82a420", "i8mm"),
    ("4e82ac20", "i8mm"),
    # BF16: BFDOT, BFMMLA, BFMLALB/T, BFCVT, BFCVTN(2)
    ("6e42fc20", "bf16"), ("4f62f020", "bf16"), ("6e42ec20", "bf16"), ("2ec2fc20", "bf16"), ("6ec2fc20", "bf16"),
    ("0fd2f020", "bf16"), ("4fd2f020", "bf16"), ("1e634020", "bf16"), ("0ea16820", "bf16"), ("4ea16820", "bf16"),
    # NEON neighbours (baseline, RDM, complex numbers): never reported
    ("6e828420", ""), ("6e828c20", ""), ("4fa2c020", ""), ("4fa2d020", ""), ("6fa20020", ""), ("4fa21020", ""),
    ("6fa29020", ""), ("0fa22020", ""), ("6fa2d020", ""), ("0e612820", ""), ("0e216820", ""), ("4ea29c20", ""),
    ("4ea2bc20", ""), ("6e82c420", ""), ("6e82e420", ""),
    # SVE predicate setup: PTRUE, PTRUES, WHILELO/LT/LE/LS/HI/GE
    ("2518e3e0", "sve_pred"), ("2598e101", "sve_pred"), ("25d9e3e0", "sve_pred"), ("25a21c20", "sve_pred"),
    ("25220420", "sve_pred"), ("25e21430", "sve_pred"), ("25621c30", "sve_pred"), ("25a21830", "sve_pred"),
    ("25a21020", "sve_pred"),
    # other SVE/SVE2 words (PFALSE, LD1D, LD1B, ST1W, ADD, FMLA, CNTD, INCW, ADDVL, RDVL, SQDMLALB, SDOT, USDOT, BFDOT)
    ("2518e400", "sve"), ("a5e24020", "sve"), ("a400a020", "sve"), ("e5424020", "sve"), ("04a20020", "sve"),
    ("65e20020", "sve"), ("04e0e3e0", "sve"), ("04b0e3e0", "sve"), ("043f57ff", "sve"), ("04bf5020", "sve"),
    ("44826020", "sve"), ("44820020", "sve"), ("44827820", "sve"), ("64628020", "sve"),
    # MRS of an ID register (ID_AA64ISAR0/PFR0/ZFR0, MIDR, ID_AA64ISAR1) against other system registers
    ("d5380600", "mrs"), ("d5380401", "mrs"), ("d5380482", "mrs"), ("d5380003", "mrs"), ("d5380624", "mrs"),
    ("d53bd040", ""), ("d53b4400", ""), ("d53b0020", ""), ("d53b00e0", ""), ("d53be040", ""), ("d503477f", ""),
    ("34000050", ""), ("d65f03c0", ""), ("d503245f", ""), ("00000000", ""), ("d503201f", ""),
]
A64_CLASS_KEYS = {"lse": "lse_total", "dot": "dotprod_total", "i8mm": "i8mm_total", "bf16": "bf16_total",
                  "sve": "sve_total", "sve_pred": "sve_pred_total", "mrs": "mrs_id_count"}
A64_SO = "demo/_native.cpython-312-aarch64-linux-gnu.so"
A64_WHL = "demo-1.0-cp312-cp312-manylinux_2_17_aarch64.whl"
NOP = "d503201f"
LDADD = "b8e10062"  # ldaddal w1, w2, [x3]
SDOT = "4e829420"
PTRUE = "2518e3e0"
SVE_ADD = "04a20020"
MRS_ID = "d5380600"
# adrp x16 / ldrb w16 / cbz w16 / casb / ret: an outline-atomics helper copied from
# pydantic_core 2.50.5 (cp312 manylinux2014_aarch64), .text of _pydantic_core.*.so
REAL_OUTLINE_HELPER = "f0000a30 394fe210 34000070 08a07c41 d65f03c0"


def a64(*hexwords: str) -> bytes:
    """Little-endian code bytes for A64 words given as hex (spaces allowed)."""
    return b"".join(struct.pack("<I", int(w, 16)) for group in hexwords for w in group.split())


def a64_elf(code, **kw) -> bytes:
    kw.setdefault("irel_type", 1032)
    return make_elf64(code, machine=183, **kw)


class TestAarch64Scanner(unittest.TestCase):
    def test_every_golden_word_is_classified_alone(self):
        for word, cls in A64_GOLDEN:
            s = wic.scan_aarch64_code(a64(word))
            want = {k: 0 for k in A64_CLASS_KEYS.values()}
            if cls:
                want[A64_CLASS_KEYS[cls]] = 1
            if cls == "sve_pred":
                want["sve_total"] = 1  # predicate setup is itself in the SVE space
            self.assertEqual({k: s[k] for k in want}, want, word)
            self.assertEqual(s["word_count"], 1)

    def test_golden_stream_totals(self):
        s = wic.scan_aarch64_code(a64(*(w for w, _ in A64_GOLDEN)))
        count = lambda c: sum(cls == c for _, cls in A64_GOLDEN)
        self.assertEqual(
            (s["lse_total"], s["dotprod_total"], s["i8mm_total"], s["bf16_total"], s["sve_pred_total"], s["mrs_id_count"]),
            (count("lse"), count("dot"), count("i8mm"), count("bf16"), count("sve_pred"), count("mrs")))
        self.assertEqual(s["sve_total"], count("sve") + count("sve_pred"))
        self.assertEqual(s["word_count"], len(A64_GOLDEN))
        self.assertEqual((count("lse"), count("dot"), count("i8mm"), count("bf16")), (18, 5, 6, 10))

    def test_real_outline_atomics_helper_is_outlined_not_inline(self):
        s = wic.scan_aarch64_code(a64(REAL_OUTLINE_HELPER))
        self.assertEqual((s["lse_total"], s["lse_outlined"], s["lse_inline"]), (1, 1, 0))

    def test_outline_window_is_three_words_and_needs_x16(self):
        cbz16, cbnz_x16, cbz_w0 = "34000070", "b5000050", "34000060"
        for words, outlined in (
            ((cbz16, LDADD), 1), ((cbz16, NOP, NOP, LDADD), 1), ((cbz16, NOP, NOP, NOP, LDADD), 0),
            ((cbnz_x16, LDADD), 1), ((cbz_w0, LDADD), 0), ((LDADD, cbz16), 0), ((LDADD,), 0),
            ((cbz16, "d65f03c0", LDADD), 0),  # a RET in between: the test belongs to the previous function
        ):
            s = wic.scan_aarch64_code(a64(*words))
            self.assertEqual((s["lse_total"], s["lse_outlined"]), (1, outlined), words)
            self.assertEqual(s["lse_inline"], 1 - outlined)

    def test_casp_with_an_odd_register_is_unallocated(self):
        # three data words found in a real libcrypto.so.1.1: LLVM prints <unknown>, the register pair is odd
        for word in ("086aff3f", "48677c79", "483a7e67"):
            self.assertEqual(wic.scan_aarch64_code(a64(word))["lse_total"], 0, word)
        self.assertEqual(wic.scan_aarch64_code(a64("48207c82", "0860fc82"))["lse_total"], 2)

    def test_trailing_bytes_and_empty_input(self):
        self.assertEqual(wic.scan_aarch64_code(b"")["word_count"], 0)
        s = wic.scan_aarch64_code(a64(LDADD) + b"\x62\x00\xe1")  # 3 stray bytes: not a word
        self.assertEqual((s["word_count"], s["lse_total"]), (1, 1))


class TestAarch64Rules(WheelCase):
    def status(self, code: bytes, **kw):
        m = wic.analyze_elf64(A64_SO, a64_elf(code, **kw))
        return m["status"], m["rule"]

    def test_classify_and_member_arch(self):
        elf = a64_elf(a64(NOP))
        self.assertEqual(wic.classify_binary(elf), ("elf64-aarch64", "ELF64 aarch64"))
        self.assertFalse(wic.is_elf64_x86_64(elf))
        m = wic.analyze_elf64(A64_SO, elf)
        self.assertEqual((m["arch"], m["status"], m["stats"]["modern_ratio"], m["stats"]["vector_total"]), ("aarch64", "clean", 0.0, 0))
        self.assertEqual(wic.analyze_elf64(SO, make_elf64(SSE))["arch"], "x86-64")
        big = bytearray(elf)
        big[5] = 2  # big-endian aarch64 is not analyzed
        struct.pack_into(">H", big, 18, 183)
        self.assertEqual(wic.classify_binary(bytes(big))[0], "elf-other")
        self.assertIsNone(wic.analyze_elf64(A64_SO, bytes(big)))

    def test_inline_lse_thresholds(self):
        self.assertEqual(self.status(a64(LDADD)), ("clean", None))  # one word may be data
        self.assertEqual(self.status(a64(LDADD) * 2), ("warning", "aarch64-ext-without-guard"))
        self.assertEqual(self.status(a64(LDADD) * 23), ("warning", "aarch64-ext-without-guard"))
        self.assertEqual(self.status(a64(LDADD) * 24), ("flagged", "aarch64-unguarded-ext"))

    def test_each_kind_of_runtime_detection_evidence_clears_the_finding(self):
        code = a64(LDADD) * 40
        self.assertEqual(self.status(code), ("flagged", "aarch64-unguarded-ext"))
        for kw in ({"imports": ("getauxval",)}, {"imports": ("__getauxval",)}, {"imports": ("OPENSSL_armcap_P",)},
                   {"ifunc": True}, {"irelative": 1}):
            m = wic.analyze_elf64(A64_SO, a64_elf(code, **kw))
            self.assertEqual((m["status"], m["rule"]), ("clean", None), kw)
            self.assertIn("with runtime detection", m["reason"])
        self.assertEqual(self.status(code + a64(MRS_ID)), ("clean", None))
        # x86-64 evidence does not count on aarch64: R_X86_64_IRELATIVE (37), __cpu_model, CPUID/XGETBV bytes
        self.assertEqual(self.status(code, irelative=1, irel_type=37)[0], "flagged")
        self.assertEqual(self.status(code, imports=("__cpu_model",))[0], "flagged")
        self.assertEqual(self.status(code + CPUID_XGETBV + b"\x00" * 3)[0], "flagged")
        m = wic.analyze_elf64(A64_SO, a64_elf(code, imports=("getauxval", "__getauxval", "malloc")))
        self.assertEqual(m["cpu_feature_imports"], ["__getauxval", "getauxval"])

    def test_outline_atomics_helpers_are_never_reported(self):
        helpers = a64(REAL_OUTLINE_HELPER) * 30
        m = wic.analyze_elf64(A64_SO, a64_elf(helpers, imports=("__getauxval",)))
        self.assertEqual((m["status"], m["stats"]["lse_outlined"], m["stats"]["lse_inline"], m["stats"]["ext_total"]),
                         ("clean", 30, 0, 0))
        self.assertIn("30 LSE instruction(s) sit in guarded outline-atomics helpers", m["reason"])
        self.assertEqual(self.status(helpers), ("clean", None))  # the shape alone is trusted (documented limit)
        self.assertEqual(self.status(helpers + a64(LDADD) * 2)[1], "aarch64-ext-without-guard")

    def test_dotprod_i8mm_bf16_families_and_sum(self):
        usdot, bfdot = "4e829c20", "6e42fc20"
        for word in (SDOT, usdot, bfdot):
            self.assertEqual(self.status(a64(word)), ("clean", None), word)
            self.assertEqual(self.status(a64(word) * 2), ("warning", "aarch64-ext-without-guard"), word)
        mixed = a64(SDOT) * 8 + a64(usdot) * 8 + a64(bfdot) * 7
        self.assertEqual(self.status(mixed)[0], "warning")
        m = wic.analyze_elf64(A64_SO, a64_elf(mixed + a64(LDADD) * 2))
        self.assertEqual((m["status"], m["stats"]["ext_total"]), ("flagged", 25))
        self.assertIn("LSE=2, DotProd=8, I8MM=8, BF16=7", m["reason"])
        # a family below 2 is not added to the sum
        self.assertEqual(wic.analyze_elf64(A64_SO, a64_elf(mixed + a64(LDADD)))["stats"]["ext_total"], 23)

    def test_sve_needs_a_predicate_setup_and_eight_words(self):
        self.assertEqual(self.status(a64(SVE_ADD) * 500), ("clean", None))  # SVE-space words with no PTRUE/WHILE
        self.assertEqual(self.status(a64(PTRUE) + a64(SVE_ADD) * 6), ("clean", None))  # 7 words
        self.assertEqual(self.status(a64(PTRUE) + a64(SVE_ADD) * 7), ("warning", "aarch64-ext-without-guard"))
        self.assertEqual(self.status(a64(PTRUE) + a64(SVE_ADD) * 23), ("flagged", "aarch64-unguarded-ext"))
        self.assertEqual(self.status(a64(PTRUE) + a64(SVE_ADD) * 23, imports=("getauxval",)), ("clean", None))

    def test_code_bytes_are_read_with_the_decoder_of_the_elf_machine(self):
        # x86-64 AVX2 bytes inside an aarch64 file are A64 words, and A64 LSE words inside an x86-64 file are x86 bytes
        m = wic.analyze_elf64(A64_SO, a64_elf(AVX2 * 600))
        self.assertEqual((m["status"], m["stats"]["vex_total"]), ("clean", 0))
        m = wic.analyze_elf64(SO, make_elf64(a64(LDADD) * 600))
        self.assertEqual((m["arch"], m["rule"]), ("x86-64", None))
        self.assertNotIn("lse_total", m["stats"])

    def test_sections_and_segment_fallback(self):
        code = [(".text", a64(NOP) * 8, AX), (".text.hot", a64(LDADD) * 30, AX), (".plt", a64(LDADD) * 30, AX),
                (".init", a64(LDADD) * 30, AX)]
        m = wic.analyze_elf64(A64_SO, a64_elf(code))
        self.assertEqual((m["status"], m["stats"]["lse_total"], m["sections_scanned"]), ("flagged", 30, [".text", ".text.hot"]))
        m = wic.analyze_elf64(A64_SO, strip_section_headers(a64_elf(a64(LDADD) * 30, segment=True)))
        self.assertEqual((m["status"], m["code_source"]), ("flagged", "segments"))
        self.assertIn("imports were not checked", m["reason"])

    def test_every_truncation_length_and_corruption_is_survivable(self):
        elf = a64_elf(a64(PTRUE) + a64(SVE_ADD) * 30 + a64(LDADD) * 4, irelative=2, imports=("getauxval",))
        for cut in range(len(elf)):
            m = wic.analyze_elf64(A64_SO, elf[:cut])
            self.assertTrue(m is None or m["status"] in ("clean", "warning", "flagged", "unreadable"))
        for pos in range(0, len(elf), 3):
            bad = bytearray(elf)
            bad[pos] ^= 0xFF
            wic.analyze_elf64(A64_SO, bytes(bad))

    def test_manylinux_aarch64_tags_and_glibc_floor(self):
        self.assertEqual(wic._claimed_glibc("x-1-cp312-cp312-manylinux_2_17_aarch64.manylinux_2_28_aarch64.whl"), "2.17")
        self.assertEqual(wic._claimed_glibc("x-1-cp312-cp312-manylinux2014_aarch64.whl"), "2.17")
        self.assertEqual(wic._claimed_glibc("x-1-cp312-cp312-manylinux_2_28_x86_64.whl"), "2.28")
        rep = wic.analyze_path(self.wheel({A64_SO: a64_elf(a64(NOP), glibc=("GLIBC_2.17", "GLIBC_2.28"))}, A64_WHL))
        self.assertEqual((rep["claimed_manylinux"], rep["max_glibc"], rep["glibc_mismatch"]), ("2.17", "2.28", True))

    def test_wheel_with_both_architectures_and_cli_exit_codes(self):
        riscv = bytearray(make_elf64(SSE))
        struct.pack_into("<H", riscv, 18, 243)
        path = self.wheel({
            "p/x86.so": make_elf64(SSE * 10), "p/arm_ok.so": a64_elf(a64(REAL_OUTLINE_HELPER), imports=("__getauxval",)),
            "p/arm_warn.so": a64_elf(a64(LDADD) * 3), "p/riscv.so": bytes(riscv),
        }, A64_WHL)
        rep = wic.analyze_path(path)
        self.assertEqual([(m["filename"], m["arch"], m["status"]) for m in rep["members"]],
                         [("p/x86.so", "x86-64", "clean"), ("p/arm_ok.so", "aarch64", "clean"), ("p/arm_warn.so", "aarch64", "warning")])
        self.assertEqual((rep["verdict"], rep["elf_count"], rep["skipped_other_binaries"]), ("warning", 3, 1))
        self.assertEqual(wic.main([str(path)]), 0)
        self.assertEqual(wic.main(["--fail-on-warning", str(path)]), 1)
        flagged = self.wheel({A64_SO: a64_elf(a64(LDADD) * 24)}, "f-1.0-cp312-cp312-manylinux_2_17_aarch64.whl")
        self.assertEqual(wic.main([str(flagged)]), 1)

    def test_sarif_levels_for_the_aarch64_rules(self):
        path = self.wheel({"p/a.so": a64_elf(a64(LDADD) * 24), "p/b.so": a64_elf(a64(SDOT) * 2)}, A64_WHL)
        run = wic.to_sarif([(path, wic.analyze_path(path))])["runs"][0]
        self.assertEqual([(r["ruleId"], r["level"]) for r in run["results"]],
                         [("aarch64-unguarded-ext", "error"), ("aarch64-ext-without-guard", "warning")])
        rules = {r["id"]: r["defaultConfiguration"]["level"] for r in run["tool"]["driver"]["rules"]}
        self.assertEqual((rules["aarch64-unguarded-ext"], rules["aarch64-ext-without-guard"]), ("error", "warning"))
        self.assertEqual(run["results"][0]["ruleIndex"], [r["id"] for r in run["tool"]["driver"]["rules"]].index("aarch64-unguarded-ext"))


if __name__ == "__main__":
    unittest.main()
