import json
import pathlib
import struct
import tempfile
import unittest
import zipfile

import wheel_isa_check as wic


def make_elf64(text_bytes: bytes, ifunc: bool = False, glibc: list[str] | None = None) -> bytes:
    glibc = glibc or ["GLIBC_2.17"]
    shstr = b"\x00.text\x00.dynsym\x00.dynstr\x00.gnu.version_r\x00.shstrtab\x00"
    dynstr_parts = ["", "PyInit_demo", *glibc]
    offsets = {}
    dynstr = bytearray()
    for s in dynstr_parts:
        offsets[s] = len(dynstr)
        dynstr.extend(s.encode("utf-8") + b"\x00")

    dynsym = bytearray(24 * (3 if ifunc else 2))
    struct.pack_into("<I", dynsym, 24, offsets["PyInit_demo"])
    dynsym[24 + 4] = 0x12
    if ifunc:
        struct.pack_into("<I", dynsym, 48, offsets["PyInit_demo"])
        dynsym[48 + 4] = 0x1A

    verneed = bytearray(16 + 16 * len(glibc))
    struct.pack_into("<HH", verneed, 0, 1, len(glibc))
    struct.pack_into("<II", verneed, 8, 16, 0)
    for idx, g in enumerate(glibc):
        o = 16 + idx * 16
        struct.pack_into("<II", verneed, o + 8, offsets[g], 16 if idx + 1 < len(glibc) else 0)

    text_off = 64
    dynsym_off = text_off + len(text_bytes)
    dynstr_off = dynsym_off + len(dynsym)
    verneed_off = dynstr_off + len(dynstr)
    shstr_off = verneed_off + len(verneed)
    shoff = shstr_off + len(shstr)

    out = bytearray(shoff + 6 * 64)
    out[0:8] = b"\x7fELF\x02\x01\x01\x00"
    struct.pack_into("<HHI", out, 16, 3, 62, 1)
    struct.pack_into("<Q", out, 40, shoff)
    struct.pack_into("<H", out, 52, 64)
    struct.pack_into("<HHH", out, 58, 64, 6, 5)

    out[text_off : text_off + len(text_bytes)] = text_bytes
    out[dynsym_off : dynsym_off + len(dynsym)] = dynsym
    out[dynstr_off : dynstr_off + len(dynstr)] = dynstr
    out[verneed_off : verneed_off + len(verneed)] = verneed
    out[shstr_off : shstr_off + len(shstr)] = shstr

    def put_sh(idx: int, name_b: bytes, sh_type: int, off: int, size: int, link: int, entsize: int) -> None:
        o = shoff + idx * 64
        name_off = shstr.find(name_b) if name_b else 0
        struct.pack_into("<II", out, o, name_off, sh_type)
        struct.pack_into("<QQ", out, o + 24, off, size)
        struct.pack_into("<I", out, o + 40, link)
        struct.pack_into("<Q", out, o + 56, entsize)

    put_sh(0, b"", 0, 0, 0, 0, 0)
    put_sh(1, b".text", 1, text_off, len(text_bytes), 0, 0)
    put_sh(2, b".dynsym", 11, dynsym_off, len(dynsym), 3, 24)
    put_sh(3, b".dynstr", 3, dynstr_off, len(dynstr), 0, 0)
    put_sh(4, b".gnu.version_r", 0x6FFFFFFF, verneed_off, len(verneed), 3, 0)
    put_sh(5, b".shstrtab", 3, shstr_off, len(shstr), 0, 0)
    return bytes(out)


class TestWheelIsaCheck(unittest.TestCase):
    def test_flags_widespread_vex_avx2_and_glibc_mismatch(self):
        elf = make_elf64(b"\xc5\xfc\x28\x00" * 60, glibc=["GLIBC_2.17", "GLIBC_2.28"])
        with tempfile.TemporaryDirectory() as td:
            whl = pathlib.Path(td) / "demo-1.0-cp312-cp312-manylinux_2_17_x86_64.whl"
            with zipfile.ZipFile(whl, "w") as zf:
                zf.writestr("demo/_native.cpython-312-x86_64-linux-gnu.so", elf)
            rep = wic.analyze_path(whl)
            self.assertEqual(rep["verdict"], "flagged")
            self.assertEqual(rep["flagged_count"], 1)
            self.assertEqual(rep["max_glibc"], "2.28")
            self.assertTrue(rep["glibc_mismatch"])
            self.assertEqual(wic.main([str(whl)]), 1)

    def test_passes_runtime_dispatched_fat_wheel(self):
        text = (b"\x66\x0f\x6f\x00" * 80) + b"\x0f\xa2\x0f\x01\xd0" + (b"\xc5\xfc\x28\x00" * 14)
        elf = make_elf64(text, ifunc=True, glibc=["GLIBC_2.17"])
        with tempfile.TemporaryDirectory() as td:
            whl = pathlib.Path(td) / "demo-2.0-cp312-cp312-manylinux_2_17_x86_64.whl"
            with zipfile.ZipFile(whl, "w") as zf:
                zf.writestr("demo/_umath.cpython-312-x86_64-linux-gnu.so", elf)
            rep = wic.analyze_path(whl)
            self.assertEqual(rep["verdict"], "clean")
            self.assertFalse(rep["glibc_mismatch"])
            self.assertEqual(wic.main([str(whl)]), 0)

    def test_warns_localized_unguarded_avx512(self):
        text = (b"\x66\x0f\x6f\x00" * 90) + (b"\x62\xf1\x7e\x48\x6f\x00" * 12)
        elf = make_elf64(text, ifunc=False, glibc=["GLIBC_2.28"])
        with tempfile.TemporaryDirectory() as td:
            whl = pathlib.Path(td) / "geom-1.6.1-cp312-cp312-manylinux_2_28_x86_64.whl"
            with zipfile.ZipFile(whl, "w") as zf:
                zf.writestr("geom/_geom.cpython-312-x86_64-linux-gnu.so", elf)
            rep = wic.analyze_path(whl)
            self.assertEqual(rep["verdict"], "warning")
            self.assertEqual(wic.main([str(whl)]), 0)
            self.assertEqual(wic.main(["--fail-on-warning", str(whl)]), 1)

    def test_skips_avx2_sibling(self):
        base = make_elf64(b"\x66\x0f\x6f\x00" * 50)
        avx = make_elf64(b"\xc5\xfc\x28\x00" * 60)
        with tempfile.TemporaryDirectory() as td:
            whl = pathlib.Path(td) / "codec-0.9-cp312-cp312-manylinux_2_17_x86_64.whl"
            with zipfile.ZipFile(whl, "w") as zf:
                zf.writestr("codec/core.so", base)
                zf.writestr("codec/core_avx2.so", avx)
            rep = wic.analyze_path(whl)
            self.assertEqual(rep["verdict"], "clean")
            self.assertEqual(rep["skipped_siblings"], 1)


if __name__ == "__main__":
    unittest.main()
