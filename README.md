# wheel-isa-check

**Catch Linux x86-64 Python wheels that pass `auditwheel` but crash with `SIGILL` on older CPUs.**

A **zero-dependency** MIT-licensed Python 3.9+ CLI and composite GitHub Action (`zipfile` + `struct` stdlib only) that inspects Linux x86-64 `.whl` archives and ELF64 `.so` binaries for:

- **Widespread unguarded AVX / AVX2 / AVX-512 (`VEX` / `EVEX`) encoding** across 4 KiB `.text` regions (catching `-march=native` / `-mavx2` leaks without flagging runtime-dispatched fat wheels like NumPy or Polars LTS CPU)
- **Localized unguarded AVX-512 (`EVEX`) warnings** when no `CPUID` / `XGETBV` / GNU `IFUNC` dispatch signals are detected (the `ipctk 1.6.1` pattern)
- **Explicit `_avx2` / `_avx512` sibling skipping** when a baseline `.so` exists in the same wheel
- **`GLIBC_*` version floor verification** against the wheel's claimed `manylinux_X_Y_x86_64` filename tag

- **Try offline in your browser (drag-and-drop `.whl` / `.so`, zero upload):** <https://clearlinetools.github.io/wheel-native-abi-guard-lab.html>
- **Read the 30-wheel PyPI benchmark:** <https://clearlinetools.github.io/blog/python-wheel-sigill-avx-check.html>
- **Benchmark corpus & verification scripts:** <https://github.com/clearlinetools/clearlinetools.github.io/tree/main/benchmarks/wheel-isa-check>

## Quick Start (GitHub Action)

```yaml
- name: Check built wheels for SIGILL / AVX leaks
  uses: clearlinetools/wheel-isa-check@v0.1.0
  with:
    path: dist/
    fail-on-glibc-mismatch: "true"
```

## Quick Start (Local CLI — Zero Dependencies)

```bash
python3 wheel_isa_check.py dist/*.whl
python3 wheel_isa_check.py --json --fail-on-warning --fail-on-glibc-mismatch dist/
```

## Benchmark Summary (30 Unmodified PyPI Wheels, QEMU Nehalem Ground Truth)

| Method | Detected / 20 SIGILL | False alerts / 10 safe |
|---|---:|---:|
| `auditwheel 6.8.2` (ISA warnings) | 0 | 0 |
| `elfx86exts` (flag any AVX) | 20 | 10 |
| 26-line `objdump` script (75% rule) | 20 | 2 |
| 107-line `iced-x86` prototype | 17 | 1 |
| 26-line `objdump` script (post-hoc 90% rule) | 17 | 0 |

Static scanning is a fast CI pre-check and does not replace running import tests under an emulated baseline CPU such as QEMU Nehalem (`x86-64-v2`).

## Feedback & Extended CI Checks

Found an edge case, or interested in multi-platform (`Mach-O` / Windows `.pyd` / ARM64) release-matrix gating? Open an issue here or visit <https://clearlinetools.github.io/wheel-native-abi-guard-lab.html>.

## License

MIT License — Clearline Tools.
