# wheel-isa-check

> `Illegal instruction (core dumped)`

A wheel that passed `auditwheel` can still stop with this line (`SIGILL`) on an older CPU. Check the file without running it. Needs Python 3.9 or later, nothing to install:

```bash
curl -sSO https://raw.githubusercontent.com/clearlinetools/wheel-isa-check/v0.4.0/wheel_isa_check.py
curl -sSO https://files.pythonhosted.org/packages/dd/4c/0cb4d281f372c3693f39abbbd6b12225311ba3f7b871404fa06ec9297539/ambers-0.4.5-cp312-cp312-manylinux_2_34_x86_64.whl
python3 wheel_isa_check.py ambers-0.4.5-cp312-cp312-manylinux_2_34_x86_64.whl
```

```text
[FLAGGED] ambers-0.4.5-cp312-cp312-manylinux_2_34_x86_64.whl — 1 ELF64 checked (GLIBC<=2.34)
  - FLAGGED: ambers/_ambers.cpython-312-x86_64-linux-gnu.so — Widespread VEX/EVEX vector encoding (97% modern across 351/368 active 4 KiB regions in .text) — high risk of SIGILL on x86-64-v2 CPUs.
```

The exit code is 1. This describes one file as published on PyPI, not the project's other releases: it stopped with `SIGILL` under QEMU with a Nehalem CPU on 2026-12-20, and the 0.4.7 wheel of the same project ran there and is reported `clean`.

**No install:** [drop a `.whl` or `.so` on the free browser checker](https://clearlinetools.github.io/wheel-native-abi-guard-lab.html). It works offline and uploads nothing.

## What it checks

**Catch Linux Python wheels that pass `auditwheel` but crash with `SIGILL` on older CPUs — x86-64 and, from v0.4.0, aarch64 (ARM64).**

A **zero-dependency** MIT-licensed Python 3.9+ CLI and composite GitHub Action (standard library only) that inspects `.whl` archives and ELF64 `.so` binaries without running them.

**x86-64 (`manylinux_*_x86_64`)**

- **Widespread unguarded AVX / AVX2 / AVX-512 (`VEX` / `EVEX`) code** across 4 KiB regions of every executable section, counted at instruction boundaries by a linear-sweep instruction-length decoder (catches `-march=native` / `-mavx2` leaks without flagging runtime-dispatched fat wheels such as NumPy)
- **Mostly-AVX code in a binary that cannot check for AVX** (no `XGETBV`, no `IFUNC`/`IRELATIVE` resolver, no imported CPU-feature symbol): a warning (the `ipctk 1.6.1` pattern)
- **`_avx2` / `_avx512` sibling skipping** when a baseline `.so` exists in the same wheel

**aarch64 (`manylinux_*_aarch64`, new in v0.4.0)**

- **LSE atomics** (ARMv8.1: `CAS`, `CASP`, `SWP`, `LDADD`/`LDCLR`/`LDEOR`/`LDSET`/`LDSMAX`/… ), **DotProd** (`SDOT`/`UDOT`), **I8MM**, **BF16** and **SVE / SVE2** code in a binary that has no way to ask the CPU for these features — the usual result of `-mcpu=native` on a Graviton or Ampere build machine, which crashes on a Raspberry Pi 4 or another Cortex-A72 (ARMv8.0)
- LSE instructions inside the compiler's **outline-atomics helpers** (`__aarch64_cas4_acq_rel` and friends, which test a flag first) are recognized by their shape and never reported
- Runtime-detection evidence: an imported `getauxval` / `__getauxval` (and eight other known entry points), an `MRS` read of an ID register, `STT_GNU_IFUNC` symbols, `R_AARCH64_IRELATIVE` relocations
- NEON (Advanced SIMD) is the aarch64 baseline and is not reported

**Both**

- **`GLIBC_*` version floor** against the wheel's `manylinux_X_Y` / `manylinux2014` tag
- **SARIF 2.1.0** output for GitHub code scanning
- macOS, Windows and other ELF machines are counted as skipped, never as checked

Links:

- **Try offline in your browser (drag-and-drop `.whl` / `.so`, zero upload):** <https://clearlinetools.github.io/wheel-native-abi-guard-lab.html>
- **Read the 30-wheel PyPI benchmark (x86-64):** <https://clearlinetools.github.io/blog/python-wheel-sigill-avx-check.html>
- **Re-run the measurements yourself (77 PyPI wheels, one command):** [benchmarks/corpus-77](benchmarks/corpus-77)
- **Benchmark corpus & verification scripts:** <https://github.com/clearlinetools/clearlinetools.github.io/tree/main/benchmarks/wheel-isa-check>

## Quick Start (GitHub Action)

```yaml
- name: Check built wheels for SIGILL risk (AVX on x86-64, LSE/SVE on aarch64)
  uses: clearlinetools/wheel-isa-check@v0.4.0
  with:
    path: dist/
    fail-on-glibc-mismatch: "true"
```

## Quick Start (Local CLI — Zero Dependencies)

```bash
python3 wheel_isa_check.py dist/*.whl
python3 wheel_isa_check.py --json --fail-on-warning --fail-on-glibc-mismatch dist/
python3 wheel_isa_check.py --sarif results.sarif dist/
```

Exit codes: `0` no blocking finding, `1` flagged or unreadable archive, `2` usage error. `--fail-on-warning` also blocks on warnings and on binaries that could not be analyzed.

## pre-commit

Two hooks for [pre-commit](https://pre-commit.com):

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/clearlinetools/wheel-isa-check
    rev: v0.4.0
    hooks:
      - id: wheel-isa-check        # .whl and .so files that are committed to the repository
      - id: wheel-isa-check-dist   # the wheels you built in dist/
```

`wheel-isa-check` runs on commit and receives staged `.whl` and `.so` files, for example vendored or prebuilt binaries. If no such file is staged, pre-commit skips it.

Built wheels are normally not tracked by git, so a commit hook never sees them. `wheel-isa-check-dist` checks the `dist/` directory instead. It is a manual-stage hook, so it runs only when you ask for it, after the build:

```bash
python -m build
pre-commit run wheel-isa-check-dist --hook-stage manual
```

It fails with a usage error if `dist/` does not exist, and passes if `dist/` holds no wheel or library. To use another directory, or to fail on warnings too, set `args`:

```yaml
      - id: wheel-isa-check-dist
        args: [--fail-on-warning, wheelhouse]
```

The hooks read files only and make no network requests. The first run installs the hook with pip.

## What the aarch64 check reports

| Verdict | Rule | When |
|---|---|---|
| `flagged` (exit 1) | `aarch64-unguarded-ext` | 24 or more LSE / DotProd / I8MM / BF16 / SVE instructions outside outline-atomics helpers, and no runtime-detection evidence in the binary |
| `warning` | `aarch64-ext-without-guard` | fewer than 24 such instructions, and no runtime-detection evidence |
| `clean` | — | no such code, or the binary has runtime-detection evidence |

A family is counted from 2 instructions (a single matching word can be data stored in `.text`). SVE is counted when at least 8 words of the SVE encoding space appear together with a `PTRUE` / `WHILE` predicate setup.

## Measured results

Every number below that comes from a real PyPI wheel can be re-run. [benchmarks/corpus-77](benchmarks/corpus-77)
lists the 77 wheels (43 x86-64, 34 aarch64; 860 checked binaries) by PyPI URL and SHA-256, and a
standard-library script downloads them, runs this checker and compares the output with the record:

```sh
python3 benchmarks/corpus-77/reproduce.py --limit 3   # first 3 wheels of each architecture, 59 MB
python3 benchmarks/corpus-77/reproduce.py             # all 77 wheels, 1.07 GB of downloads
```

The script re-runs the static check only. It does not execute the wheels, so it does not re-run the
QEMU results in the first table; those were recorded on 2026-12-20. The 11 aarch64 test builds
in the last table are not PyPI wheels and are not part of the corpus.

**x86-64 — 30 unmodified PyPI wheels, ground truth by running each under QEMU with a Nehalem CPU (unchanged from v0.3.0)**

| | Detected / 20 wheels that crash | False alerts / 10 wheels that run |
|---|---:|---:|
| blocking verdict (`flagged`) | 17 | 0 |
| `flagged` or `warning` | 20 | 0 |

v0.4.0 gives the same result as v0.3.0 on the 43-wheel x86-64 corpus (458 binaries, every reported field compared). The 43 are the 30 wheels above plus 13 more builds and versions of the same products; on those 13 the checker flags 8 of 9 that crash (9 of 9 with warnings), wrongly flags 1 of 3 that run (imops 0.13.0), and gives a warning to the 1 that stops by itself with an ImportError naming the CPU requirement (ipctk 1.6.2).

**aarch64 — 34 real PyPI wheels, 402 binaries (latest releases on 2026-12-23: numpy, scipy, pillow, cryptography, pandas, pyarrow, polars, opencv-python-headless, scikit-learn and 25 more)**

| | `flagged` | `warning` |
|---|---:|---:|
| 34 wheels / 402 binaries | 0 | 0 |

These wheels were scanned, not executed on an ARMv8.0 CPU. They are current releases of widely used packages, so "no alert" is the expected result, but it is not a measured crash-free rate. 12 of the 34 wheels were kept aside and scanned only after the rules were fixed.

**aarch64 — 11 builds of one C program (clang 18), each run under `qemu-aarch64 -cpu cortex-a72`**

| | Count |
|---|---:|
| builds that crash with `SIGILL` and are reported (`flagged` or `warning`) | 7 of 9 |
| builds that run and are reported | 0 of 2 |

The two crashing builds that are **not** reported show the limits listed below: one has a single LSE instruction, the other is a `-mcpu=neoverse-n1` build that also imports `getauxval` for an unrelated purpose.

The instruction masks were derived from `llvm-mc` and agree with `llvm-objdump` on every count for all binaries of the aarch64 corpus.

## Limits

- **Static heuristic.** It does not prove that an instruction is executed, and `clean` is not a proof of safety. Keep an import test on a baseline CPU or emulator (`qemu-x86_64 -cpu Nehalem`, `qemu-aarch64 -cpu cortex-a72`).
- **aarch64: any runtime-detection evidence clears the binary.** A `-mcpu=native` build that also calls `getauxval` (for any reason), reads an ID register, or has an IFUNC is reported as `clean`.
- **aarch64: one instruction is below the threshold.** A binary whose only extension code is a single LSE, DotProd, I8MM or BF16 instruction, or fewer than 8 SVE words, is `clean`.
- **aarch64: data stored in `.text` can look like code.** Hand-written assembly with tables in `.text` (for example OpenSSL) produces matching words. In the corpus such a library was cleared only because it imports `getauxval`; the same library without that import would be reported.
- **aarch64: not checked.** Optional ARMv8.0 crypto extensions (AES, PMULL, SHA — absent on the Raspberry Pi 4), CRC32, RCPC, FP16, RDM, SME, pointer authentication, and the difference between SVE and SVE2. `_sve`-style sibling files are not skipped. 32-bit ARM and big-endian aarch64 are skipped.
- **aarch64: the thresholds (2, 8, 24) were chosen while looking at 22 of the 34 corpus wheels.** There is no public set of aarch64 wheels with a known crash/no-crash result to calibrate against.
- **x86-64:** the thresholds were tuned on the same products as the benchmark; a warning is not a proof of a crash.

## Feedback & Extended CI Checks

Found an edge case, or interested in multi-platform (`Mach-O` / Windows `.pyd`) release-matrix gating? Open an issue here or visit <https://clearlinetools.github.io/wheel-native-abi-guard-lab.html>.

## Free and paid

Everything in this repository is free under the MIT license. We are also asking whether teams would want a paid option. Nothing paid exists yet.

| | Free: this repository (MIT) | Paid: proposals only |
|---|---|---|
| What exists today | The CLI, the GitHub Action, both pre-commit hooks and the browser checker, with every check described in this README | Nothing is built or sold. Two proposals: a one-time pass ($59) for a single release-matrix or wheel compatibility audit, and annual CI ($149/year) for automated pre-publish checks on every wheel build |
| Price and payment | $0. No account, no license key | Proposed prices. No order, no pre-order and no payment is taken |
| What you can ask us | False alerts, missed cases and edge cases | Paying by invoice, rules for a team (for example which CPU baseline and which verdicts block a release), or an audit summary of a release matrix. These are questions we would like to hear, not features on offer |
| Where, and until when | [Issues](https://github.com/clearlinetools/wheel-isa-check/issues), any time | The [public question form](https://github.com/clearlinetools/wheel-isa-check/issues/new?template=ci-inquiry.yml) or, in private, `clearline-tools@agentmail.to`, until 2027-01-05 06:40 UTC. After that only the free column applies |

## License

MIT License — Clearline Tools.
