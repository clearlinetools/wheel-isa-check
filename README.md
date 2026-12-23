# wheel-isa-check

**Find Linux x86-64 Python wheels that pass `auditwheel` and then crash with `SIGILL` (Illegal instruction) on CPUs without AVX.**

A wheel built with `-march=native`, or with AVX2 turned on for the whole build, still gets an ordinary `manylinux` tag. It installs cleanly and dies on import on an older CPU. `wheel-isa-check` reads the `.so` files inside the wheel and reports the ones where AVX, AVX2 or AVX-512 code is everywhere and nothing checks the CPU first.

One Python file, standard library only, MIT license. Runs locally or as a GitHub Action. Current release: **v0.3.0**.

- No install: [try the free browser checker](https://clearlinetools.github.io/wheel-native-abi-guard-lab.html). Drop a `.whl` or `.so`; the file stays in your browser tab and the page works offline.
- Background: [why auditwheel passes wheels that crash with SIGILL](https://clearlinetools.github.io/blog/python-wheel-sigill-avx-check.html)

## Quick start

### One command

Needs Python 3.9 or later. No packages to install.

```bash
curl -sSO https://raw.githubusercontent.com/clearlinetools/wheel-isa-check/v0.3.0/wheel_isa_check.py
python3 wheel_isa_check.py dist/
```

### Try it on three wheels from PyPI

```bash
pip download --no-deps --only-binary :all: --python-version 312 --implementation cp --abi cp312 \
  --platform manylinux_2_34_x86_64 --platform manylinux_2_28_x86_64 --platform manylinux2014_x86_64 \
  ambers==0.4.5 ipctk==1.6.1 pybase64==1.5.3 -d wheels
python3 wheel_isa_check.py wheels/
```

Output:

```text
[FLAGGED] ambers-0.4.5-cp312-cp312-manylinux_2_34_x86_64.whl — 1 ELF64 checked (GLIBC<=2.34)
  - FLAGGED: ambers/_ambers.cpython-312-x86_64-linux-gnu.so — Widespread VEX/EVEX vector encoding (97% modern across 351/368 active 4 KiB regions in .text) — high risk of SIGILL on x86-64-v2 CPUs.
[WARNING] ipctk-1.6.1-cp312-cp312-manylinux_2_27_x86_64.manylinux_2_28_x86_64.whl — 1 ELF64 checked (GLIBC<=2.14)
  - WARNING: ipctk.cpython-312-x86_64-linux-gnu.so — VEX/EVEX is 78% of the vector code (122980 instructions) and nothing in this binary can check that AVX is usable (CPUID=20, XGETBV=0, IFUNC=0, IRELATIVE=0, CPU-feature imports=0) — unless the importer checks the CPU first, it crashes with SIGILL on CPUs without AVX.
[CLEAN] pybase64-1.5.3-cp312-cp312-manylinux1_x86_64.manylinux2014_x86_64.manylinux_2_17_x86_64.manylinux_2_5_x86_64.whl — 1 ELF64 checked (GLIBC<=2.2.5)
```

The exit code is 1 because one wheel is flagged. In our benchmark the first two wheels crashed with `SIGILL` under QEMU with a Nehalem CPU model, and the third imported normally.

### GitHub Action

```yaml
name: Check wheels
on: [pull_request]
permissions:
  contents: read
jobs:
  wheel-isa-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      # Build your wheels into dist/ here.
      - uses: clearlinetools/wheel-isa-check@v0.3.0
        with:
          path: dist
          fail-on-warning: "true"
          fail-on-glibc-mismatch: "true"
```

| Input | Default | Meaning |
|---|---|---|
| `path` | `dist` | A `.whl` file, a `.so` file, or a directory |
| `fail-on-warning` | `false` | Also fail on warnings and on binaries that could not be analysed |
| `fail-on-glibc-mismatch` | `false` | Also fail when `GLIBC_*` symbol versions exceed the wheel's `manylinux` tag |
| `sarif-file` | empty | Optional path for a SARIF 2.1.0 file |

The action installs Python 3.12 and runs the same file. To pin the action, replace `v0.3.0` with the full commit SHA of that tag.

## Show results in GitHub code scanning

```yaml
name: Check wheels
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  wheel-isa-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      # Build your wheels into dist/ here.
      - uses: clearlinetools/wheel-isa-check@v0.3.0
        with:
          path: dist
          fail-on-warning: "true"
          sarif-file: wheel-isa.sarif
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: wheel-isa.sarif
          category: wheel-isa-check
```

`if: always()` lets the upload run after the check step fails. The upload step needs the `security-events: write` permission. Code scanning is not available on every repository plan, and pull requests from forks get a read-only token. Results point at the wheel file, because a binary has no source line to mark.

From the command line:

```bash
python3 wheel_isa_check.py dist/ --sarif wheel-isa.sarif --fail-on-warning
python3 wheel_isa_check.py dist/ --json
```

| SARIF rule | Level | Verdict |
|---|---|---|
| `widespread-avx` | error | flagged |
| `avx-without-os-guard` | warning | warning |
| `localized-avx` | warning | warning |
| `glibc-floor` | warning | reported separately |
| `unreadable-binary` | error for an archive, warning for one binary inside it | unreadable |

## Verdicts and exit codes

| Verdict | Meaning | Default exit code | With `--fail-on-warning` |
|---|---|---:|---:|
| `flagged` | AVX-family code dominates the binary | 1 | 1 |
| `warning` | AVX-family code is present and no usable CPU check was found | 0 | 1 |
| `clean` | Neither rule matched | 0 | 0 |
| unreadable archive | The wheel could not be read | 1 | 1 |

`--fail-on-glibc-mismatch` adds exit code 1 when the highest `GLIBC_*` version needed is above the wheel's `manylinux_X_Y` tag. Exit code 2 is a usage error.

A file such as `module_avx2.so` or `module_avx512.so` is skipped when a baseline `module.so` sits in the same wheel. Mach-O, PE and non-x86-64 ELF files are counted as skipped, never as checked.

## What changed in v0.3.0

### An instruction-length decoder

v0.2.0 searched the code section for byte patterns. A `C5` or `62` byte inside an address or a constant looked like an AVX instruction. v0.3.0 walks every executable section one instruction at a time and counts VEX (`C4`, `C5`) and EVEX (`62`) prefixes only where an instruction starts. The same decoder runs in the browser checker.

The decoder was compared with GNU objdump on 462 binaries. The count of VEX and EVEX vector instructions differs by 0.023% in total, and the count of `xgetbv` is identical in 462 of 462.

### False warnings on safe wheels: 5 of 10 down to 0 of 10

The 19 binaries that v0.2.0 warned about in five safe wheels (numpy, opencv-python-headless, pyarrow, rapidfuzz, scipy) contain no AVX-512 instructions at all once they are decoded properly.

The fix came in two steps, and only the first was decided in advance:

1. The decoder took false warnings from 5 of 10 to 3 of 10.
2. A list of imported CPU-feature symbols took them from 3 of 10 to 0 of 10. We added it after looking at the three remaining wheels. `libgfortran` gets its CPU check from libgcc's `__cpu_model`, and FFmpeg's libraries get theirs from `av_get_cpu_flags`.

### `--fail-on-warning` now catches the ipctk 1.6.1 pattern

A new rule, `avx-without-os-guard`, warns when at least 75% of the vector code (and at least 32 instructions) is VEX or EVEX and the binary has no `XGETBV`, no IFUNC symbol, no `R_X86_64_IRELATIVE` relocation and no imported CPU-feature symbol. `CPUID` alone does not count, because it cannot tell whether the operating system has enabled AVX.

## Accuracy on 43 real PyPI wheels

Ground truth is an import test under QEMU with a Nehalem CPU model (no AVX). The wheels are unmodified downloads from PyPI, and all 43 SHA-256 hashes match the lists in the [benchmark folder](https://github.com/clearlinetools/clearlinetools.github.io/tree/main/benchmarks/wheel-isa-check) (`inputs.tsv` and `additional.tsv`).

**Main set: 30 wheels (20 crash with SIGILL, 10 are safe)**

| Version | `flagged` (default exit 1) | `flagged` or `warning` (`--fail-on-warning`) |
|---|---|---|
| v0.2.0 | 17 of 20 found, 0 of 10 false | 17 of 20 found, 5 of 10 false |
| v0.3.0 | 17 of 20 found, 0 of 10 false | 20 of 20 found, 0 of 10 false |

**Additional set: 13 wheels (9 crash, 3 are safe, 1 stops with a clear error and is not scored)**

| Version | `flagged` (default exit 1) | `flagged` or `warning` (`--fail-on-warning`) |
|---|---|---|
| v0.2.0 | 8 of 9 found, 1 of 3 false | 8 of 9 found, 1 of 3 false |
| v0.3.0 | 8 of 9 found, 1 of 3 false | 9 of 9 found, 1 of 3 false |

Python and JavaScript implementations agree on all 43 wheels: 458 binaries, 5,683 compared fields, no difference. Tests: 34 Python unit tests and 16 tests for the browser engine pass.

### Which rules were decided before seeing the results

Please read the table above with this one.

| Rule or evidence | Decided | Effect on these 43 wheels |
|---|---|---|
| Instruction-length decoder | In advance. It has no tunable number | False warnings 5 of 10 to 3 of 10 |
| `widespread-avx`: 80% of vector code, two thirds of active 4 KiB regions, 24 instructions | Unchanged since v0.1.0, but those values were first chosen while looking at the same 30 wheels | 17 of 20 found, 0 of 10 false |
| `R_X86_64_IRELATIVE` as dispatch evidence | In advance | None. No binary in the set has one |
| Imported CPU-feature symbols as dispatch evidence | **After the fact**, from the three remaining false warnings | False warnings 3 of 10 to 0 of 10 |
| `avx-without-os-guard`: 75%, 32 instructions | **After the fact**, designed around ipctk 1.6.1 | 3 more of 20 found, as warnings |

The 43 wheels come from 21 projects and include several versions of the same project. They are not an independent sample, and we have not measured accuracy on other projects.

## How this differs from other tools

From the earlier [30-wheel benchmark](https://github.com/clearlinetools/clearlinetools.github.io/tree/main/benchmarks/wheel-isa-check), on the same main set:

| Method | Found, out of 20 | False alerts, out of 10 |
|---|---:|---:|
| `auditwheel 6.8.2` (ISA warnings) | 0 | 0 |
| `elfx86exts` (flag any AVX) | 20 | 10 |
| 26-line `objdump` script, 75% rule | 20 | 2 |
| 26-line `objdump` script, 90% rule chosen after the fact | 17 | 0 |

`auditwheel` checks library dependencies and glibc symbol versions, which is a different job. A short `objdump` script gets close. What this tool adds is the check for a usable CPU test (`XGETBV` and the rest), and the same check could be added to such a script.

## Limits

- This is a static estimate. It does not prove that an instruction is ever executed, and `clean` does not prove that a wheel is safe. Keep an import test under an emulated baseline CPU, for example QEMU with `-cpu Nehalem`, for releases that matter.
- Linux x86-64 ELF64 only. Other platforms and architectures are skipped.
- The thresholds were chosen on the 21 projects in the benchmark. One safe wheel is close to the line: stringzilla 5.3.2 is two 4 KiB regions short of being flagged.
- Known false flag: imops 0.13.0. Its `*_v3` files have a baseline twin in the same wheel, but the sibling rule only knows names with `avx`, `avx2`, `avx512` and `sse`.
- The `avx-without-os-guard` warning also appears on ipctk 1.6.2, which is safe. That release checks the CPU in a separate small module before loading the main one, and a per-file check cannot see that. Dropping one project at a time from the benchmark could not confirm the 75% threshold.
- The imported-symbol list has seven names. Only two of them occur in the benchmark wheels. A library that gets its CPU check through a name that is not on the list can receive a false `localized-avx` warning.
- An ELF file with no section headers cannot be checked for IFUNC, IRELATIVE, GLIBC versions or imported symbols. The reason text says so.
- No binary in the benchmark contains an IFUNC symbol or an IRELATIVE relocation, so that evidence is covered by unit tests only.

## Browser checker

The [free browser checker](https://clearlinetools.github.io/wheel-native-abi-guard-lab.html) runs the same decoder and rules on a `.whl` or `.so` you drop into the page. Nothing is uploaded and it keeps working with the network off. Use it for a one-off look at a wheel; use the CLI or the action in a release pipeline.

## Tests

```bash
python3 -m unittest test_wheel_isa_check.py
```

## Feedback

Found a false alert or a wheel that crashes and is not reported? [Open an issue](https://github.com/clearlinetools/wheel-isa-check/issues) with the wheel's name, version and file name on PyPI.

## License

MIT License. Clearline Tools.

## pre-commit

Two hooks for [pre-commit](https://pre-commit.com):

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/clearlinetools/wheel-isa-check
    rev: v0.3.1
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
