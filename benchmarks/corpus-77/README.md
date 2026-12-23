# corpus-77: wheel-isa-check on 77 PyPI wheels, reproducible

This folder lets you re-run every measurement on real PyPI wheels that the
[wheel-isa-check README](../../README.md) quotes for v0.4.0: 43 `x86_64` wheels and 34 `aarch64`
wheels, 77 files and 860 checked binaries in total.

It contains no wheel and no binary. It lists where the wheels are (PyPI URL, size, SHA-256) and
downloads them from `files.pythonhosted.org` when you run it.

## Reproduce it

You need Python 3.9 or later and network access to `files.pythonhosted.org`. Nothing to install,
no account, no token.

```sh
git clone https://github.com/clearlinetools/wheel-isa-check
cd wheel-isa-check
python3 benchmarks/corpus-77/reproduce.py --limit 3     # first 3 wheels of each architecture, 59 MB
python3 benchmarks/corpus-77/reproduce.py               # all 77 wheels, 1.07 GB of downloads
```

The full run took 42 to 46 seconds on a 4-CPU cloud machine on 2026-12-23; most of that depends
on your connection. The `--limit 3` runs took a few seconds.

Other ways to run it:

```sh
python3 benchmarks/corpus-77/reproduce.py --arch x86_64 --limit 3    # first 3 x86-64 wheels, 4 MB
python3 benchmarks/corpus-77/reproduce.py --arch aarch64             # the 34 aarch64 wheels, 277 MB
python3 benchmarks/corpus-77/reproduce.py --cache-dir ~/corpus-77    # keep the wheels between runs
python3 benchmarks/corpus-77/reproduce.py --tool path/to/wheel_isa_check.py   # your own build
```

The script does three things:

1. Downloads each selected wheel and checks its size and SHA-256 against `manifest.json` before
   the file is opened. Without `--cache-dir` each wheel is deleted as soon as it has been scanned.
2. Runs `wheel_isa_check.py --json` on each wheel as a subprocess.
3. Compares the verdict, the per-wheel counts and every checked binary (status, rule, GLIBC floor,
   instruction counters) with `summary.json` and `members.json`.

It exits 0 when every selected wheel matches the record, 1 when at least one differs, and 2 when
a wheel cannot be downloaded or fails its SHA-256 check.

It does **not** import or execute any wheel. See "What this does and does not show" below.

Output of `--arch x86_64 --limit 3` on 2026-12-23:

```text
checker: wheel_isa_check.py 0.4.0 (this repository), sha256 37860e816ac1ffcd0e5bc863fe270a90c94d8e5b6d7a4202b63c0a9a61b97fa9
         identical to the v0.4.0 file recorded in summary.json
python:  3.13.18   wheels selected: 3 of 77 (4 MB)   jobs: 4

arch     wheel                                                                          sha256 verdict   bin flag warn  result
x86_64   ambers-0.4.5-cp312-cp312-manylinux_2_34_x86_64.whl                             ok     flagged     1    1    0  match
x86_64   ambers-0.4.6-cp312-cp312-manylinux_2_34_x86_64.whl                             ok     flagged     1    1    0  match
x86_64   ambers-0.4.6-cp313-cp313-manylinux_2_34_x86_64.whl                             ok     flagged     1    1    0  match

SHA-256 verified: 3 of 3 wheels
this run:  3 wheels, 3 binaries checked; wheel verdicts: flagged 3, warning 0, clean 0
recorded:  3 wheels, 3 binaries checked; wheel verdicts: flagged 3, warning 0, clean 0

RESULT: all 3 wheels match the record.
```

## What was measured

| | Wheels | Binaries checked | Wheels `flagged` | Wheels `warning` | Wheels `clean` |
| --- | ---: | ---: | ---: | ---: | ---: |
| x86-64, main set (`inputs`) | 30 | 333 | 17 | 3 | 10 |
| x86-64, more builds of the same products (`additional`) | 13 | 125 | 9 | 2 | 2 |
| aarch64, seen while the rules were written (`design`, `suspect`) | 22 | 306 | 0 | 0 | 22 |
| aarch64, first scanned after the rules were frozen (`holdout`) | 12 | 96 | 0 | 0 | 12 |
| **Total** | **77** | **860** | **26** | **5** | **46** |

A wheel is `flagged` when at least one of its binaries is, `warning` when none is flagged and at
least one has a warning. Of the 860 binaries, 145 are flagged, 5 have a warning and 710 are clean.
The x86-64 wheels hold 462 x86-64 ELF files; 4 are `_avx2`-style siblings of a baseline file and
are skipped by name, which leaves 458. [wheels.md](wheels.md) has one row per wheel.

### x86-64: verdict against what happened under QEMU

Each x86-64 wheel was exercised with one fixed probe on 2026-12-20, under QEMU user mode with a
Nehalem CPU model (no AVX): the 30 main wheels twice with the same call, the 13 additional ones
once. For some products the probe loads the native module directly instead of going through the
package's Python entry point. The result is stored in `summary.json` as `qemu_nehalem`.

| Set | QEMU Nehalem result | Wheels | `flagged` | `warning` | `clean` |
| --- | --- | ---: | ---: | ---: | ---: |
| main (30) | `SIGILL` | 20 | 17 | 3 | 0 |
| main (30) | ran normally | 10 | 0 | 0 | 10 |
| additional (13) | `SIGILL` | 9 | 8 | 1 | 0 |
| additional (13) | ran normally | 3 | 1 | 0 | 2 |
| additional (13) | stopped with an ImportError that names the CPU requirement | 1 | 0 | 1 | 0 |

- The 4 crashing wheels with only a `warning` are the four builds of ipctk 1.6.1. Only `flagged`
  changes the exit code unless you pass `--fail-on-warning`.
- The one false `flagged` is imops 0.13.0: it ships `_v3`-named optimized files next to baseline
  ones, and the checker does not know that naming.
- ipctk 1.6.2 stops safely with an ImportError and still gets a `warning`.

### aarch64: static scan only

All 34 wheels and all 402 binaries are `clean`. These wheels were scanned, not run on an ARMv8.0
CPU. 26 are widely used packages, for which "no alert" is the expected result; 8 were picked
because the same or a closely related product crashed or was a borderline case in the x86-64 set.
Each is the newest release that shipped a manylinux aarch64 wheel for cp312 or abi3 on
2026-12-23. The result is a count of alerts on this set, not a measured crash-free rate, and the
set has no wheel that is known to crash.

## What this does and does not show

- **`reproduce.py` shows that the checker gives the recorded output on the recorded bytes.** It
  does not show that the output is right. The only independent ground truth is the QEMU result for
  the 43 x86-64 wheels, and that was recorded on 2026-12-20 and is not re-run here.
- **77 wheels and 860 binaries is the size of the re-runnable set, not an accuracy score.** The
  score that has ground truth behind it is the main x86-64 set: 17 of 20 crashing wheels flagged
  (20 of 20 with warnings), 0 of 10 working wheels reported.
- **The x86-64 rules were tuned on these products.** The `flagged` thresholds were chosen with the
  30 main wheels in view. Two rules (imported CPU-feature symbols as evidence of a runtime check,
  and the `avx-without-os-guard` warning) were added after looking at the wheels they change.
- **The 13 additional wheels are other versions and Python builds of products in the main set.**
  They are not an independent sample. The 20 crashing wheels of the main set are likewise several
  builds of a smaller number of products (the 30 wheels come from 18 projects).
- **The aarch64 thresholds were chosen while looking at 22 of the 34 wheels.** The other 12 were
  scanned after the rules were frozen. There is no public set of aarch64 wheels with a known
  crash/no-crash result. The detection side was measured on 11 builds of one C program under
  `qemu-aarch64 -cpu cortex-a72` (7 of 9 crashing builds reported, 0 of 2 working ones); those
  builds are not PyPI wheels and are not part of this corpus.
- **One real aarch64 crash report is missed.** The numpy 1.19.5 aarch64 wheel, which has a public
  `SIGILL` report, is `clean` for v0.4.0 (it holds none of the instructions the checker looks
  for). It is not in this corpus.
- **QEMU with a CPU model is not a physical CPU.** The x86-64 ground truth is "the probe ended
  with an illegal-instruction signal under that model", for one fixed probe per wheel.
- **The x86-64 results were first recorded with v0.3.0** (2026-12-22). v0.4.0 was compared with
  that record on every stored field and gave the same values; the record here is that one, and
  `reproduce.py` runs v0.4.0 against it.
- **Each row describes one file as published on PyPI**, not the project's other releases. We did
  not contact the projects.
- **PyPI files can be yanked or removed.** A wheel that is gone makes the script exit with 2.
- **The corpus is not a random sample of PyPI.** The 20 crashing x86-64 wheels come from projects
  with public `SIGILL` reports, and the 10 working ones were added as controls. The aarch64 wheels
  are 26 widely used packages plus 8 chosen because of the x86-64 results.

## Files

| File | Contents |
| --- | --- |
| `reproduce.py` | The script above. Python standard library only. MIT. |
| `manifest.json` | 77 entries: `arch`, `package`, `version`, `filename`, `url`, `sha256`, `bytes`, `group`. |
| `summary.json` | Checker tag and SHA-256, totals, per-group counts, the QEMU table, and for each wheel the expected verdict and counts plus a SHA-256 over its rows in `members.json`. |
| `members.json` | One row for each of the 860 binaries: file name, status, rule, GLIBC floor, IFUNC/IRELATIVE counts, CPU-feature imports, scanned sections and the instruction counters. |
| `wheels.md` | The per-wheel table, generated from the two files above. |

Groups: `inputs` and `additional` are the two x86-64 sets above. For aarch64, `design` (14) and
`suspect` (8, picked because the same or a closely related product crashed or was borderline in
the x86-64 set) were scanned while the rules were written, and `holdout` (12) only after they were frozen.

The scripts and data files in this folder are under the repository's [MIT license](../../LICENSE).
The wheels they point to belong to their projects and stay under those projects' licenses.

This benchmark and the tool were built with AI assistance. We maintain wheel-isa-check.
