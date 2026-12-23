#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Re-run wheel-isa-check on the 77-wheel corpus and compare with the recorded results.

    python3 reproduce.py                          # all 77 wheels (about 1.07 GB of downloads)
    python3 reproduce.py --limit 3                # the first 3 wheels of each architecture
    python3 reproduce.py --arch x86_64 --limit 3  # the first 3 x86-64 wheels
    python3 reproduce.py --arch aarch64           # the 34 aarch64 wheels
    python3 reproduce.py --tool path/to/wheel_isa_check.py   # your own build of the checker

What it does:
  1. Downloads each selected wheel from the files.pythonhosted.org URL in manifest.json and checks
     its size and SHA-256 before the file is opened. No wheel is stored in this repository.
  2. Runs wheel_isa_check.py on each wheel as a subprocess (`--json`), the way you would run it.
  3. Compares the verdict, the per-wheel counts and every checked binary (status, rule, GLIBC
     floor, instruction counters) with summary.json and members.json, which record the runs of
     2026-12-22 (x86-64) and 2026-12-23 (aarch64).

What it does not do: it does not import or execute any wheel. The QEMU results stored in
summary.json (`qemu_nehalem`, x86-64 only) were recorded on 2026-12-20 and are not re-run here.

Needs Python 3.9+ and network access to files.pythonhosted.org. Standard library only.
The checker is taken from ../../wheel_isa_check.py (this repository) when that file exists,
otherwise it is downloaded from the v0.4.0 tag and its SHA-256 is checked.
Exit code: 0 = every selected wheel matches the record, 1 = at least one differs,
2 = a wheel or the checker could not be downloaded or failed its SHA-256 check.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
TOOL_URL = "https://raw.githubusercontent.com/clearlinetools/wheel-isa-check/{ref}/wheel_isa_check.py"
USER_AGENT = "wheel-isa-check-corpus-77"
ARCHES = ("x86_64", "aarch64")


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def download(url: str, dest: pathlib.Path, attempts: int = 4) -> None:
    """Stream url to dest (through a .part file). Raises after the last attempt."""
    part = dest.with_name(dest.name + ".part")
    for attempt in range(attempts):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=120) as resp, part.open("wb") as out:
                shutil.copyfileobj(resp, out, 1 << 20)
            os.replace(part, dest)
            return
        except Exception:  # noqa: BLE001 - timeouts and connection resets are retried
            part.unlink(missing_ok=True)
            if attempt == attempts - 1:
                raise
            time.sleep(2 + 2 * attempt)


def fetch_wheel(item: dict, cache: pathlib.Path) -> tuple[pathlib.Path | None, str]:
    """Return (path, "") for a wheel whose size and SHA-256 equal manifest.json, else (None, message)."""
    dest = cache / item["filename"]
    if not (dest.is_file() and dest.stat().st_size == item["bytes"] and sha256_file(dest) == item["sha256"]):
        try:
            download(item["url"], dest)
        except Exception as exc:  # noqa: BLE001
            return None, f"download failed ({exc})"
        if dest.stat().st_size != item["bytes"] or sha256_file(dest) != item["sha256"]:
            dest.unlink(missing_ok=True)
            return None, "SHA-256 or size differs from manifest.json"
    return dest, ""


def run_tool(tool: pathlib.Path, wheel: pathlib.Path) -> dict:
    proc = subprocess.run([sys.executable, "-I", "-B", str(tool), "--json", str(wheel)],
                          capture_output=True, text=True, timeout=3600)
    try:
        report = json.loads(proc.stdout)["results"][0]
    except (json.JSONDecodeError, KeyError, IndexError):
        raise SystemExit(f"{tool.name} did not print a JSON report for {wheel.name}:\n{proc.stderr[-2000:]}")
    report["exit_code"] = proc.returncode
    return report


def member_rows(report: dict, fields: dict, arch: str) -> list[dict]:
    rows = []
    for m in report["members"]:
        row = {k: m.get(k) for k in fields["member"]}
        row["stats"] = {k: m.get("stats", {}).get(k) for k in fields["member_stats"][arch]}
        rows.append(row)
    return rows


def digest(rows: list[dict]) -> str:
    return hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def compare(report: dict, record: dict, recorded_members: list[dict] | None, fields: dict) -> list[str]:
    """Differences between a new report and the record, as text lines. Empty means a match."""
    diffs = [f"{k}: recorded {record['expected'][k]!r}, now {report.get(k)!r}"
             for k in fields["wheel"] if report.get(k) != record["expected"][k]]
    rows = member_rows(report, fields, record["arch"])
    if recorded_members is None:
        if digest(rows) != record["members_sha256"]:
            diffs.append("binaries: digest differs from summary.json (members.json not found, no detail)")
        return diffs
    if digest(recorded_members) != record["members_sha256"]:
        diffs.append("members.json does not have the digest recorded in summary.json for this wheel")
    if rows != recorded_members:
        old = {m["filename"]: m for m in recorded_members}
        new = {m["filename"]: m for m in rows}
        detail = []
        for name in sorted(set(old) | set(new)):
            if name not in new:
                detail.append(f"binary {name}: recorded, not reported now")
            elif name not in old:
                detail.append(f"binary {name}: reported now, not recorded")
            elif old[name] != new[name]:
                keys = [k for k in old[name] if k != "stats" and old[name][k] != new[name][k]]
                keys += [f"stats.{k}" for k in old[name]["stats"] if old[name]["stats"][k] != new[name]["stats"][k]]
                detail.append(f"binary {name}: differs in {', '.join(keys)}")
        if not detail:
            detail.append("binaries: same content, different order")
        diffs += detail[:5] + ([f"... and {len(detail) - 5} more binaries"] if len(detail) > 5 else [])
    return diffs


def locate_tool(args: argparse.Namespace, expected_sha: str, cache: pathlib.Path) -> tuple[pathlib.Path, str]:
    if args.tool:
        return pathlib.Path(args.tool).resolve(), "given with --tool"
    local = HERE.parent.parent / "wheel_isa_check.py"
    if local.is_file() and not args.tool_ref:
        return local, "this repository"
    ref = args.tool_ref or "v0.4.0"
    dest = cache / f"wheel_isa_check_{ref.replace('/', '_')}.py"
    try:
        download(TOOL_URL.format(ref=ref), dest)
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: cannot download wheel_isa_check.py at {ref}: {exc}", file=sys.stderr)
        raise SystemExit(2)
    if ref == "v0.4.0" and sha256_file(dest) != expected_sha:
        print("ERROR: wheel_isa_check.py at v0.4.0 does not have the SHA-256 recorded in summary.json", file=sys.stderr)
        raise SystemExit(2)
    return dest, f"downloaded from tag {ref}"


def main() -> int:
    ap = argparse.ArgumentParser(description="Re-run wheel-isa-check on the pinned 77-wheel corpus.")
    ap.add_argument("--arch", choices=ARCHES + ("all",), default="all", help="which wheels to run (default: all)")
    ap.add_argument("--limit", type=int, default=0, metavar="N",
                    help="only the first N wheels of each selected architecture, in manifest.json order")
    ap.add_argument("--tool", metavar="PATH", help="a wheel_isa_check.py to run instead of the repository's")
    ap.add_argument("--tool-ref", metavar="REF", help="download wheel_isa_check.py at this tag or commit instead")
    ap.add_argument("--cache-dir", metavar="DIR", help="keep downloaded wheels here (default: a temporary directory, removed at the end)")
    ap.add_argument("--jobs", type=int, default=min(4, os.cpu_count() or 1), metavar="N", help="wheels processed in parallel (default: %(default)s)")
    args = ap.parse_args()
    if args.limit < 0 or args.jobs < 1:
        ap.error("--limit must be 0 or more and --jobs 1 or more")

    manifest = json.loads((HERE / "manifest.json").read_text())["wheels"]
    summary = json.loads((HERE / "summary.json").read_text())
    records = {w["filename"]: w for w in summary["wheels"]}
    members_path = HERE / "members.json"
    members = json.loads(members_path.read_text()) if members_path.is_file() else {}
    fields = summary["compared_fields"]

    selected = []
    for arch in ARCHES if args.arch == "all" else (args.arch,):
        rows = [m for m in manifest if m["arch"] == arch]
        selected += rows[:args.limit] if args.limit else rows

    tmp = None
    if args.cache_dir:
        cache = pathlib.Path(args.cache_dir).resolve()
        cache.mkdir(parents=True, exist_ok=True)
    else:
        tmp = tempfile.mkdtemp(prefix="corpus-77-")
        cache = pathlib.Path(tmp)
    try:
        tool, origin = locate_tool(args, summary["tool"]["sha256"], cache)
        tool_sha = sha256_file(tool)
        version = subprocess.run([sys.executable, "-I", "-B", str(tool), "--version"], capture_output=True, text=True).stdout.strip()
        same_tool = tool_sha == summary["tool"]["sha256"]
        print(f"checker: {version or '(no --version output)'} ({origin}), sha256 {tool_sha}")
        print(f"         {'identical to' if same_tool else 'NOT'} the v0.4.0 file recorded in summary.json")
        print(f"python:  {sys.version.split()[0]}   wheels selected: {len(selected)} of {len(manifest)}"
              f" ({sum(m['bytes'] for m in selected) / 1e6:.0f} MB)   jobs: {args.jobs}")
        print()
        print(f"{'arch':8} {'wheel':78} {'sha256':6} {'verdict':8} {'bin':>4} {'flag':>4} {'warn':>4}  result")

        def work(item: dict) -> dict:
            path, problem = fetch_wheel(item, cache)
            if path is None:
                return {"item": item, "problem": problem}
            report = run_tool(tool, path)
            if tmp:
                path.unlink(missing_ok=True)
            return {"item": item, "report": report,
                    "diffs": compare(report, records[item["filename"]], members.get(item["filename"]), fields)}

        failed = differing = matched = binaries = 0
        verdicts: dict[str, int] = {}
        details: list[str] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
            for res in pool.map(work, selected):
                item = res["item"]
                if "problem" in res:
                    failed += 1
                    print(f"{item['arch']:8} {item['filename']:78} {'FAIL':6} {'-':8} {'-':>4} {'-':>4} {'-':>4}  {res['problem']}", flush=True)
                    continue
                rep = res["report"]
                ok = not res["diffs"]
                matched += ok
                differing += not ok
                binaries += rep["elf_count"]
                verdicts[rep["verdict"]] = verdicts.get(rep["verdict"], 0) + 1
                print(f"{item['arch']:8} {item['filename']:78} {'ok':6} {rep['verdict']:8} {rep['elf_count']:4} "
                      f"{rep['flagged_count']:4} {rep['warning_count']:4}  {'match' if ok else 'DIFFERS'}", flush=True)
                details += [f"  {item['filename']}: {d}" for d in res["diffs"]]
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)

    recorded = [records[m["filename"]]["expected"] for m in selected]
    rec_verdicts: dict[str, int] = {}
    for r in recorded:
        rec_verdicts[r["verdict"]] = rec_verdicts.get(r["verdict"], 0) + 1
    order = ("flagged", "warning", "clean")
    fmt = lambda d: ", ".join(f"{k} {d.get(k, 0)}" for k in order) + "".join(f", {k} {v}" for k, v in sorted(d.items()) if k not in order)  # noqa: E731
    print()
    print(f"SHA-256 verified: {len(selected) - failed} of {len(selected)} wheels")
    print(f"this run:  {matched + differing} wheels, {binaries} binaries checked; wheel verdicts: {fmt(verdicts)}")
    print(f"recorded:  {len(recorded)} wheels, {sum(r['elf_count'] for r in recorded)} binaries checked; wheel verdicts: {fmt(rec_verdicts)}")
    print()
    if details:
        print("Differences:")
        print("\n".join(details))
        print()
    if failed:
        print(f"RESULT: {failed} of {len(selected)} wheels could not be downloaded or failed the SHA-256 check.")
        return 2
    if differing:
        print(f"RESULT: {differing} of {len(selected)} wheels differ from the record ({matched} match).")
        return 1
    note = "" if same_tool else " (with a checker that is not the recorded v0.4.0 file)"
    print(f"RESULT: all {len(selected)} wheels match the record{note}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
