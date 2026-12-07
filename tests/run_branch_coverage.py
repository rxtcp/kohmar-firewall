"""Run CTest and enforce a branch-coverage threshold using Clang's source mapping."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def check_coverage_diagnostics(diagnostics, known_placeholders=None):
    warnings = []
    hashes = []
    diagnostics = re.sub(r"\x1b\[[0-9;]*m", "", diagnostics)
    for line in diagnostics.splitlines(keepends=True):
        summary = re.fullmatch(r"warning: (\d+) functions? (?:have|has) mismatched data\n?", line)
        if summary:
            warnings.append(int(summary[1]))
        elif line.startswith("hash-mismatch:"):
            match = re.search(r" with hash = (0x[0-9a-fA-F]+)\s*$", line)
            hashes.append(int(match[1], 16) if match else None)
        else:
            sys.stderr.write(line)

    count = sum(warnings)
    # LLVM emits a dummy zero-hash mapping for an unused inline definition.
    # Another test binary can contain the instrumented definition under the same name.
    if known_placeholders is None:
        valid = count == len(hashes) and all(value == 0 for value in hashes)
    else:
        valid = count == known_placeholders and not hashes
    if not valid:
        raise SystemExit(f"Cannot verify the coverage mappings:\n{diagnostics}")
    return count


def run_coverage(command, options, *, output=subprocess.PIPE, known_placeholders=None):
    result = subprocess.run(["llvm-cov", command, *options],
                            text=True, stdout=output, stderr=subprocess.PIPE)
    if result.returncode:
        sys.stderr.write(result.stderr)
        result.check_returncode()
    return result.stdout, check_coverage_diagnostics(result.stderr, known_placeholders)


def collect_profile(build, profile, config):
    with tempfile.TemporaryDirectory(prefix="llvm-profile-", dir=build) as raw:
        # LLVM caches %p before fork. An online merge pool chooses its slot at write time.
        env = os.environ | {"LLVM_PROFILE_FILE": str(Path(raw) / "%4m.profraw")}
        command = ["ctest", "--test-dir", build, "--output-on-failure", "--no-tests=error", "-LE", "^(kernel|qmake)$"]
        if config:
            command.extend(["-C", config])
        subprocess.run(command, env=env, check=True)
        subprocess.run(["llvm-profdata", "merge", raw, "-o", profile], check=True)


def write_coverage_report(binaries, profile, report):
    options = [
        str(binaries[0]),
        f"-instr-profile={profile}",
        "-ignore-filename-regex=_autogen/|/CMakeFiles/|/ui_[^/]+[.]h$|/moc_[^/]+[.]cpp$",
    ]
    for binary in binaries[1:]:
        options.extend(["-object", str(binary)])

    # LLVM 18 supports explicit source paths for both export and show.
    root = Path(__file__).resolve().parents[1]
    components = (
        "ADS", "Application", "Capture", "Detection", "KernelAbi", "LegacyReader", "Platform",
        "Policy", "Runtime", "PST", "SOM", "drvctl", "tests/support",
    )
    prefixes = tuple(f"{root / component}/" for component in components)
    # Debug output can precede JSON on stdout, so validate the hashes separately.
    _, placeholders = run_coverage("report", ["-dump", *options], output=subprocess.DEVNULL)
    if placeholders:
        print(f"LLVM reported {placeholders} zero-hash inline placeholders across coverage objects")
    overview, _ = run_coverage("export", ["-summary-only", *options], known_placeholders=placeholders)
    summary = json.loads(overview)
    sources = sorted({file["filename"] for unit in summary["data"] for file in unit["files"]
                      if file["filename"].startswith(prefixes)})
    if not sources:
        raise SystemExit("No coverage data for project sources")
    source_selection = ["-sources", *sources]
    with (report / "coverage.json").open("w") as output:
        run_coverage("export", [*options, *source_selection], output=output, known_placeholders=placeholders)
    run_coverage("show", [*options, "--format=html", "--show-branches=count",
                          f"--output-dir={report / 'html'}", *source_selection],
                 output=None, known_placeholders=placeholders)

    summary = json.loads((report / "coverage.json").read_text())["data"][0]["totals"]["branches"]
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path, help="built CMake tree with Clang coverage enabled")
    parser.add_argument("--min-branches", type=float, default=80.0)
    parser.add_argument("--config", help="configuration for a multi-config build")
    args = parser.parse_args()
    build = args.build.resolve()
    manifest_name = f"llvm-coverage-objects-{args.config}.txt" if args.config else "llvm-coverage-objects.txt"
    manifest = build / manifest_name
    if not manifest.is_file():
        parser.error("configure with Clang and coverage enabled, and specify --config for a multi-config build")
    binaries = [Path(path) for path in manifest.read_text().splitlines() if path]
    for binary in binaries:
        if not binary.is_file():
            parser.error(f"build all targets before measuring coverage: missing {binary}")

    report = build / (f"branch-coverage-{args.config}" if args.config else "branch-coverage")
    report.mkdir(exist_ok=True)
    profile = report / "coverage.profdata"
    collect_profile(build, profile, args.config)
    summary = write_coverage_report(binaries, profile, report)
    covered, total = summary["covered"], summary["count"]
    print(f"Source branch coverage: {covered}/{total} ({summary['percent']:.2f}%)")
    print(f"Report: {report / 'html' / 'index.html'}")
    if not total or 100 * covered < args.min_branches * total:
        raise SystemExit(f"Branch coverage is below {args.min_branches:g}%")


if __name__ == "__main__":
    main()
