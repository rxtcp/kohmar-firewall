"""Run CTest and enforce a branch-coverage threshold using Clang's source mapping."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path, help="built CMake tree with Clang coverage enabled")
    parser.add_argument("--min-branches", type=float, default=80.0)
    args = parser.parse_args()
    build = args.build.resolve()
    manifest = build / "llvm-coverage-objects.txt"
    if not manifest.is_file():
        parser.error("configure with Clang, -DKOHMAR_COVERAGE=ON and -DBUILD_TESTING=ON")
    binaries = [Path(path) for path in manifest.read_text().splitlines() if path]
    for binary in binaries:
        if not binary.is_file():
            parser.error(f"build all targets before measuring coverage: missing {binary}")

    report = build / "branch-coverage"
    report.mkdir(exist_ok=True)
    profile = report / "coverage.profdata"
    with tempfile.TemporaryDirectory(prefix="llvm-profile-", dir=build) as raw:
        env = os.environ | {"LLVM_PROFILE_FILE": str(Path(raw) / "%p.profraw")}
        subprocess.run(["ctest", "--test-dir", build, "--output-on-failure", "-LE", "^kernel$"],
                       env=env, check=True)
        subprocess.run(["llvm-profdata", "merge", raw, "-o", profile], check=True)

    root = Path(__file__).resolve().parents[1]
    prefix = re.escape(str(root))
    options = [
        str(binaries[0]),
        f"-instr-profile={profile}",
        f"-include-filename-regex=^{prefix}/(ADS|Common|PST|SOM|drvctl)/",
        "-ignore-filename-regex=_autogen/|/CMakeFiles/|/ui_[^/]+[.]h$|/moc_[^/]+[.]cpp$",
    ]
    for binary in binaries[1:]:
        options.extend(["-object", str(binary)])
    with (report / "coverage.json").open("w") as output:
        subprocess.run(["llvm-cov", "export", *options], stdout=output, check=True)
    subprocess.run(["llvm-cov", "show", *options, "--format=html", "--show-branches=count",
                    f"--output-dir={report / 'html'}"], check=True)

    summary = json.loads((report / "coverage.json").read_text())["data"][0]["totals"]["branches"]
    covered, total = summary["covered"], summary["count"]
    print(f"Source branch coverage: {covered}/{total} ({summary['percent']:.2f}%)")
    print(f"Report: {report / 'html' / 'index.html'}")
    if not total or 100 * covered < args.min_branches * total:
        raise SystemExit(f"Branch coverage is below {args.min_branches:g}%")


if __name__ == "__main__":
    main()
