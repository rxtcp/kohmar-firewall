"""Run the C++ analyzers and fail if they report new project warnings."""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "tools" / "cpp-warnings.txt"
SOURCE_DIRS = {
    "ADS", "Application", "Capture", "Detection", "KernelAbi", "Platform",
    "Policy", "Runtime", "PST", "SOM", "drvctl", "tests/support",
}
CLAZY_DIRS = {"ADS", "Capture", "Platform", "Policy/adapters", "Runtime", "SOM", "tests/support"}
CLAZY_CHECKS = ",".join((
    "connect-non-signal",
    "connect-3arg-lambda",
    "lambda-in-connect",
    "lambda-unique-connection",
    "returning-data-from-temporary",
    "temporary-iterator",
))
WARNING = re.compile(r"^(.+):(\d+):(\d+): warning: (.+) \[([^\]]+)\]$")
CLAZY_STANDARD_ALIASES = {"-std=c++23": "-std=c++2b", "-std=gnu++23": "-std=gnu++2b"}


def project_file(path):
    path = Path(path).resolve()
    if path.is_relative_to(ROOT):
        relative = path.relative_to(ROOT)
        if relative == Path("config.h") or any(relative.is_relative_to(directory) for directory in SOURCE_DIRS):
            return relative
    return None


def run_analyzer(command):
    print(f"Running {command[0]}", flush=True)
    result = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    if result.returncode:
        print(result.stdout, file=sys.stderr, end="")
        raise SystemExit(f"{command[0]} exited with code {result.returncode}")
    return result.stdout


def clazy_commands(commands, cxx_includes=()):
    # Ubuntu 24.04's Clazy uses Clang 15, which recognizes the draft C++23 spellings.
    include_flags = ["-nostdinc++", *(f"-isystem{path}" for path in cxx_includes)] if cxx_includes else []
    selected = []
    for entry in commands:
        path = project_file(Path(entry["directory"]) / entry["file"])
        if path is None or path.suffix != ".cpp" or not any(path.is_relative_to(directory) for directory in CLAZY_DIRS):
            continue
        arguments = entry["arguments"] if "arguments" in entry else shlex.split(entry["command"])
        selected.append({
            "directory": entry["directory"],
            "file": str(ROOT / path),
            "arguments": [CLAZY_STANDARD_ALIASES.get(argument, argument) for argument in arguments] + include_flags,
        })
    return selected


def warnings_by_location(output):
    warnings = defaultdict(set)
    for line in output.splitlines():
        match = WARNING.fullmatch(line)
        if match is None:
            continue
        filename, row, column, message, check = match.groups()
        relative = project_file(filename)
        if relative is not None:
            key = f"{relative}: {message} [{check}]"
            warnings[key].add(f"{relative}:{row}:{column}")
    return warnings


def analyze_cpp(build, commands, tidy_runner, clazy_executable, jobs):
    components = "|".join(sorted(SOURCE_DIRS))
    sources = rf"{re.escape(str(ROOT))}/({components})/.*\.cpp$"
    tidy = run_analyzer([tidy_runner, "-p", str(build), "-j", str(jobs), sources])
    with tempfile.TemporaryDirectory(prefix="kohmar-clazy-") as directory:
        (Path(directory) / "compile_commands.json").write_text(json.dumps(commands), encoding="utf-8")
        clazy_files = sorted({entry["file"] for entry in commands})
        clazy = run_analyzer([clazy_executable, "-p", directory, f"-checks={CLAZY_CHECKS}", *clazy_files])
    return warnings_by_location(tidy + "\n" + clazy)


def report_new_warnings(warnings, counts, baseline):
    new = counts - baseline
    for key in sorted(new):
        print(f"{key} ({new[key]} new)")
        for location in sorted(warnings[key]):
            print(f"  {location}")
    print(f"C++ analysis found {sum(new.values())} new warnings among {sum(counts.values())} total")
    return int(bool(new))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path, help="built CMake directory with compile_commands.json")
    parser.add_argument("--tidy-runner", default="run-clang-tidy")
    parser.add_argument("--clazy", default="clazy-standalone")
    parser.add_argument("--clazy-cxx-include-dir", type=Path, action="append", default=[],
                        help="replace Clazy's default C++ library include paths (repeat in search order)")
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--update-baseline", action="store_true", help="record the current project warnings")
    args = parser.parse_args()

    build = args.build.resolve()
    database = build / "compile_commands.json"
    if not database.is_file():
        parser.error(f"compilation database missing: {database}. Build the quality preset first.")
    cxx_includes = [path.resolve() for path in args.clazy_cxx_include_dir]
    for path in cxx_includes:
        if not path.is_dir():
            parser.error(f"Clazy C++ include directory missing: {path}")
    commands = clazy_commands(json.loads(database.read_text(encoding="utf-8")), cxx_includes)
    if not commands:
        parser.error("the compilation database has no sources selected for Clazy")

    warnings = analyze_cpp(build, commands, args.tidy_runner, args.clazy, args.jobs)
    counts = Counter({key: len(locations) for key, locations in warnings.items()})

    if args.update_baseline:
        BASELINE.write_text("".join(f"{key}\n" for key in sorted(counts.elements())), encoding="utf-8")
        print(f"Recorded {sum(counts.values())} warnings in {BASELINE.relative_to(ROOT)}")
        return 0

    baseline = Counter(BASELINE.read_text(encoding="utf-8").splitlines())
    return report_new_warnings(warnings, counts, baseline)


if __name__ == "__main__":
    sys.exit(main())
