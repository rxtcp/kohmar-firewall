"""Verify the effective C++ standard in a CMake database or a Make build log."""

import argparse
import json
from pathlib import Path
import shlex
import sys

CPP_SUFFIXES = {".cpp", ".cc", ".cxx", ".C", ".c++", ".CPP", ".ixx", ".cppm"}
ISO_CPP23_FLAGS = {"-std=c++23", "-std=c++2b"}


def cmake_commands(database):
    for entry in json.loads(database.read_text(encoding="utf-8")):
        source = entry["file"]
        if Path(source).suffix in CPP_SUFFIXES:
            arguments = entry["arguments"] if "arguments" in entry else shlex.split(entry["command"])
            yield source, arguments


def make_commands(output):
    for line in output.splitlines():
        if " -c " not in line:
            continue
        arguments = shlex.split(line)
        if "-c" not in arguments:
            continue
        for argument in arguments:
            if not argument.startswith("-") and Path(argument).suffix in CPP_SUFFIXES:
                yield argument, arguments


def check_commands(commands, label):
    count = 0
    errors = []
    for source, arguments in commands:
        count += 1
        flag = next((arg for arg in reversed(arguments) if arg.startswith("-std=")), None)
        if flag not in ISO_CPP23_FLAGS:
            errors.append(f"{source}: expected ISO C++23, found {flag or 'no -std= flag'}")
    if not count:
        raise SystemExit(f"{label}: no C++ compilation commands")
    if errors:
        raise SystemExit(f"{label}:\n" + "\n".join(errors))
    print(f"{label}: {count} C++ compilation commands in ISO C++23")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--compile-commands", type=Path, help="path to compile_commands.json")
    source.add_argument("--build-log", type=Path, help="path to a verbose Make build log")
    args = parser.parse_args()
    try:
        if args.compile_commands:
            check_commands(cmake_commands(args.compile_commands), args.compile_commands)
        else:
            check_commands(make_commands(args.build_log.read_text(encoding="utf-8")), args.build_log)
    except FileNotFoundError as error:
        parser.error(f"input file not found: {error.filename}")
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    sys.exit(main())
