#!/usr/bin/env python3
"""Check the kernel patch selected by a GitHub Actions event."""

import argparse
from difflib import SequenceMatcher
import hashlib
import os
import re
import subprocess
import tempfile
from pathlib import Path

KERNEL_PATHS = (
    "netfilter/*.c", "netfilter/*.h", "tests/kernel/*.c", "tests/kernel/*.h", "tests/wire_layout.h",
)
PREVIOUS_ABI_PATH = "Common/structs.h"
ABI_PATH = "KernelAbi/ads_abi.h"

# This legacy code predates the license inventory. Keep checking new files and
# changes to these lines while the owners decide on SPDX identifiers.
LEGACY_LICENSE_HEADERS = {
    f"netfilter/{name}.c": "/*" for name in ("capture", "genl", "hooks", "module", "policy", "setup")
}
LEGACY_LICENSE_HEADERS.update({
    f"netfilter/{name}.h": f"#ifndef ADS_{name.upper()}_H"
    for name in ("capture", "genl", "hooks", "policy", "setup")
})
LEGACY_LICENSE_HEADERS.update({
    "netfilter/ipv4_packet.h": "#ifndef ADS_IPV4_PACKET_H",
    "tests/kernel/ads_ipv4_test.c": "#include <linux/errno.h>",
})

# Ubuntu Noble's 6.8 headers lack the newer allocation and mapping interfaces.
COMPAT_ALLOCATIONS = {
    "netfilter/capture.c": {
        "ring = kzalloc(sizeof(*ring), GFP_KERNEL);",
        "ring->req = kzalloc(sizeof(*ring->req), GFP_KERNEL);",
        "ring->rb = kzalloc(sizeof(*ring->rb), GFP_KERNEL);",
    },
    "netfilter/genl.c": {"page = kzalloc(sizeof(*page), GFP_KERNEL);"},
    "netfilter/policy.c": {
        "rule = kmalloc(sizeof(*rule), GFP_KERNEL);",
        "rule = kzalloc(sizeof(*rule), GFP_KERNEL);",
    },
}


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def patch_range(event, base_ref):
    head = git("rev-parse", "HEAD")
    if event == "pull_request":
        base = git("merge-base", base_ref, head)
    elif event == "push" and base_ref != "0" * 40:
        base = git("rev-parse", "--verify", "--end-of-options", base_ref + "^{commit}")
    else:
        parents = git("show", "-s", "--format=%P", head).split()
        base = parents[0] if parents else subprocess.check_output(
            ["git", "hash-object", "-t", "tree", "--stdin"], input="", text=True,
        ).strip()
    return base, head


def retained_abi_indentation(head):
    # Compare with the pre-move header even if the CI base predates its rewrite.
    parents = git("log", "-1", "--no-renames", "--diff-filter=A", "--format=%P", head, "--", ABI_PATH).split()
    if not parents:
        return {}
    previous = subprocess.run(
        ["git", "show", f"{parents[0]}:{PREVIOUS_ABI_PATH}"], capture_output=True, text=True, check=False,
    )
    if previous.returncode:
        return {}
    moved = subprocess.run(
        ["git", "show", f"{head}:{ABI_PATH}"], capture_output=True, text=True, check=False,
    )
    if moved.returncode:
        return {}
    current = moved.stdout.splitlines()
    matching = SequenceMatcher(None, previous.stdout.splitlines(), current, autojunk=False)
    return {
        str(index + 1): current[index].strip()
        for block in matching.get_matching_blocks()
        for index in range(block.b, block.b + block.size)
        if current[index].startswith(" ")
    }


def accepted_warning(report, abi_indentation=None):
    category = report.split(":", 2)[1]
    if category == "FILE_PATH_CHANGES":
        return "repository is outside the Linux MAINTAINERS tree"
    location = re.search(r"^#\d+: FILE: ([^:]+):(\d+):$", report, re.MULTILINE)
    if location is None:
        return None
    path, line = location.groups()
    additions = [text[1:].strip() for text in report.splitlines() if text.startswith("+")]
    if (category == "LEADING_SPACE" and path == ABI_PATH and len(additions) == 1
            and additions[0].removesuffix("$") == (abi_indentation or {}).get(line)):
        return "shared C and C++ ABI indentation checked by clang-format"
    if category == "SPDX_LICENSE_TAG" and line == "1" and path in LEGACY_LICENSE_HEADERS:
        if additions == [LEGACY_LICENSE_HEADERS[path]]:
            return "existing first line pending license inventory"
    if category in {"LINUX_VERSION_CODE", "CONSTANT_COMPARISON"} and path == "netfilter/capture.c":
        if additions == ["#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)"]:
            return "vm_flags_set compatibility branch for Linux before 6.3"
    if category == "ALLOC_WITH_SIZEOF" and path in COMPAT_ALLOCATIONS:
        if len(additions) == 1 and additions[0] in COMPAT_ALLOCATIONS[path]:
            return "allocation compatible with Linux 6.8"
    return None


def check_patch(checkpatch, patch, report_dir, metadata, abi_indentation):
    with tempfile.TemporaryDirectory() as config:
        (Path(config) / ".checkpatch.conf").touch()
        result = subprocess.run(
            ["perl", str(checkpatch), "--no-tree", "--no-signoff", "--show-types", "--color=never", str(patch)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False,
            env=dict(os.environ, CHECKPATCH_CONFIG_DIR=config, LC_ALL="C"),
        )
    (report_dir / "checkpatch.log").write_text(result.stdout)
    print(result.stdout, end="")
    print(f"checkpatch_exit={result.returncode}", file=metadata)
    summary = re.search(r"^total: (\d+) errors, (\d+) warnings, ", result.stdout, re.MULTILINE)
    warnings = re.split(r"(?m)^(?=(?:WARNING|ERROR|CHECK):)", result.stdout)[1:]
    if (result.returncode not in (0, 1) or summary is None
            or int(summary[1]) != 0 or int(summary[2]) != len(warnings)
            or result.returncode != bool(warnings)):
        return 1
    for warning in warnings:
        reason = accepted_warning(warning, abi_indentation) if warning.startswith("WARNING:") else None
        if reason is None:
            return 1
        print(f"Accepted {warning.splitlines()[0]} ({reason})", file=metadata)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--event", choices=("pull_request", "push", "workflow_dispatch"), required=True)
    parser.add_argument("--base", default="")
    parser.add_argument("--headers", type=Path, required=True)
    parser.add_argument("--kernel-release", required=True)
    parser.add_argument("--report-dir", type=Path, required=True)
    args = parser.parse_args()

    report_dir = args.report_dir.resolve()
    report_dir.mkdir(parents=True, exist_ok=True)
    status = 1
    with (report_dir / "checkpatch-status.txt").open("w") as metadata:
        print(f"event={args.event}\nrequested_base={args.base}\nkernel_release={args.kernel_release}", file=metadata)
        try:
            base, head = patch_range(args.event, args.base)
            print(f"base={base}\nhead={head}", file=metadata)
            checkpatch = (args.headers / "scripts/checkpatch.pl").resolve()
            version_output = subprocess.check_output(["perl", str(checkpatch), "--version"], text=True)
            version = next((line for line in version_output.splitlines() if line.startswith("Version: ")), "")
            print(f"checkpatch={checkpatch}", file=metadata)
            print(f"checkpatch_version={version.removeprefix('Version: ')}", file=metadata)
            print(f"checkpatch_sha256={hashlib.sha256(checkpatch.read_bytes()).hexdigest()}", file=metadata)
            patch = report_dir / "netfilter.patch"
            with patch.open("wb") as output:
                # Old branches can contain a substantially different ABI header. Apply the
                # lower similarity threshold only to the two known paths of the move.
                for renames, paths in (("--find-renames", KERNEL_PATHS),
                                       ("--find-renames=10%", (PREVIOUS_ABI_PATH, ABI_PATH))):
                    subprocess.run(
                        ["git", "diff", renames, "--no-color", "--no-ext-diff", base, head, "--", *paths],
                        stdout=output, check=True,
                    )
            if patch.stat().st_size:
                status = check_patch(checkpatch, patch, report_dir, metadata, retained_abi_indentation(head))
            else:
                (report_dir / "checkpatch.log").write_text("No kernel or shared ABI changes.\n")
                status = 0
        except (OSError, subprocess.SubprocessError) as error:
            print(error, file=metadata)
        print(f"status={status}", file=metadata)
    print((report_dir / "checkpatch-status.txt").read_text(), end="")
    return status


if __name__ == "__main__":
    raise SystemExit(main())
