import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from tools.check_kernel_patch import accepted_warning, git, patch_range


class KernelPatchRangeTest(unittest.TestCase):
    def setUp(self):
        repository = tempfile.TemporaryDirectory()
        self.addCleanup(repository.cleanup)
        previous_directory = Path.cwd()
        os.chdir(repository.name)
        self.addCleanup(os.chdir, previous_directory)
        git("init", "--quiet")
        git("config", "user.name", "Patch Test")
        git("config", "user.email", "patch-test@example.invalid")
        self.base = self.commit("First commit")
        git("branch", "pr-base")
        self.head = self.commit("First change")
        self.tip = self.commit("Second change")

    @staticmethod
    def commit(message):
        git("commit", "--quiet", "--allow-empty", "-m", message)
        return git("rev-parse", "HEAD")

    def test_pull_request_uses_common_ancestor(self):
        git("switch", "--quiet", "pr-base")
        branch_tip = self.commit("Unrelated base change")
        git("checkout", "--quiet", self.tip)
        self.assertEqual(patch_range("pull_request", branch_tip), (self.base, self.tip))

    def test_push_covers_all_pushed_commits(self):
        self.assertEqual(patch_range("push", self.base), (self.base, self.tip))
        with self.assertRaises(subprocess.CalledProcessError):
            patch_range("push", "missing-base")

    def test_manual_and_first_push_check_parent_or_empty_tree(self):
        self.assertEqual(patch_range("workflow_dispatch", ""), (self.head, self.tip))
        self.assertEqual(patch_range("push", "0" * 40), (self.head, self.tip))
        git("checkout", "--quiet", self.base)
        base, head = patch_range("workflow_dispatch", "")
        self.assertEqual(git("cat-file", "-t", base), "tree")
        self.assertEqual(head, self.base)


class KernelPatchWarningTest(unittest.TestCase):
    def test_only_known_existing_license_headers_are_accepted(self):
        report = "WARNING:SPDX_LICENSE_TAG: missing\n#3: FILE: netfilter/genl.c:1:\n+/*"
        self.assertIsNotNone(accepted_warning(report))
        self.assertIsNone(accepted_warning(report.replace("genl.c", "new.c")))
        self.assertIsNone(accepted_warning(report.replace("+/*", "+// SPDX-License-Identifier: invalid")))

    def test_compatibility_exception_checks_path_and_expression(self):
        report = (
            "WARNING:ALLOC_WITH_SIZEOF: prefer kzalloc_obj\n"
            "#8: FILE: netfilter/capture.c:364:\n+\tring = kzalloc(sizeof(*ring), GFP_KERNEL);"
        )
        self.assertIsNotNone(accepted_warning(report))
        self.assertIsNone(accepted_warning(report.replace("capture.c", "genl.c")))
        self.assertIsNone(accepted_warning(report.replace("GFP_KERNEL", "GFP_ATOMIC")))

    def test_shared_abi_uses_cpp_indentation_without_exempting_kernel_files(self):
        report = "WARNING:LEADING_SPACE: please use tabs\n#3: FILE: Common/structs.h:71:\n+  __u32 low;$"
        self.assertIsNotNone(accepted_warning(report))
        self.assertIsNone(accepted_warning(report.replace("Common/structs.h", "netfilter/capture.c")))
        self.assertIsNone(accepted_warning(report.replace("LEADING_SPACE", "TRAILING_WHITESPACE")))

    def test_existing_ipv4_files_keep_their_first_lines_until_license_review(self):
        for path, first_line in (
            ("netfilter/ipv4_packet.h", "#ifndef ADS_IPV4_PACKET_H"),
            ("tests/kernel/ads_ipv4_test.c", "#include <linux/errno.h>"),
        ):
            with self.subTest(path=path):
                report = f"WARNING:SPDX_LICENSE_TAG: missing\n#3: FILE: {path}:1:\n+{first_line}"
                self.assertIsNotNone(accepted_warning(report))
                self.assertIsNone(accepted_warning(report.replace(":1:", ":2:")))
                self.assertIsNone(accepted_warning(report + " changed"))


if __name__ == "__main__":
    unittest.main()
