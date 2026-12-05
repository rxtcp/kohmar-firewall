import unittest

from run_branch_coverage import check_coverage_diagnostics


class CoverageDiagnosticsTest(unittest.TestCase):
    summary = "warning: 1 functions have mismatched data\n"

    def test_export_and_show_can_share_verified_placeholder_count(self):
        details = "hash-mismatch: No profile record found for 'inlineFunction' with hash = 0x0\n"
        placeholders = check_coverage_diagnostics(self.summary + details)
        self.assertEqual(placeholders, 1)
        colored_summary = f"\x1b[0;31m{self.summary}\x1b[0m"
        self.assertEqual(check_coverage_diagnostics(colored_summary, placeholders), 1)

    def test_a_real_hash_or_missing_details_fail_the_check(self):
        details = "hash-mismatch: No profile record found for 'actualFunction' with hash = 0x123\n"
        with self.assertRaisesRegex(SystemExit, "0x123"):
            check_coverage_diagnostics(self.summary + details)
        with self.assertRaisesRegex(SystemExit, "Cannot verify"):
            check_coverage_diagnostics(self.summary)
        with self.assertRaisesRegex(SystemExit, "Cannot verify"):
            check_coverage_diagnostics(self.summary, known_placeholders=0)


if __name__ == "__main__":
    unittest.main()
