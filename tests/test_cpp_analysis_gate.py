import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from tools import check_cpp


class CppAnalysisGateTest(unittest.TestCase):
    def test_clazy_keeps_compile_flags_and_uses_its_cxx23_spelling(self):
        directory = str(check_cpp.ROOT)
        source = str(check_cpp.ROOT / "ADS/widgets/main.cpp")
        include = "-I/build path/qt"
        commands = [
            {"directory": directory, "file": source, "command": f'clang++ -std=gnu++23 "{include}" -c {source!r}'},
            {"directory": directory, "file": source, "arguments": ["clang++", "-std=c++17", "-c", source]},
        ]
        first, second = check_cpp.clazy_commands(commands)
        self.assertEqual(first["arguments"], ["clang++", "-std=gnu++2b", include, "-c", source])
        self.assertEqual(second["arguments"], commands[1]["arguments"])

    def test_explicit_cxx_headers_apply_only_to_the_clazy_database(self):
        source = str(check_cpp.ROOT / "tests/support/sockets/UnixLowLevelSocket.cpp")
        command = {
            "directory": str(check_cpp.ROOT), "file": source,
            "arguments": ["clang++-18", "-std=c++23", "-c", source],
        }
        headers = [Path("/test/toolchain/include/c++/13"), Path("/test/arch include/c++/13")]

        [selected] = check_cpp.clazy_commands([command], headers)

        self.assertEqual(selected["arguments"], [
            "clang++-18", "-std=c++2b", "-c", source,
            "-nostdinc++", *[f"-isystem{include}" for include in headers],
        ])
        self.assertEqual(command["arguments"], ["clang++-18", "-std=c++23", "-c", source])

    def test_existing_warning_can_move_and_duplicate_reports_count_once(self):
        status, output = self.check_warnings(rows=[80, 80])
        self.assertEqual(status, 0)
        self.assertIn("0 new warnings among 1 total", output)

    def test_new_location_for_existing_warning_fails_the_check(self):
        status, output = self.check_warnings(rows=[80, 90])
        self.assertEqual(status, 1)
        self.assertIn("1 new warnings among 2 total", output)
        self.assertIn("ADS/widgets/main.cpp:90:5", output)

    def test_analyzer_failure_reports_its_output(self):
        output = io.StringIO()
        with contextlib.redirect_stderr(output), self.assertRaisesRegex(SystemExit, "exited with code 2"):
            check_cpp.run_analyzer([sys.executable, "-c", 'print("analysis failed"); raise SystemExit(2)'])
        self.assertIn("analysis failed", output.getvalue())

    def check_warnings(self, rows):
        source = check_cpp.ROOT / "ADS/widgets/main.cpp"
        warning = "existing diagnostic [bugprone-sizeof-expression]"
        report = "\n".join(f"{source}:{row}:5: warning: {warning}" for row in rows)
        with tempfile.TemporaryDirectory() as directory:
            build = Path(directory)
            (build / "compile_commands.json").write_text(json.dumps([
                {"directory": str(build), "file": str(source), "command": "c++ -c main.cpp"},
            ]), encoding="utf-8")
            baseline = build / "warnings.txt"
            baseline.write_text(f"ADS/widgets/main.cpp: {warning}\n", encoding="utf-8")
            output = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(patch.object(check_cpp, "BASELINE", baseline))
                stack.enter_context(patch.object(check_cpp, "run_analyzer", side_effect=[report, ""]))
                stack.enter_context(patch.object(sys, "argv", ["check_cpp.py", str(build)]))
                stack.enter_context(contextlib.redirect_stdout(output))
                status = check_cpp.main()
        return status, output.getvalue()


if __name__ == "__main__":
    unittest.main()
