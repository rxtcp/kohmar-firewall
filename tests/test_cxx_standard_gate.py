import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

CHECKER = Path(__file__).resolve().parents[1] / "tools/check_cxx_standard.py"


class CxxStandardGateTest(unittest.TestCase):
    def run_check(self, option, contents):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input"
            if contents is not None:
                path.write_text(contents, encoding="utf-8")
            return subprocess.run(
                [sys.executable, CHECKER, option, path], capture_output=True, text=True, check=False,
            )

    def test_later_standard_flag_overrides_earlier_flag(self):
        database = [
            {"file": "Generated Code/moc_ads.cpp",
             "command": 'c++ -std=c++23 -std=c++17 -c "Generated Code/moc_ads.cpp"'},
            {"file": "capture.cpp", "arguments": ["c++", "-std=gnu++23", "-c", "capture.cpp"]},
            {"file": "cli.cpp", "arguments": ["c++", "-c", "cli.cpp"]},
        ]
        result = self.run_check("--compile-commands", json.dumps(database))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Generated Code/moc_ads.cpp: expected ISO C++23, found -std=c++17", result.stderr)
        self.assertIn("capture.cpp: expected ISO C++23, found -std=gnu++23", result.stderr)
        self.assertIn("cli.cpp: expected ISO C++23, found no -std= flag", result.stderr)

    def test_make_log_checks_cpp_commands_and_ignores_c_and_linking(self):
        result = self.run_check("--build-log", '\n'.join([
            'clang++ -std=c++17 -std=c++2b -c "Generated Code/qrc_ads.cpp" -o qrc_ads.o',
            "cc -std=c17 -c kernel.c",
            "clang++ -o ADS qrc_ads.o",
        ]))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1 C++ compilation commands in ISO C++23", result.stdout)

    def test_missing_and_empty_compilation_databases_fail(self):
        for contents, diagnostic in [(None, "input file not found"), ("[]", "no C++ compilation commands")]:
            with self.subTest(contents=contents):
                result = self.run_check("--compile-commands", contents)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(diagnostic, result.stderr)
