import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

BINARY = pathlib.Path(sys.argv.pop(1)).resolve()


class PstCliTest(unittest.TestCase):
    def test_missing_training_file_fails_without_writing_graph(self):
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run([BINARY], cwd=directory, capture_output=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"No valid training records", result.stderr)
            self.assertFalse((pathlib.Path(directory) / ".dot").exists())

    def test_training_reports_two_scores_and_writes_graph(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory)
            (path / "http.samples").write_text("13R13R13R\n13R13R\n")
            result = subprocess.run([BINARY], cwd=directory, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Learned!", result.stdout)
            scores = re.findall(r"(?:^|_)logEval = (-?\d+\.\d+)", result.stdout, re.MULTILINE)
            self.assertEqual(len(scores), 2, result.stdout)
            self.assertAlmostEqual(float(scores[0]), 1.099375, places=6)
            self.assertGreaterEqual(float(scores[1]), 0.0)
            self.assertLess(float(scores[1]), float(scores[0]))
            self.assertTrue((path / ".dot").read_text().startswith("digraph g {\n"))

    def test_empty_training_file_fails_without_claiming_success(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory)
            (path / "http.samples").write_text("\n")
            result = subprocess.run([BINARY], cwd=directory, capture_output=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(b"Learned!", result.stdout)
            self.assertFalse((path / ".dot").exists())

    def test_bad_record_after_a_good_record_fails_the_whole_load(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory)
            (path / "http.samples").write_text("13R13R\n1!2\n")
            result = subprocess.run([BINARY], cwd=directory, capture_output=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"No valid training records", result.stderr)
            self.assertFalse((path / ".dot").exists())


if __name__ == "__main__":
    unittest.main()
