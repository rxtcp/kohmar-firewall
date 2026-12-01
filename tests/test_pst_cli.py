import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

BINARY = pathlib.Path(sys.argv.pop(1)).resolve()


class PstCliTest(unittest.TestCase):
    def test_missing_training_file_returns_zero_without_writing_graph(self):
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run([BINARY], cwd=directory, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(list(pathlib.Path(directory).iterdir()), [])

    def test_training_reports_two_scores_and_writes_graph(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory)
            (path / "http.samples").write_text("13R13R13R\n13R13R\n")
            result = subprocess.run([BINARY], cwd=directory, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("Learned!", result.stdout)
            scores = re.findall(r"(?:^|_)logEval = (-?\d+\.\d+)", result.stdout, re.MULTILINE)
            self.assertEqual(len(scores), 2, result.stdout)
            self.assertAlmostEqual(float(scores[0]), 1.099375, places=6)
            self.assertGreaterEqual(float(scores[1]), 0.0)
            self.assertLess(float(scores[1]), float(scores[0]))
            self.assertTrue((path / ".dot").read_text().startswith("digraph g {\n"))


if __name__ == "__main__":
    unittest.main()
