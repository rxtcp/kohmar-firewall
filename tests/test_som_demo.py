"""The headless SOM diagnostic preserves training, weights and recognition."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def main():
    binary = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        (root / "flow.samples").write_text("8\n25 40.5 20 0 100 0 0 20 10\n")
        (root / "ads.settings").write_text("som_iterations=20\n")
        result = subprocess.run([binary], cwd=work, capture_output=True, check=True, timeout=20)
        report = json.loads(result.stdout)
        assert report["format_version"] == 1
        assert len(report["initial"]) == len(report["trained"]) == 15
        winner = report["winner"]
        cell = report["trained"][winner["row"]][winner["column"]]
        assert winner["score"] == 25
        assert cell["weights"]
        assert report["initial"] != report["trained"]
        Path(work, "toRecognize.dat").write_text("invalid\n")
        invalid = subprocess.run([binary], cwd=work, capture_output=True, timeout=10,
                                 env=os.environ | {"QT_FORCE_STDERR_LOGGING": "1"})
        assert invalid.returncode != 0
        assert b"Invalid value in toRecognize.dat" in invalid.stderr


if __name__ == "__main__":
    main()
