"""Start the offline window with an unusable ADS state location."""

import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

with tempfile.TemporaryDirectory() as directory:
    state = Path(directory) / "state"
    state.write_text("A file cannot hold the live ADS state")
    env = os.environ | {"XDG_DATA_HOME": str(state), "QT_QPA_PLATFORM": "offscreen"}
    with subprocess.Popen([Path(sys.argv[1]).resolve(), "--experiments"], cwd=directory,
                          env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as app:
        try:
            stdout, stderr = app.communicate(timeout=1)
        except subprocess.TimeoutExpired:
            app.send_signal(signal.SIGTERM)
            stdout, stderr = app.communicate(timeout=5)
            assert app.returncode == 0, (app.returncode, stdout, stderr)
        else:
            raise AssertionError((app.returncode, stdout, stderr))
