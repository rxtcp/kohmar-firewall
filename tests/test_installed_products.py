import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


CMAKE, BUILD_DIR, BINDIR, DATADIR, CONFIGURATION = sys.argv[1:6]
unittest_argv = sys.argv[:1]


class InstalledProductsTest(unittest.TestCase):
    def test_installed_programs_use_their_packaged_resources(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            prefix = root / "relocated"
            cwd = root / "working-directory"
            cwd.mkdir()
            install = [CMAKE, "--install", BUILD_DIR, "--prefix", str(prefix)]
            if CONFIGURATION:
                install.extend(("--config", CONFIGURATION))
            subprocess.run(install, check=True, capture_output=True, timeout=30)

            binaries = prefix / BINDIR
            data = prefix / DATADIR
            self.assertFalse((binaries / "kohmar-reader").exists(), "kohmar-reader is still installed")
            self.assertFalse((data / "reader/readerd.conf").exists(), "Reader example is still installed")
            self.assertTrue((data / "readerd.conf").is_file(), "ADS capture configuration is missing")
            environment = os.environ | {"XDG_DATA_HOME": str(root / "user"), "HOME": str(root / "home")}

            def run(product, *args):
                return subprocess.run(
                    [binaries / product, *args], cwd=cwd, env=environment,
                    capture_output=True, text=True, timeout=10,
                )

            policy = run("ADS", "--check-policy", str(data / "db_firewall.sqlite"))
            self.assertEqual(policy.returncode, 0, policy.stderr)

            som_data = data / "som"
            self.assertTrue((som_data / "flow.samples").is_file())
            self.assertTrue((som_data / "toRecognize.dat").is_file())
            with subprocess.Popen(
                [binaries / "SOM"], cwd=cwd, env=environment, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True,
            ) as som:
                try:
                    stdout, stderr = som.communicate(timeout=1)
                except subprocess.TimeoutExpired:
                    som.terminate()
                    stdout, stderr = som.communicate(timeout=5)
                else:
                    self.fail(f"SOM exited during startup ({som.returncode}): {stdout}{stderr}")
            self.assertNotIn("Cannot open training sample", stderr)
            self.assertNotIn("Couldn't open the file.", stdout + stderr)

            shutil.copyfile(data / "pst/http.samples", cwd / "http.samples")
            pst = run("pst_demo")
            self.assertEqual(pst.returncode, 0, pst.stderr)
            self.assertIn("logEval", pst.stdout)
            self.assertTrue((cwd / ".dot").is_file())

            controller = run("ads_drvctl", "unknown")
            self.assertEqual(controller.returncode, 2, controller.stdout + controller.stderr)
            self.assertIn("ads_drvctl start|stop|restart", controller.stdout)
            self.assertTrue((data / "drvctl/module.conf").is_file())


if __name__ == "__main__":
    unittest.main(argv=unittest_argv)
