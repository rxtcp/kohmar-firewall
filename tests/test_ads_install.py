import os
import pathlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile

cmake, build, probe, bin_dir, data_dir, config = sys.argv[1:]
expected_files = {
    "ads.settings", "readerd.conf", "db_firewall.sqlite", "flow.samples",
    "http.samples", "https.samples", "ftp.samples", "ssh.samples", "telnet.samples", "common.samples",
}

with tempfile.TemporaryDirectory() as directory:
    work = pathlib.Path(directory)
    staging = work / "staging"
    prefix = "/kohmar-install"
    command = [cmake, "--install", build, "--prefix", prefix]
    if config:
        command.extend(["--config", config])
    subprocess.run(command, env=os.environ | {"DESTDIR": str(staging)}, check=True)

    def installed(destination):
        destination = pathlib.Path(destination)
        path = destination if destination.is_absolute() else pathlib.Path(prefix) / destination
        return staging / path.relative_to("/")

    binaries = installed(bin_dir)
    assert (binaries / "ADS").is_file()
    defaults = installed(data_dir)
    assert {file.name for file in defaults.iterdir()} == expected_files
    before = {name: (defaults / name).read_bytes() for name in expected_files}
    # Run the production entry point with only the capture and Netlink sockets stubbed.
    installed_probe = binaries / "test_ads_startup"
    shutil.copy2(probe, installed_probe)
    data_home = work / "user-data"
    user_data = data_home / "ADS"
    env = os.environ | {"XDG_DATA_HOME": str(data_home), "QT_QPA_PLATFORM": "offscreen"}
    for launch in range(2):
        result = subprocess.run([installed_probe], cwd=work, text=True, capture_output=True, timeout=8, env=env)
        assert result.returncode == 0, (result.stdout, result.stderr)
        assert "visible main window with 15x15 SOM grid" in result.stdout
        assert not any((work / name).exists() for name in expected_files)
        assert expected_files <= {file.name for file in user_data.iterdir()}
        assert "tcp_anomaly_depth=5" in (user_data / "ads.settings").read_text()
        assert (user_data / "https.dot").stat().st_size > 0
        assert (user_data / "readerd.conf").read_bytes() == before["readerd.conf"]
        with sqlite3.connect(user_data / "db_firewall.sqlite") as db:
            assert db.execute("PRAGMA quick_check").fetchone() == ("ok",)
            assert db.execute("SELECT COUNT(*) FROM dns_group").fetchone() is not None
            db.execute("CREATE TABLE IF NOT EXISTS install_test (saved_value TEXT)")
            if launch == 0:
                db.execute("INSERT INTO install_test VALUES ('preserved')")
            else:
                assert db.execute("SELECT saved_value FROM install_test").fetchall() == [("preserved",)]
        if launch == 0:
            # The GUI probe expects depth 3 on entry and verifies the change to 5.
            (user_data / "ads.settings").write_bytes(before["ads.settings"])
    assert {name: (defaults / name).read_bytes() for name in expected_files} == before
