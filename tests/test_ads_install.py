import os
import contextlib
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
    assert {file.name for file in defaults.iterdir() if file.is_file()} == expected_files
    assert (defaults / "tools" / "dataset_evaluation.py").is_file()
    assert (defaults / "tools" / "benchmark_pcap.py").is_file()
    before = {name: (defaults / name).read_bytes() for name in expected_files}
    # Run the production entry point with only the capture and Netlink sockets stubbed.
    installed_probe = binaries / "test_ads_startup"
    shutil.copy2(probe, installed_probe)
    data_home = work / "user-data"
    user_data = data_home / "ADS"
    env = os.environ | {"XDG_DATA_HOME": str(data_home)}
    env.setdefault("QT_QPA_PLATFORM", "offscreen")
    blocked = work / "blocked"
    blocked.touch()
    result = subprocess.run([installed_probe, "--experiments"], cwd=work, text=True, capture_output=True,
                            timeout=8, env=env | {"XDG_DATA_HOME": str(blocked)})
    assert result.returncode == 0, (result.stdout, result.stderr)
    for launch in range(3):
        if launch == 2:
            shutil.copyfile(defaults / "readerd.conf", work / "readerd.conf")
        result = subprocess.run([installed_probe], cwd=work, text=True, capture_output=True, timeout=8, env=env)
        assert result.returncode == 0, (result.stdout, result.stderr)
        assert "visible main window with 15x15 SOM grid" in result.stdout
        overrides = {"readerd.conf"} if launch == 2 else set()
        assert not any((work / name).exists() for name in expected_files - overrides)
        assert expected_files <= {file.name for file in user_data.iterdir()}
        assert "tcp_anomaly_depth=5" in (user_data / "ads.settings").read_text()
        assert not list(user_data.glob("*.dot"))
        assert not (user_data / "icon.png").exists()
        assert (user_data / "readerd.conf").read_bytes() == before["readerd.conf"]
        with contextlib.closing(sqlite3.connect(user_data / "db_firewall.sqlite")) as db, db:
            assert db.execute("PRAGMA quick_check").fetchone() == ("ok",)
            assert db.execute("SELECT COUNT(*) FROM rule").fetchone() == (0,)
            assert db.execute("SELECT COUNT(*) FROM dns_group").fetchone() is not None
            db.execute("CREATE TABLE IF NOT EXISTS install_test (saved_value TEXT)")
            if launch == 0:
                db.execute("INSERT INTO install_test VALUES ('preserved')")
            else:
                assert db.execute("SELECT saved_value FROM install_test").fetchall() == [("preserved",)]
        if launch < 2:
            # The GUI probe expects depth 3 on entry and verifies the change to 5.
            (user_data / "ads.settings").write_bytes(before["ads.settings"])

    headless = env | {
        "QT_QPA_PLATFORM": "unavailable-for-headless-test",
        "QT_FORCE_STDERR_LOGGING": "1",
    }
    database = user_data / "db_firewall.sqlite"
    previous = database.read_bytes()
    absent = work / "absent.sqlite"
    result = subprocess.run([binaries / "ADS", "--check-policy", database], cwd=work,
                            text=True, capture_output=True, timeout=8, env=headless)
    assert result.returncode == 0, (result.stdout, result.stderr)
    result = subprocess.run([binaries / "ADS", "--check-policy", absent], cwd=work,
                            text=True, capture_output=True, timeout=8, env=headless)
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert "Cannot open saved policy" in result.stderr, result.stderr
    for args, diagnostic in (
        (["--load-policy", database, "extra"], "Usage: ADS --load-policy"),
        (["--load-policy", absent], "Cannot open saved policy"),
        (["--load-policy", database], "The kernel did not confirm the saved firewall policy."),
        (["--load-policy"], "The kernel did not confirm the saved firewall policy."),
    ):
        result = subprocess.run([installed_probe, *args], cwd=work, text=True, capture_output=True,
                                timeout=8, env=headless)
        assert result.returncode == 1, (result.stdout, result.stderr)
        assert diagnostic in result.stderr, (args, result.stderr)
    assert not absent.exists()
    assert database.read_bytes() == previous

    # A database in an unrelated working directory is not an ADS override.
    unrelated = work / "unrelated"
    unrelated.mkdir()
    (unrelated / "db_firewall.sqlite").write_text("not the selected database")
    result = subprocess.run([installed_probe, "--load-policy"], cwd=unrelated, text=True,
                            capture_output=True, timeout=8, env=headless)
    assert "The kernel did not confirm the saved firewall policy." in result.stderr, result.stderr

    # A partial source-tree override uses the template without seeding a second database.
    source = work / "source" / "ADS"
    assets = source / "assets"
    assets.mkdir(parents=True)
    (source / "readerd.conf").write_bytes(before["readerd.conf"])
    template = assets / "db_firewall.sqlite"
    template.write_bytes(before[template.name])
    source_home = work / "source-data"
    source_env = env | {"XDG_DATA_HOME": str(source_home)}
    result = subprocess.run([installed_probe], cwd=source, text=True, capture_output=True,
                            timeout=8, env=source_env)
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert "visible main window with 15x15 SOM grid" in result.stdout
    assert (source_home / "ADS" / "ads.settings").is_file()
    assert not (source_home / "ADS" / template.name).exists()

    legacy = source.parent / "Common" / template.name
    legacy.parent.mkdir()
    legacy.write_text("invalid legacy database")
    result = subprocess.run([installed_probe, "--load-policy"], cwd=source, text=True,
                            capture_output=True, timeout=8, env=headless)
    assert "Invalid saved policy" in result.stderr and str(legacy) in result.stderr, result.stderr

    local = source / template.name
    local.write_bytes(before[local.name])
    result = subprocess.run([installed_probe, "--load-policy"], cwd=source, text=True,
                            capture_output=True, timeout=8, env=headless)
    assert "The kernel did not confirm the saved firewall policy." in result.stderr, result.stderr
    result = subprocess.run([installed_probe, "--load-policy", legacy], cwd=source, text=True,
                            capture_output=True, timeout=8, env=headless)
    assert "Invalid saved policy" in result.stderr and str(legacy) in result.stderr, result.stderr

    for args, diagnostic in (
        (["--database"], "Usage: ADS --database"),
        (["--database", database, "extra"], "Usage: ADS --database"),
        (["--database", absent], "Cannot open saved policy"),
    ):
        result = subprocess.run([installed_probe, *args], cwd=work, text=True, capture_output=True,
                                timeout=8, env=env | {"QT_FORCE_STDERR_LOGGING": "1"})
        assert result.returncode == 1, (args, result.stdout, result.stderr)
        assert diagnostic in result.stderr, (args, result.stderr)
    assert not absent.exists()
    assert database.read_bytes() == previous

    unavailable_home = work / "not-a-directory"
    unavailable_home.touch()
    result = subprocess.run(
        [installed_probe], cwd=work, text=True, capture_output=True, timeout=8,
        env=env | {"XDG_DATA_HOME": str(unavailable_home), "QT_FORCE_STDERR_LOGGING": "1"},
    )
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert "Cannot create the ADS data directory" in result.stderr, result.stderr

    standalone = work / "standalone"
    standalone.mkdir()
    unpacked = standalone / installed_probe.name
    shutil.copy2(installed_probe, unpacked)
    result = subprocess.run(
        [unpacked], cwd=standalone, text=True, capture_output=True, timeout=8,
        env=env | {"QT_FORCE_STDERR_LOGGING": "1"},
    )
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert "Cannot find the ADS runtime data directory" in result.stderr, result.stderr

    for name in expected_files:
        shutil.copy2(defaults / name, standalone / name)
    selected_database = standalone / "explicit.sqlite"
    shutil.copy2(defaults / "db_firewall.sqlite", selected_database)
    result = subprocess.run(
        [unpacked, "--database", selected_database], cwd=standalone, text=True, capture_output=True,
        timeout=8, env=env,
    )
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert "visible main window with 15x15 SOM grid" in result.stdout
    with contextlib.closing(sqlite3.connect(selected_database)) as db:
        assert db.execute("SELECT COUNT(*) FROM rule").fetchone() == (0,)
    assert (standalone / "db_firewall.sqlite").read_bytes() == before["db_firewall.sqlite"]
    assert {name: (defaults / name).read_bytes() for name in expected_files} == before
