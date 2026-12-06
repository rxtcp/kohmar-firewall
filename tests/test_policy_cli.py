import contextlib
import os
import pathlib
import sqlite3
import subprocess
import sys
import tempfile

ads, probe = sys.argv[1:]

with tempfile.TemporaryDirectory() as directory:
    directory = pathlib.Path(directory)
    env = os.environ | {"QT_QPA_PLATFORM": "unavailable-for-headless-test", "QT_FORCE_STDERR_LOGGING": "1"}
    generated = directory / "generated.sqlite"
    initialized = subprocess.run([ads, "--initialize-policy", generated], cwd=directory, env=env,
                                 text=True, capture_output=True, timeout=5)
    assert initialized.returncode == 0, initialized.stderr
    with contextlib.closing(sqlite3.connect(generated)) as connection, connection:
        assert connection.execute("PRAGMA user_version").fetchone() == (1,)
        assert connection.execute("SELECT COUNT(*) FROM rule").fetchone() == (0,)
        connection.execute("PRAGMA user_version=65535")
    future = generated.read_bytes()
    for action in ("--check-policy", "--initialize-policy"):
        unsupported = subprocess.run([ads, action, generated], cwd=directory, env=env,
                                     text=True, capture_output=True, timeout=5)
        assert unsupported.returncode == 1, (action, unsupported.stderr)
        assert "Unsupported saved policy schema version 65535" in unsupported.stderr, unsupported.stderr
        assert generated.read_bytes() == future

    database = directory / "policy.sqlite"
    with contextlib.closing(sqlite3.connect(database)) as connection, connection:
        connection.execute(
            "CREATE TABLE rule (id_rule INTEGER PRIMARY KEY, in_out INTEGER, ip_src TEXT, "
            "ip_dest TEXT, port_src INTEGER, port_dest INTEGER, proto INTEGER, action INTEGER, "
            "dest_name TEXT, src_name TEXT, priority INTEGER)"
        )
        connection.executemany(
            "INSERT INTO rule VALUES (?, 1, '-', '-', -1, ?, 1, 0, '-', '-', ?)",
            [(9, 443, 1), (2, 80, 2), (5, 8080, 1)],
        )
    previous = database.read_bytes()
    database.chmod(0o444)
    alias = directory / "policy-alias.sqlite"
    alias.symlink_to(database.name)

    validation = subprocess.run([ads, "--check-policy", database], cwd=directory, env=env,
                                text=True, capture_output=True, timeout=5)
    assert validation.returncode == 0, (validation.stdout, validation.stderr)

    checked = subprocess.run([probe, "--check-policy", database], cwd=directory,
                             env=env | {"KOHMAR_POLICY_FIXTURE": "reject"},
                             text=True, capture_output=True, timeout=5)
    assert checked.returncode == 0, (checked.stdout, checked.stderr)
    assert checked.stdout.splitlines() == ["snapshots 0", "rules"], checked.stdout

    for mode, status, snapshots, rule_ids in (
        ("accept", 0, 1, " 5 9 2"),
        ("lost", 0, 2, " 5 9 2"),
        ("reject", 1, 1, ""),
        ("pending", 1, 2, ""),
    ):
        loaded = subprocess.run([probe, "--load-policy", alias], cwd=directory,
                                env=env | {"KOHMAR_POLICY_FIXTURE": mode},
                                text=True, capture_output=True, timeout=5)
        assert loaded.returncode == status, (mode, loaded.stdout, loaded.stderr)
        assert loaded.stdout.splitlines() == [f"snapshots {snapshots}", f"rules{rule_ids}"], loaded.stdout
        if mode == "reject":
            assert "The kernel rejected the saved firewall policy." in loaded.stderr, loaded.stderr
        if mode == "pending":
            assert "Saved firewall policy is awaiting synchronization." in loaded.stderr, loaded.stderr
        assert database.read_bytes() == previous
