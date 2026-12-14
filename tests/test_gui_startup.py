import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

binary = pathlib.Path(sys.argv[1]).resolve()
fixture_type = sys.argv[2]

with tempfile.TemporaryDirectory() as directory:
    root = pathlib.Path(directory)
    path = root
    runtime = root / "runtime"
    runtime.mkdir()
    probe = runtime / binary.name
    shutil.copy2(binary, probe)
    binary = probe
    if fixture_type == "ads":
        shutil.copytree(sys.argv[3], runtime / "ads-data", ignore=shutil.ignore_patterns("icon.png"))
        tools = pathlib.Path(sys.argv[3]).parent / "ads-tools"
        shutil.copytree(tools, runtime / "ads-tools")
        common = path / "Common"
        common.mkdir()
        shutil.copyfile(pathlib.Path(__file__).resolve().parents[1] / "ADS" / "assets" / "db_firewall.sqlite",
                        common / "db_firewall.sqlite")
        path = path / "ADS"
        path.mkdir()
        for protocol in ("http", "ftp", "https", "ssh", "telnet", "common"):
            (path / f"{protocol}.samples").write_text("12121212\n21212121\n")
        (path / "flow.samples").write_text("8\n25 0 0 0 0 0 0 0 0\n")
        (path / "ads.settings").write_text(
            "tcp_anomaly_depth=3\n"
            "tcp_anomaly_limit=40\n"
            "tcp_generate_rules=false\n"
            "tcp_drop_ports=2\n"
            "flow_packs_max_count=20\n"
            "flow_min_count_packs_in_conn=0\n"
            "flow_anomaly_limit=21\n"
            "flow_generate_rules=false\n"
        )
    else:
        for name in ("flow.samples", "toRecognize.dat"):
            shutil.copyfile(pathlib.Path(sys.argv[3]) / name, runtime / name)

    env = os.environ | {"XDG_DATA_HOME": str(root / "state")}
    env.setdefault("QT_QPA_PLATFORM", "offscreen")
    result = subprocess.run([binary], cwd=path, text=True, capture_output=True, timeout=8, env=env)
    if result.returncode != 0 or "visible main window with 15x15 SOM grid" not in result.stdout:
        sys.exit(f"{binary.name} exited with {result.returncode}\n{result.stdout}\n{result.stderr}")

    if fixture_type == "ads":
        blocked = root / "blocked"
        blocked.touch()
        offline = subprocess.run([binary, "--experiments"], cwd=path, text=True, capture_output=True,
                                 timeout=8, env=env | {"XDG_DATA_HOME": str(blocked)})
        if offline.returncode != 0:
            sys.exit(f"experiments exited with {offline.returncode}\n{offline.stdout}\n{offline.stderr}")
        expected = (
            "tcp_anomaly_depth=5\n"
            "tcp_anomaly_limit=56\n"
            "tcp_generate_rules=true\n"
            "tcp_drop_ports=3\n"
            "flow_packs_max_count=80\n"
            "flow_min_count_packs_in_conn=0\n"
            "flow_anomaly_limit=37\n"
            "flow_generate_rules=true\n"
            "tcp_feedback=2\nsom_iterations=150\nsom_rate=0.1\nsom_radius=4\n"
        )
        stored = (path / "ads.settings").read_text()
        if stored != expected:
            sys.exit(f"unexpected persisted ADS settings\n{stored}")
