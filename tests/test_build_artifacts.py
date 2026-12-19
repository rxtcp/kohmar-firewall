import pathlib
import subprocess
import sys
import tempfile
import shutil


def check_cleanup_scope():
    source = pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="kohmar-clean-") as directory:
        scratch = pathlib.Path(directory)
        for component, artifact in (("drvctl", "ads_drvctl"), ("netfilter", "ads_netfilter.ko")):
            build = scratch / component
            build.mkdir()
            script = build / "CLEAN.sh"
            shutil.copyfile(source / component / script.name, script)
            (build / artifact).touch()
            (build / "object.o").touch()
            (scratch / "object.o").touch()
            (build / "keep.o").mkdir()
            (build / "keep.o" / "keep.txt").touch()
            subprocess.run(["sh", script], cwd=scratch, check=True)
            assert not (build / artifact).exists()
            assert not (build / "object.o").exists()
            assert (scratch / "object.o").is_file()
            assert (build / "keep.o" / "keep.txt").is_file()


def check_coverage_manifests(directory, current, *configurations):
    build = pathlib.Path(directory)
    binaries_by_config = {}
    required = {
        "ADS", "adsd", "som_demo", "pst_demo", "test_device_link", "test_device_commands", "test_ads_models", "test_headless_client",
        "test_common", "test_common_sockets", "test_packet_ring", "test_receiver", "test_receiver_tcp",
        "test_receiver_capture", "test_sqlite_policy", "test_netlink_transport",
    }
    for config in configurations or ("",):
        suffix = f"-{config}" if config else ""
        manifest = build / f"llvm-coverage-objects{suffix}.txt"
        paths = {pathlib.Path(line) for line in manifest.read_text().splitlines() if line}
        names = {path.name for path in paths}
        assert required <= names, manifest
        assert "kohmar-reader" not in names, manifest
        if config:
            assert all(path.parent.name == config for path in paths), manifest
        if not config or config == current:
            assert all(path.is_file() for path in paths), manifest
        assert not any(paths & earlier for earlier in binaries_by_config.values()), manifest
        binaries_by_config[config] = paths


if __name__ == "__main__":
    operations = {"clean": check_cleanup_scope, "coverage": check_coverage_manifests}
    operations[sys.argv[1]](*sys.argv[2:])
