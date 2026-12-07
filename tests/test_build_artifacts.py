import pathlib
import shlex
import subprocess
import sys
import tempfile
import shutil


def check_som_package(qmake, make, compiler, *qmake_spec):
    source = pathlib.Path(__file__).resolve().parents[1] / "SOM"
    with tempfile.TemporaryDirectory(prefix="som-qmake-") as directory:
        build = pathlib.Path(directory)
        subprocess.run(
            [qmake, source / "SOM.pro", *qmake_spec, f"QMAKE_CXX={compiler}", f"QMAKE_LINK={compiler}"],
            cwd=build, check=True,
        )
        subprocess.run([make, "-j2"], cwd=build, check=True)
        assert (build / "SOM").is_file()
        for name in ("flow.samples", "toRecognize.dat"):
            assert (build / name).read_bytes() == (source / name).read_bytes(), name


def check_ads_package(qmake, make, compiler, *qmake_spec):
    source = pathlib.Path(__file__).resolve().parents[1] / "ADS"
    with tempfile.TemporaryDirectory(prefix="ads-qmake-") as directory:
        build = pathlib.Path(directory)
        qmake_args = shlex.join([*qmake_spec, f"QMAKE_CXX={compiler}", f"QMAKE_LINK={compiler}"])
        subprocess.run([make, "-C", source, f"QMAKE={qmake}", f"BUILD_DIR={build}",
                        f"QMAKE_ARGS={qmake_args}", "-j2"],
                       check=True)
        assert (build / "ADS").is_file()
        for name in ("ads.settings", "flow.samples", "ssh.samples"):
            assert (build / "ads-data" / name).read_bytes() == (source / "assets" / name).read_bytes(), name
        subprocess.run([build / "ADS", "--check-policy", build / "ads-data/db_firewall.sqlite"],
                       cwd=build, check=True, timeout=10)


def check_cleanup_scope():
    source = pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="kohmar-clean-") as directory:
        scratch = pathlib.Path(directory)
        for component, artifact in (("ADS", "ADS"), ("SOM", "SOM"), ("drvctl", "ads_drvctl"),
                                    ("netfilter", "ads_netfilter.ko")):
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
        "ADS", "pst_demo", "test_ads", "test_ads_policy", "test_ads_training",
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
    operations = {"som": check_som_package, "ads": check_ads_package, "clean": check_cleanup_scope,
                  "coverage": check_coverage_manifests}
    operations[sys.argv[1]](*sys.argv[2:])
