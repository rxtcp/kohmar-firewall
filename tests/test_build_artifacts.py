import pathlib
import subprocess
import sys
import tempfile


def check_som_package(qmake, make, compiler):
    source = pathlib.Path(__file__).resolve().parents[1] / "SOM"
    with tempfile.TemporaryDirectory(prefix="som-qmake-") as directory:
        build = pathlib.Path(directory)
        subprocess.run(
            [qmake, source / "SOM.pro", f"QMAKE_CXX={compiler}", f"QMAKE_LINK={compiler}"],
            cwd=build, check=True,
        )
        subprocess.run([make, "-j2"], cwd=build, check=True)
        assert (build / "SOM").is_file()
        for name in ("flow.samples", "toRecognize.dat"):
            assert (build / name).read_bytes() == (source / name).read_bytes(), name


def check_coverage_manifests(directory, current, *configurations):
    build = pathlib.Path(directory)
    binaries_by_config = {}
    for config in configurations or ("",):
        suffix = f"-{config}" if config else ""
        manifest = build / f"llvm-coverage-objects{suffix}.txt"
        paths = {pathlib.Path(line) for line in manifest.read_text().splitlines() if line}
        assert {"ADS", "test_ads", "test_common", "pst_demo"} <= {path.name for path in paths}, manifest
        if config:
            assert all(path.parent.name == config for path in paths), manifest
        if not config or config == current:
            assert all(path.is_file() for path in paths), manifest
        assert not any(paths & earlier for earlier in binaries_by_config.values()), manifest
        binaries_by_config[config] = paths


if __name__ == "__main__":
    operations = {"som": check_som_package, "coverage": check_coverage_manifests}
    operations[sys.argv[1]](*sys.argv[2:])
