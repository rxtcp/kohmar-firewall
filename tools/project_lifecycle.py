import argparse
import fcntl
import json
import os
from pathlib import Path
import select
import signal
import stat
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
RUNTIME_DIRECTORY = Path("/run/kohmar-firewall-session")
KERNEL_MODULE = Path("/sys/module/ads_netfilter")


def parse_args(argv):
    parser = argparse.ArgumentParser(description="Manage an ADS and ads_netfilter session.")
    commands = parser.add_subparsers(dest="action", required=True)
    start = commands.add_parser("start", prog="start.sh", description="Start the module and run adsd in the foreground.")
    start.add_argument("--bin-dir", type=Path, default=ROOT / "build/device", help="directory with adsd, ADS and ads_drvctl")
    start.add_argument("--stop-on-eof", action="store_true", help=argparse.SUPPRESS)
    configuration = start.add_mutually_exclusive_group()
    configuration.add_argument("--config", type=Path, help="absolute administrative controller config path")
    configuration.add_argument("--lab-config-dir", type=Path, default=ROOT / "drvctl",
                               help="directory with module.conf for lab mode (default: drvctl/)")
    start.add_argument("--database", type=Path, help="select the ADS policy database")
    start.add_argument("--device-config", type=Path, default=os.environ.get("KOHMAR_DEVICE_CONFIG"),
                       help="adsd HTTPS configuration (or KOHMAR_DEVICE_CONFIG)")
    commands.add_parser("stop", prog="stop.sh", description="Stop the adsd session and unload its kernel module.")
    return parser.parse_args(argv)


def lock(file, blocking=True):
    try:
        fcntl.flock(file, fcntl.LOCK_EX if blocking else fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    return True


def stop_requested(request_lock):
    if not lock(request_lock, blocking=False):
        return True
    fcntl.flock(request_lock, fcntl.LOCK_UN)
    return False


def unload(state):
    if state.exists():
        command, directory = json.loads(state.read_text())
        subprocess.run(command, cwd=directory, check=True, start_new_session=True)
        state.unlink()


def run_daemon(command, directory, request_lock, interrupted):
    if interrupted() or stop_requested(request_lock):
        return 0
    with subprocess.Popen(command, cwd=directory, start_new_session=True) as ads:
        while not interrupted() and not stop_requested(request_lock):
            try:
                status = ads.wait(timeout=0.2)
            except subprocess.TimeoutExpired:
                continue
            return status if status >= 0 else 128 - status
        ads.terminate()
        try:
            ads.wait(timeout=120)
        except subprocess.TimeoutExpired:
            print("adsd did not exit after SIGTERM. Sending SIGKILL.", file=sys.stderr)
            ads.kill()
            ads.wait()
    return 0


def check_binaries(directory):
    for name in ("adsd", "ADS", "ads_drvctl"):
        binary = directory / name
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise RuntimeError(f"Executable not found: {binary}. Build kohmar_session or set --bin-dir.")


def start(args, request_lock, state):
    if state.exists() or KERNEL_MODULE.exists():
        raise RuntimeError("ads_netfilter is already loaded or awaiting cleanup. Stop the active session first.")

    directory = args.bin_dir.resolve()
    check_binaries(directory)
    ads = directory / "ADS"
    controller = directory / "ads_drvctl"
    daemon = directory / "adsd"

    if args.config is not None:
        if not args.config.is_absolute():
            raise RuntimeError("--config requires an absolute path.")
        controller_directory = Path("/")
        start_args = ["--config", str(args.config)]
        stop_args = []
    else:
        controller_directory = args.lab_config_dir.resolve()
        start_args = stop_args = ["--lab"]

    configured = subprocess.run(
        [controller, "policy-database", *start_args], cwd=controller_directory,
        check=True, stdout=subprocess.PIPE, start_new_session=True,
    ).stdout.removesuffix(b"\n")
    database = args.database.resolve() if args.database is not None else None
    if configured:
        loader_database = (controller_directory / os.fsdecode(configured)).resolve()
        if database is not None and database != loader_database:
            raise RuntimeError("--database differs from policy_database in the module configuration.")
        database = loader_database

    daemon_command = [daemon]
    if database is not None:
        subprocess.run([ads, "--check-policy", database], cwd=directory, check=True, start_new_session=True)
        daemon_command.extend(("--database", database))

    if args.device_config is not None:
        daemon_command.extend(("--device-config", args.device_config.resolve()))

    shutdown = False

    def request_shutdown(_number, _frame):
        nonlocal shutdown
        shutdown = True

    # The unprivileged IDE process owns the other end of the pipe. Closing it
    # also works when it cannot send a signal to this privileged child.
    def interrupted():
        return shutdown or (args.stop_on_eof and bool(select.select([0], [], [], 0)[0]) and not os.read(0, 1))

    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, request_shutdown)

    if interrupted() or stop_requested(request_lock):
        return 0

    # Prepare the stop command before loading the module. Publish it only after the
    # controller confirms startup so this session cannot claim an existing module.
    stop_command = [str(controller), "stop", *stop_args]
    prepared_state = state.with_suffix(".pending")
    prepared_state.write_text(json.dumps([stop_command, str(controller_directory)]))
    try:
        subprocess.run([controller, "start", *start_args], cwd=controller_directory, check=True, start_new_session=True)
        try:
            prepared_state.replace(state)
        except OSError:
            subprocess.run(stop_command, cwd=controller_directory, check=True, start_new_session=True)
            raise
    finally:
        prepared_state.unlink(missing_ok=True)

    try:
        return run_daemon(daemon_command, directory, request_lock, interrupted)
    finally:
        unload(state)


def run(args):
    try:
        RUNTIME_DIRECTORY.mkdir(mode=0o700, exist_ok=True)
        directory = RUNTIME_DIRECTORY.lstat()
        if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.geteuid()
                or stat.S_IMODE(directory.st_mode) != 0o700):
            raise RuntimeError(f"Expected a private runtime directory: {RUNTIME_DIRECTORY}")
        state = RUNTIME_DIRECTORY / "module.json"
        request = RUNTIME_DIRECTORY / "stop.lock"
        session = RUNTIME_DIRECTORY / "session.lock"
        with request.open("a") as request_lock, session.open("a") as session_lock:
            if args.action == "stop":
                # The launcher observes this lock, waits for adsd, then releases the session.
                lock(request_lock)
                lock(session_lock)
                unload(state)
                return 0
            if not lock(session_lock, blocking=False) or not lock(request_lock, blocking=False):
                raise RuntimeError("An ADS session is already running or stopping.")
            fcntl.flock(request_lock, fcntl.LOCK_UN)
            return start(args, request_lock, state)
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f"Could not {args.action} kohmar-firewall: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    arguments = parse_args(sys.argv[1:])
    if os.geteuid() != 0:
        sys.exit(f"Run {arguments.action}.sh with root privileges to manage the kernel module and capture devices.")
    sys.exit(run(arguments))
