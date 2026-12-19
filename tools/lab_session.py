"""Own the local Compose project and, optionally, one privileged device session."""
import argparse
import fcntl
import hashlib
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

# The shell entry points run Python in isolated mode, including from other directories.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import lab_credentials
import project_lifecycle

ROOT = project_lifecycle.ROOT


def parse_args(argv):
    action = argv[0]
    parser = argparse.ArgumentParser(prog=f"{action}.sh", description="Manage the local Kohmar lab.",
                                     epilog=f"For a standalone device: sudo ./{action}.sh device --help")
    parser.add_argument("mode", choices=("lab", "web"), default="lab", nargs="?",
                        help="lab runs Docker and adsd (default); web runs Docker only")
    if action == "start":
        parser.add_argument("--open-browser", action="store_true", help="open the HTTPS UI when the server is ready")
        parser.add_argument("--polkit", action="store_true", help="use a graphical authorization prompt for adsd")
        parser.add_argument("--bin-dir", type=Path, default=ROOT / "build/device",
                            help="directory with adsd, ADS and ads_drvctl")
        parser.add_argument("--database", type=Path, help="existing lab policy database")
    return parser.parse_args(argv[1:])


def run_until_stopped(command, stopping, *, device=False, env=None):
    if stopping():
        return 0
    # sudo reads the password from the controlling terminal, not the control pipe.
    with subprocess.Popen(command, env=env, stdin=subprocess.PIPE if device else None,
                          start_new_session=command[0] != "sudo") as process:
        while process.poll() is None:
            if stopping():
                if device:
                    # The device launcher waits for adsd and unloads the module before it exits.
                    process.stdin.close()
                else:
                    try:
                        os.killpg(process.pid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass  # The command exited between poll and killpg.
                break
            time.sleep(0.2)
        return process.wait()


class Lab:
    def __init__(self, directory):
        self.directory = directory
        self.credentials = directory / "credentials"
        self.owner = directory / "session"
        self.port = int(os.environ.get("KOHMAR_WEB_PORT", "9443"))
        if not 1 <= self.port <= 65535:
            raise ValueError("KOHMAR_WEB_PORT must be between 1 and 65535")
        # A separate Compose namespace keeps deployed services and unrelated checkouts intact.
        project = "kohmar-lab-" + hashlib.sha256(os.fsencode(directory)).hexdigest()[:12]
        self.compose = ["docker", "compose", "-f", str(ROOT / "web/compose.yaml"), "--project-name", project]
        self.environment = os.environ | {"KOHMAR_WEB_CREDENTIALS": str(self.credentials),
                                         "KOHMAR_WEB_PORT": str(self.port), "KOHMAR_WEB_BIND": "127.0.0.1"}

    def down(self):
        if self.owner.exists():
            subprocess.run([*self.compose, "down"], env=self.environment, check=True, start_new_session=True)
            self.owner.unlink()

    def device_command(self, args):
        binaries = args.bin_dir.resolve()
        project_lifecycle.check_binaries(binaries)
        module = ROOT / "netfilter/ads_netfilter.ko"
        if not module.is_file():
            print("Building the lab module for the running kernel (make -C netfilter).", flush=True)
            subprocess.run(["make", "-C", module.parent], check=True)
            if not module.is_file():
                raise RuntimeError(f"Missing module after build: {module}")
        elevation = "pkexec" if args.polkit or not sys.stdin.isatty() else "sudo"
        command = [elevation, "/usr/bin/python3", "-I", ROOT / "tools/project_lifecycle.py",
                   "start", "--stop-on-eof", "--bin-dir", binaries,
                   "--lab-config-dir", ROOT / "tools/clion", "--device-config", self.credentials / "device.json"]
        if args.database:
            command.extend(["--database", args.database.resolve()])
        return command

    def start(self, args, stopping):
        command = self.device_command(args) if args.mode == "lab" else None
        if self.owner.exists():
            raise RuntimeError("Cleanup pending. Run ./stop.sh before starting again.")
        running = subprocess.run([*self.compose, "ps", "-aq"], env=self.environment, check=True,
                                 stdout=subprocess.PIPE, start_new_session=True)
        if running.stdout.strip():
            raise RuntimeError("The lab Compose project already has containers. Refusing to take ownership.")
        lab_credentials.provision(self.credentials, self.port)
        if stopping():
            return 0
        self.owner.write_text(args.mode)
        try:
            status = run_until_stopped([*self.compose, "up", "--build", "-d", "--wait", "--wait-timeout", "180"],
                                       stopping, env=self.environment)
            if stopping():
                return 0
            if status:
                raise RuntimeError(f"Docker Compose startup failed ({status})")
            address = f"https://127.0.0.1:{self.port}"
            print(f"Kohmar Web: {address}  Login: operator\n"
                  f"Password file: {self.credentials / 'operator-password'}", flush=True)
            if args.open_browser:
                try:
                    subprocess.run(["xdg-open", address], check=True, timeout=10)
                except (OSError, subprocess.SubprocessError) as error:
                    print(f"Open {address} in your browser. Could not open it automatically: {error}", file=sys.stderr)
            if command:
                print("Starting local adsd. Authorize the device session when prompted.", flush=True)
                return run_until_stopped(command, stopping, device=True)
            while not stopping():
                time.sleep(0.2)
            return 0
        finally:
            self.down()

    def run(self, action, args):
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = self.directory.stat()
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise RuntimeError(f"Expected a private lab directory (0700): {self.directory}")
        # A web-only stop must not signal a combined launch, even before Compose
        # ownership has been established or while the module is being built.
        with (self.directory / "lab.lock").open("a") as combined:
            exclusive = (action, args.mode) in (("start", "lab"), ("stop", "web"))
            if exclusive and not project_lifecycle.lock(combined, False):
                raise RuntimeError("The lab is busy. Use ./stop.sh lab to stop a combined session.")
            return self.manage_session(action, args)

    def manage_session(self, action, args):
        with (self.directory / "stop.lock").open("a") as request, (self.directory / "session.lock").open("a") as session:
            if action == "stop":
                if args.mode == "web" and self.owner.exists() and self.owner.read_text() != "web":
                    raise RuntimeError("Use ./stop.sh lab to stop the combined session.")
                project_lifecycle.lock(request)
                project_lifecycle.lock(session)
                self.down()
                return 0
            # A duplicate launch must never acquire the active owner's stop lock.
            if not project_lifecycle.lock(session, False) or not project_lifecycle.lock(request, False):
                raise RuntimeError("Another lab session is already running or stopping.")
            fcntl.flock(request, fcntl.LOCK_UN)
            interrupted = False

            def shutdown(_number, _frame):
                nonlocal interrupted
                interrupted = True

            for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                signal.signal(number, shutdown)
            return self.start(args, lambda: interrupted or project_lifecycle.stop_requested(request))


if __name__ == "__main__":
    arguments = parse_args(sys.argv[1:])
    try:
        location = Path(os.environ.get("KOHMAR_LAB_DIR", Path.home() / ".config/kohmar-firewall/lab"))
        sys.exit(Lab(location.resolve()).run(sys.argv[1], arguments))
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        sys.exit(f"Could not {sys.argv[1]} Kohmar lab: {error}")
