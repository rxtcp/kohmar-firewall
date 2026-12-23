"""Exercise the isolated Compose service with temporary data and TLS credentials."""

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
from http.cookiejar import CookieJar
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import ssl
import subprocess
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import build_opener, HTTPCookieProcessor, HTTPSHandler, Request
from uuid import uuid4

from serve_fixture import generate, ROOT

LEGACY_JOB = "053dc162-254d-4094-b536-31ec5cc9593a"
LEGACY_COMMAND = "a22abca6-743a-4b79-b9ad-ce86bd4e9a1d"
NEXT_LEGACY_COMMAND = "13f54e85-8e17-4b9f-96d2-8d9533894e6d"


def open_url(client, url, *, data=None, headers=None, timeout=10):
    with client.open(Request(url, data=data, headers=headers or {}), timeout=timeout) as response:
        return response.read()


def expect_http_error(status, client, url, **kwargs):
    try:
        open_url(client, url, **kwargs)
    except HTTPError as error:
        assert error.code == status, error
        error.close()
    else:
        raise AssertionError(f"Expected HTTP {status} for {url}")


def multipart(options, files):
    boundary = uuid4().hex
    body = bytearray()
    for name, value in [("options", json.dumps(options)), *(("path", filename) for filename in files)]:
        body.extend(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode())
    for filename, contents in files.items():
        body.extend(f'--{boundary}\r\nContent-Disposition: form-data; name="file"; '
                    f'filename="{filename}"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode())
        body.extend(contents)
        body.extend(b"\r\n")
    body.extend(f"--{boundary}--\r\n".encode())
    return bytes(body), f"multipart/form-data; boundary={boundary}"


def experiment(client, base, csrf, options, files):
    endpoint = base + "/api/experiments"
    body, media_type = multipart(options, files)
    headers = csrf | {"Content-Type": media_type}
    job = json.loads(open_url(client, endpoint, data=body, headers=headers))
    deadline = time.monotonic() + 60
    while job["status"] in {"queued", "running"} and time.monotonic() < deadline:
        time.sleep(0.25)
        job = json.loads(open_url(client, f'{endpoint}/{job["id"]}'))
    assert job["status"] == "complete", job
    return job["id"]


def seed_previous_installation(compose):
    frame = json.loads((ROOT / "contracts/v1/exchange.json").read_bytes())
    boot = frame["boot_id"]
    legacy = {key: frame[key] for key in ("device_id", "boot_id", "snapshot", "capabilities")}
    legacy["acknowledgements"] = {boot: 3}
    legacy["last_contact"] = frame["observed_at"]
    legacy["events"] = [event | {"boot_id": boot} for event in frame["events"]]
    now = datetime.now(timezone.utc)
    legacy["commands"] = {
        command_id: {"command_id": command_id, "device_id": "lab", "operator": "fixture",
                     "type": "policy_sync", "created_at": now.isoformat(),
                     "expires_at": (now + timedelta(minutes=5)).isoformat(), "status": "queued", "parameters": {}}
        for command_id in (LEGACY_COMMAND, NEXT_LEGACY_COMMAND)
    }
    job = {"id": LEGACY_JOB, "status": "complete", "created_at": frame["observed_at"],
           "options": {"mode": "import"}, "inputs": []}
    seed = {
        "devices/lab.json": json.dumps(legacy),
        "devices/other.json": json.dumps({
            "commands": {LEGACY_COMMAND: legacy["commands"][LEGACY_COMMAND] | {"device_id": "other"}},
        }),
        f"experiments/fixture/{LEGACY_JOB}/job.json": json.dumps(job),
        f"experiments/fixture/{LEGACY_JOB}/files/legacy.json": '{"retained":true}',
    }
    compose("run", "--rm", "--no-deps", "-T", "--entrypoint", "python3", "web", "-c", """
import json
from pathlib import Path
import sys
for name, contents in json.load(sys.stdin).items():
    path = Path('/var/lib/kohmar-web') / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(contents)
""", input=json.dumps(seed))


def check(compose, directory):
    def base_url():
        output = compose("port", "web", "9443", capture_output=True).stdout.strip()
        return f"https://{output}"

    def api_client(identity=None):
        context = ssl.create_default_context(cafile=directory / "ca.pem")
        if identity:
            context.load_cert_chain(directory / f"{identity}.pem", directory / f"{identity}.key")
        return build_opener(HTTPSHandler(context=context), HTTPCookieProcessor(CookieJar()))

    seed_previous_installation(compose)
    compose("up", "--detach", "--wait", "--wait-timeout", "180")
    compose("exec", "-T", "web", "python3", "-c", "import os; from pathlib import Path; "
            "assert os.geteuid() != 0; assert os.statvfs('/').f_flag & os.ST_RDONLY; "
            "assert int(Path('/proc/self/status').read_text().split('CapEff:')[1].split()[0], 16) == 0; "
            "assert not Path('/dev/ads_drv_setup').exists(); assert not Path('/var/run/docker.sock').exists(); "
            "assert not Path('/opt/kohmar-research').exists()")
    browser = api_client()
    base = base_url()
    html = open_url(browser, base + "/index.html")
    asset = re.search(rb'<script[^>]+src="(/assets/[^"\s]+\.js)"', html)
    assert b'<div id="app">' in html and asset is not None, html
    assert open_url(browser, base + asset[1].decode())
    session = json.loads(open_url(browser, base + "/api/session"))
    assert session["user"] == "fixture" and session["devices"] == ["lab"]
    csrf = {session["csrf_header"]: session["csrf"]}
    device_path = "/api/devices/lab"
    legacy_report = f"/api/experiments/{LEGACY_JOB}/report?path=legacy.json"
    assert len(json.loads(open_url(browser, base + device_path))["events"]) == 3
    assert json.loads(open_url(browser, base + legacy_report)) == {"retained": True}
    compose("exec", "-T", "web", "mv", "/var/lib/kohmar-web/devices/lab.json",
            "/var/lib/kohmar-web/devices/lab.json.backup")
    legacy_metadata = f"/var/lib/kohmar-web/experiments/fixture/{LEGACY_JOB}/job.json"
    compose("exec", "-T", "web", "mv", legacy_metadata, legacy_metadata + ".backup")
    migrated = json.loads(open_url(browser, base + device_path))
    assert len(migrated.get("events", [])) == 3, "Device history must survive moving the legacy JSON aside"
    assert json.loads(open_url(browser, base + legacy_report)) == {"retained": True}

    frame = (ROOT / "contracts/v1/exchange.json").read_bytes()
    exchange = "/device/v1/exchange"
    json_headers = {"Content-Type": "application/json"}
    expect_http_error(403, api_client("other"), base + exchange, data=frame, headers=json_headers)
    telemetry = json.loads(frame)
    telemetry["capabilities"].append("commands")
    telemetry["snapshot"]["command_journal_available"] = True
    frame = json.dumps(telemetry).encode()
    other_frame = json.loads(frame) | {"device_id": "other", "events": []}
    other_reply = json.loads(open_url(api_client("other"), base + exchange,
                                      data=json.dumps(other_frame).encode(), headers=json_headers))
    assert [command["command_id"] for command in other_reply["commands"]] == [LEGACY_COMMAND]
    device = api_client("device")
    first_reply = json.loads(open_url(device, base + exchange, data=frame, headers=json_headers))
    assert first_reply["ack_sequence"] == "3"
    assert [command["command_id"] for command in first_reply["commands"]] == [LEGACY_COMMAND]
    confirmed = json.loads(frame)
    confirmed["results"] = [{"command_id": LEGACY_COMMAND, "status": "applied"}]
    next_reply = json.loads(open_url(device, base + exchange, data=json.dumps(confirmed).encode(),
                                    headers=json_headers))
    assert next_reply["result_ack"] == confirmed["results"]
    assert [command["command_id"] for command in next_reply["commands"]] == [NEXT_LEGACY_COMMAND]

    fixture = runpy.run_path(str(ROOT / "tests/pcap_fixture.py"))
    capture = directory / "fixture.pcap"
    fixture["pcap"](capture, [(fixture["START"], fixture["ethernet"](fixture["udp"]()))])
    files = {capture.name: capture.read_bytes()}
    score = experiment(browser, base, csrf,
                       {"mode": "score", "input": capture.name, "capture": "fixture"}, files)
    manifest = {"format_version": 1, "captures": [{
        "id": "fixture", "dataset": "fixture", "version": "1", "pcap": capture.name, "run": "score",
        "group": "fixture", "split": "test", "label_source": "fixture", "label_version": "1",
        "label_format": "scenario", "label": "benign",
    }]}
    dataset = experiment(browser, base, csrf,
                         {"mode": "dataset", "input": "experiment.json", "dataset": "fixture", "split": "test"},
                         files | {"experiment.json": json.dumps(manifest).encode()})
    report_endpoint = base + f"/api/experiments/{dataset}"
    metrics = open_url(browser, report_endpoint + "/download?path=metrics.json")
    slices = json.loads(open_url(browser, report_endpoint + "/report?path=slices.json"))
    assert slices["report_sha256"] == hashlib.sha256(metrics).hexdigest(), slices
    assert [capture["id"] for capture in slices["captures"]] == ["fixture"], slices
    experiment(browser, base, csrf,
               {"mode": "benchmark", "input": capture.name, "capture": "fixture", "repeat": 2}, files)

    compose("up", "--detach", "--force-recreate", "--wait", "--wait-timeout", "180")
    base = base_url()
    open_url(device, base + exchange, data=frame, headers=json_headers)
    state = json.loads(open_url(browser, base + "/api/devices/lab"))
    assert len(state["events"]) == 3, state
    report = json.loads(open_url(browser, base + f"/api/experiments/{score}/report?path=score%2Frun.json"))
    assert report["status"] == "complete" and report["counts"]["accepted"] == 1, report


def application_service(image, application_dir):
    settings = {"image": image}
    if application_dir is not None:
        jar = application_dir / "app.jar"
        frontend = application_dir / "dist"
        if not jar.is_file() or not (frontend / "index.html").is_file():
            raise RuntimeError("The application directory must contain app.jar and dist/index.html")
        settings["volumes"] = [
            {"type": "bind", "source": str(source), "target": f"/opt/kohmar-web/{source.name}", "read_only": True}
            for source in (jar, frontend)
        ]
    return settings


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", help="Use a locally loaded production image for the container checks")
    parser.add_argument("--application-dir", type=lambda value: Path(value).resolve(),
                        help="Mount a built application in the selected runtime image")
    args = parser.parse_args()
    if args.application_dir and not args.image:
        parser.error("--application-dir requires --image")
    with tempfile.TemporaryDirectory(prefix="kohmar-web-docker-") as temporary:
        directory = Path(temporary)
        generate(directory, 9443)
        (directory / "device-ca.pem").write_bytes((directory / "ca.pem").read_bytes())
        (directory / "server.ssl.key-store-password").write_text("fixture")
        (directory / "postgres-password").write_text(secrets.token_urlsafe(24))
        for secret in ("server.p12", "device-ca.pem", "access.json", "server.ssl.key-store-password", "postgres-password"):
            (directory / secret).chmod(0o444)
        environment = os.environ | {"KOHMAR_WEB_CREDENTIALS": temporary,
                                    "KOHMAR_WEB_BIND": "127.0.0.1", "KOHMAR_WEB_PORT": "0"}
        command = ["docker", "compose", "-f", str(ROOT / "web/compose.yaml"),
                   "--project-name", f"kohmar-web-test-{uuid4().hex[:12]}"]
        if os.environ.get("KOHMAR_WEB_BUILD_CA"):
            command.extend(("-f", str(ROOT / "web/compose.build-ca.yaml")))
        if os.environ.get("KOHMAR_WEB_GRADLE_PROPERTIES"):
            command.extend(("-f", str(ROOT / "web/compose.build-gradle.yaml")))
        if args.image:
            subprocess.run(["docker", "image", "inspect", args.image], check=True, stdout=subprocess.DEVNULL)
            image = directory / "image.yaml"
            image.write_text(json.dumps({"services": {"web": application_service(args.image, args.application_dir)}}))
            command.extend(("-f", str(image)))

        def compose(*arguments, check=True, **options):
            return subprocess.run(command + list(arguments), env=environment, cwd=ROOT, text=True,
                                  check=check, **options)

        compose("config", "--quiet")
        try:
            if not args.image:
                compose("build", "web")
            check(compose, directory)
        except Exception:
            compose("logs", "--tail=60", "web", check=False)
            raise
        finally:
            images = () if args.image else ("--rmi", "local")
            compose("down", "--volumes", *images)

    print("Verified HTTPS, mTLS, legacy data import, command ordering, three experiment modes and persistence.")


if __name__ == "__main__":
    main()
