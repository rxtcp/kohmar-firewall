"""Exercise the C++ client's acknowledgement checks against a temporary mTLS peer."""
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import uuid


def credentials(directory, name):
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", f"/CN={name}", "-addext", "subjectAltName=IP:127.0.0.1",
        "-keyout", f"{name}.key", "-out", f"{name}.pem",
    ], cwd=directory, check=True, capture_output=True)


class Peer(BaseHTTPRequestHandler):
    def do_POST(self):
        frame = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        frames = self.server.frames
        frames.append(frame)
        reply = {
            "version": 1, "boot_id": frame["boot_id"],
            "ack_sequence": frame["events"][-1]["sequence"] if frame["events"] else "0",
            "commands": [], "result_ack": frame["results"],
        }
        status = 200
        if self.server.commands:
            # Even valid commands must not be delivered in a response for the wrong frame.
            if len(frames) == 1:
                reply["version"] = 2
            elif len(frames) == 2:
                reply["boot_id"] = str(uuid.uuid4())
            elif len(frames) == 3:
                reply["ack_sequence"] = "999999"
            elif len(frames) == 5:
                status = 503
            if len(frames) <= 5:
                reply["commands"] = [self.server.commands[len(frames) - 1]]
        body = json.dumps(reply).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def check(server, directory, binary, with_commands):
    server.frames = []
    server.commands = []
    if with_commands:
        for _ in range(5):
            server.commands.append({
                "type": "som_cell", "command_id": str(uuid.uuid4()), "device_id": "lab",
                "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=2)).isoformat(timespec="milliseconds"),
                "parameters": {"row": 0, "column": 0},
            })
        variable, test = "KOHMAR_TEST_COMMAND_CONFIG", "serveBrowserPolicyFixture"
    else:
        variable, test = "KOHMAR_TEST_DEVICE_CONFIG", "alertLinksToObservedAutomaticRuleWhileExchangeIsDisconnected"
    environment = os.environ | {variable: str(directory / "device.json")}
    with subprocess.Popen([binary, test], stdin=subprocess.PIPE, env=environment) as client:
        try:
            for index in range(7 if with_commands else 1):
                server.handle_request()
                assert len(server.frames) == index + 1, (test, index, client.poll())
            client.communicate(timeout=10)
            assert client.returncode == 0
        finally:
            if client.poll() is None:
                client.kill()
                client.wait()
    frames = server.frames
    if not with_commands:
        assert frames[0]["events"] and frames[0]["capabilities"] == ["telemetry"]
        return
    assert all("commands" in frame["capabilities"] for frame in frames)
    assert [int(frame["snapshot_sequence"]) for frame in frames] == list(range(1, 8))
    assert all(not frame["results"] for frame in frames[:4])
    result = frames[4]["results"]
    assert len(result) == 1 and result[0]["command_id"] == server.commands[3]["command_id"], result
    assert result[0]["status"] == "applied" and len(result[0]["weights"]) == 8
    assert frames[5]["results"] == result
    assert not frames[6]["results"]


def main():
    with tempfile.TemporaryDirectory() as working, HTTPServer(("127.0.0.1", 0), Peer) as server:
        directory = Path(working)
        credentials(directory, "server")
        credentials(directory, "client")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(directory / "server.pem", directory / "server.key")
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(directory / "client.pem")
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.timeout = 9
        (directory / "device.json").write_text(json.dumps({
            "device_id": "lab", "endpoint": f"https://127.0.0.1:{server.server_port}/device/v1/exchange",
            "certificate": "client.pem", "private_key": "client.key", "ca_certificate": "server.pem",
        }))
        check(server, directory, sys.argv[1], False)
        check(server, directory, sys.argv[1], True)


if __name__ == "__main__":
    main()
