"""Trace the actual client against a disposable Spring/PostgreSQL test server."""

import http.client
import json
import os
import ssl
import subprocess
import sys
import time
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


DIRECTORY = Path(os.environ["KOHMAR_WEB_FIXTURE_DIR"])
ENDPOINT = "/device/v1/exchange"


def upstream(payload, certificate="device"):
    context = ssl.create_default_context(cafile=DIRECTORY / "ca.pem")
    context.load_cert_chain(DIRECTORY / (certificate + ".pem"), DIRECTORY / (certificate + ".key"))
    connection = http.client.HTTPSConnection("127.0.0.1", 9443, context=context, timeout=6)
    try:
        connection.request("POST", ENDPOINT, payload, {"Content-Type": "application/json"})
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


class Trace(BaseHTTPRequestHandler):
    def do_POST(self):
        received = time.monotonic_ns()
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        frame = json.loads(raw)
        assert self.path == ENDPOINT and frame["version"] == 1
        status, body = upstream(raw)
        assert status == 200, status
        ack = json.loads(body)
        committed = time.monotonic_ns()
        assert ack["boot_id"] == frame["boot_id"]
        ids = [event["sequence"] for event in frame["events"]]
        assert ack["ack_sequence"] == (ids[-1] if ids else "0")
        assert len(ack["commands"]) <= 1
        row = dict(arrival_ms=(received - self.server.origin) / 1e6, exchange_ms=(committed - received) / 1e6,
                   boot=frame["boot_id"], ids=ids, dropped=frame["snapshot"]["dropped_events"],
                   commands=[command["command_id"] for command in ack["commands"]],
                   results=[item["command_id"] for item in frame["results"]],
                   outcomes=[item["status"] for item in frame["results"]],
                   confirmations=[item["status"] for item in ack.get("result_ack", [])],
                   snapshot=frame["snapshot_sequence"], request_bytes=len(raw), response_bytes=len(body),
                   http=self.request_version, ack=ack["ack_sequence"])
        self.server.frames.append(row)
        # Discard two committed responses, once for the event batch and once for a command result.
        if self.server.loss and len(self.server.frames) in (1, 3):
            if len(self.server.frames) == 1:
                time.sleep(2.6)
            status, body = 503, b""
        row["delivered_http"] = status
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def exchange(server, count, expected, loss=False):
    server.frames = []
    server.loss = loss
    config = json.loads((DIRECTORY / "device.json").read_bytes())
    config["endpoint"] = f"https://127.0.0.1:{server.server_port}{ENDPOINT}"
    path = DIRECTORY / "reference.json"
    path.write_text(json.dumps(config))
    env = os.environ | {"KOHMAR_TEST_COMMAND_CONFIG": str(path), "KOHMAR_TEST_QUEUED_LINKS": str(count)}
    server.origin = time.monotonic_ns()
    with subprocess.Popen([env["KOHMAR_TEST_DEVICE_LINK"], "serveBrowserPolicyFixture"],
                          env=env, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL) as client:
        try:
            for index, batch in enumerate(expected):
                server.handle_request()
                assert len(server.frames) == index + 1, (index, client.poll())
                row = server.frames[-1]
                assert len(row["ids"]) == batch, (count, len(row["ids"]), batch, index)
                assert row["snapshot"] == str(index + 1)
                assert row["dropped"] == str(max(0, count - 512))
            client.communicate(timeout=6)
            assert client.returncode == 0
        finally:
            if client.poll() is None:
                client.kill()
                client.wait()
    assert server.frames[0]["arrival_ms"] < 1800
    return server.frames


def boundaries():
    frame = json.loads((Path(__file__).resolve().parents[2] / "contracts/v1/exchange.json").read_bytes())
    frame.update(boot_id=str(uuid.uuid4()), events=[])
    payload = json.dumps(frame).encode()
    full = payload.ljust(1024 * 1024)
    values = {"wrong_certificate": upstream(payload, "other")[0],
              "foreign_device": upstream(json.dumps(frame | {"device_id": "other"}).encode())[0],
              "wrong_version": upstream(json.dumps(frame | {"version": 2}).encode())[0],
              "too_large": upstream(full + b" ")[0], "exact": upstream(full)[0]}
    assert values == {"wrong_certificate": 403, "foreign_device": 403, "wrong_version": 422,
                      "too_large": 413, "exact": 200}, values
    return values


def main():
    with HTTPServer(("127.0.0.1", 0), Trace) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(DIRECTORY / "server.pem", DIRECTORY / "server.key")
        tls.verify_mode = ssl.CERT_REQUIRED
        tls.load_verify_locations(DIRECTORY / "ca.pem")
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        server.timeout = 9
        frames = exchange(server, 65, [64, 64, 1, 1, 0, 0, 0, 0], True)
        Path(sys.argv[1]).with_name("exchange.json").write_text(json.dumps(frames, indent=2))
        assert frames[1]["arrival_ms"] - frames[0]["arrival_ms"] >= 3500
        assert frames[0]["ids"] == frames[1]["ids"] == list(map(str, range(1, 65)))
        assert frames[2]["ids"] == frames[3]["ids"] == ["65"]
        assert frames[0]["commands"] == frames[1]["commands"] == [sys.argv[2]]
        assert frames[2]["results"] == frames[3]["results"] == [sys.argv[2]]
        assert frames[2]["commands"] == frames[3]["commands"] == [sys.argv[3]]
        # A confirmed result can arrive while a different command is still awaiting readback.
        for command in sys.argv[2:]:
            statuses = [state for row in frames for key, state in zip(row["results"], row["outcomes"]) if command == key]
            assert statuses and statuses[-1] == "applied" and set(statuses) <= {"pending", "applied"}, statuses
        assert not frames[-1]["results"]
        assert sum(len(f["ids"]) for f in frames) == 130
        series = {str(n): exchange(server, n, [64]) for n in (64, 512, 513)}
        series["65"] = frames
        Path(sys.argv[1]).write_text(json.dumps(dict(kind="device-v1-postgresql", boot=frames[0]["boot"],
                                                    series=series, statuses=boundaries()), indent=2))


if __name__ == "__main__":
    main()
