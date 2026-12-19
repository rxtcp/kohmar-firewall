"""Own the authenticated device exchange only while adsd is absent."""
import datetime
import http.client
import json
import re
import ssl
import sys
import time
import urllib.parse
import uuid


LIMIT = 1024 * 1024


def now():
    return datetime.datetime.now(datetime.timezone.utc)


class Standby:
    def __init__(self, path):
        with path.open("rb") as stream:
            data = stream.read(16385)
            if len(data) > 16384:
                raise ValueError("Device configuration exceeds 16 KiB")
            config = json.loads(data)
        self.device = config["device_id"]
        endpoint = urllib.parse.urlsplit(config["endpoint"])
        if (not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", self.device)
                or endpoint.scheme != "https" or not endpoint.hostname or endpoint.username is not None
                or endpoint.query or endpoint.fragment or endpoint.path != "/device/v1/exchange"):
            raise ValueError("Invalid device exchange configuration")
        self.host = endpoint.hostname
        self.port = endpoint.port or 443
        self.context = ssl.create_default_context(cafile=str(path.parent / config["ca_certificate"]))
        self.context.load_cert_chain(path.parent / config["certificate"], path.parent / config["private_key"],
                                     password=b"")

    def exchange(self, frame):
        connection = http.client.HTTPSConnection(self.host, self.port, context=self.context, timeout=5)
        try:
            connection.request("POST", "/device/v1/exchange", json.dumps(frame).encode(),
                               {"Content-Type": "application/json"})
            response = connection.getresponse()
            body = response.read(LIMIT + 1)
            if response.status != 200 or len(body) > LIMIT:
                raise ValueError(f"Unexpected device response (HTTP {response.status})")
            reply = json.loads(body)
            if (not isinstance(reply, dict) or reply.get("version") != 1
                    or reply.get("boot_id") != frame["boot_id"] or reply.get("ack_sequence") != "0"
                    or not isinstance(reply.get("commands"), list) or len(reply["commands"]) > 1):
                raise ValueError("Invalid device acknowledgement")
            return reply
        finally:
            connection.close()

    def wait(self, command_id, error, loaded, stopping):
        boot = str(uuid.uuid4())
        sequence = 0
        result = {"command_id": command_id, "status": "rejected" if error else "applied"}
        if error:
            result["reason"] = error
        reported = False
        while not stopping():
            sequence += 1
            module = loaded()
            snapshot = {"mode": "unknown" if module else "stopped", "daemon_running": False, "module_loaded": module,
                        "capture_active": False, "command_journal_available": True, "automatic_rules": []}
            if error:
                snapshot["lifecycle_error"] = error
            frame = {"version": 1, "device_id": self.device, "boot_id": boot,
                     "observed_at": now().isoformat(), "snapshot_sequence": str(sequence),
                     "snapshot": snapshot, "capabilities": ["commands", "firewall_mode", "lifecycle", "mode_guard"],
                     "events": [], "results": [result] if result else []}
            try:
                reply = self.exchange(frame)
                reported = False
                if result and result in reply.get("result_ack", []):
                    result = None
                # A later request for this boot can outlive an old result in the server journal.
                if reply["commands"]:
                    command = reply["commands"][0]
                    params = command["parameters"]
                    key = str(uuid.UUID(command["command_id"]))
                    # Python 3.9 accepts at most microseconds, while Instant can send nanoseconds.
                    stamp = re.sub(r"(\.\d{6})\d+", r"\1", command["expires_at"])
                    expiry = datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00"))
                    if command["device_id"] != self.device:
                        raise ValueError("Unexpected device identifier")
                    if result and result["command_id"] == key:
                        raise ValueError("Repeated command awaiting acknowledgement")
                    if expiry <= now():
                        result = {"command_id": key, "status": "expired"}
                    elif (command["type"] != "firewall_mode" or not isinstance(params, dict)
                          or set(params) - {"mode", "boot_id", "reason", "trial"}
                          or ("trial" in params and (params["trial"] is not True or params.get("mode") != "protection"))
                          or params.get("boot_id") != boot
                          or params.get("mode") not in ("protection", "monitoring", "stopped")):
                        result = {"command_id": key, "status": "rejected", "reason": "invalid_standby_request"}
                    elif not stopping():
                        # Only the local launcher selects the binaries, config and database.
                        return ("trial" if params.get("trial") else params["mode"]), key
            except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, AttributeError,
                    RecursionError) as failure:
                if not reported:
                    print(f"Standby exchange for {self.device} failed: {type(failure).__name__}", file=sys.stderr)
                    reported = True
            for _ in range(10):
                if stopping():
                    break
                time.sleep(0.2)
        return None
