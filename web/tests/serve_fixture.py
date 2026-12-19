"""Start an isolated TLS fixture for browser tests."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.lab_credentials import fingerprint, issue_certificates, write_device_config

ROOT = Path(__file__).resolve().parents[2]
PASSWORD_HASH = "{bcrypt}$2y$10$tvGh.HwgkZI2s2w/BqWq8uHCxov5oTUmCk8SIR8DpAV96yiFZba1K"


def generate(directory, port):
    (directory / "server.ssl.key-store-password").write_text("fixture")
    issue_certificates(directory, ("device", "other"), days=1)
    (directory / "access.json").write_text(json.dumps({
        "devices": {"lab": fingerprint(directory / "device.pem"), "other": fingerprint(directory / "other.pem")},
        "browser": "fixture",
        "accounts": {
            "fixture": {"devices": [] if os.environ.get("KOHMAR_TEST_NO_DEVICES") else ["lab"], "operator": True},
            "admin": {"devices": ["lab"], "passwordHash": PASSWORD_HASH, "administrator": True},
            "observer": {"devices": ["lab"], "passwordHash": PASSWORD_HASH, "operator": False},
        },
    }))
    write_device_config(directory, port)


def main():
    directory = Path(os.environ["KOHMAR_WEB_FIXTURE_DIR"]).resolve()
    directory.mkdir(parents=True, exist_ok=True)
    port = int(os.environ.get("KOHMAR_WEB_FIXTURE_PORT", "9443"))
    if not (directory / "device.json").is_file():
        generate(directory, port)
    schema = "fixture_" + hashlib.sha256(os.fsencode(directory)).hexdigest()[:16]
    container = os.environ["KOHMAR_TEST_DB_CONTAINER"]
    database_port = int(os.environ["KOHMAR_TEST_DB_PORT"])
    subprocess.run(["docker", "exec", container, "psql", "-X", "-v", "ON_ERROR_STOP=1",
                    "-U", "kohmar", "-d", "kohmar", "-c", f"CREATE SCHEMA IF NOT EXISTS {schema}"],
                   check=True, stdout=subprocess.DEVNULL)
    os.execvp("java", [
        "java", "-XX:ActiveProcessorCount=2", "-Xms64m", "-Xmx384m",
        "-jar", os.environ.get("KOHMAR_FIXTURE_SERVER", str(ROOT / "web/server/build/libs/kohmar-web-1.0.0.jar")),
        f"--spring.datasource.url=jdbc:postgresql://127.0.0.1:{database_port}/kohmar?currentSchema={schema}",
        f"--spring.liquibase.default-schema={schema}", f"--spring.liquibase.liquibase-schema={schema}",
        f"--server.port={port}", "--server.ssl.enabled=true", "--server.ssl.client-auth=want",
        f"--server.ssl.key-store={directory / 'server.p12'}", "--server.ssl.key-store-password=fixture",
        f"--server.ssl.trust-certificate={directory / 'ca.pem'}",
        f"--kohmar.access={directory / 'access.json'}", f"--kohmar.data={directory / 'data'}",
        f"--kohmar.frontend={ROOT / 'web/frontend/dist'}",
        f"--kohmar.eval={os.environ.get('KOHMAR_TEST_ADS_EVAL', '')}",
        f"--kohmar.profile={ROOT / 'ADS/assets'}", f"--kohmar.tools={ROOT / 'tools'}",
    ])


if __name__ == "__main__":
    main()
