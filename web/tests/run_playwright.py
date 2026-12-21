"""Run Playwright against a disposable PostgreSQL instance."""

import os
from pathlib import Path
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from uuid import uuid4

FRONTEND = Path(__file__).resolve().parents[1] / "frontend"
POSTGRES_IMAGE = "postgres:17@sha256:1b1eb5b6a5814539681da4115da7c68dba070af277f94e0a771b05d3b2ff4b3a"


def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], check=True, **kwargs)


def main():
    container = f"kohmar-playwright-{uuid4().hex[:12]}"
    password = secrets.token_urlsafe(24)
    docker("run", "--rm", "--detach", "--name", container, "--publish", "127.0.0.1::5432",
           "--env", "POSTGRES_DB=kohmar", "--env", "POSTGRES_USER=kohmar",
           "--env", "POSTGRES_PASSWORD", POSTGRES_IMAGE,
           env=os.environ | {"POSTGRES_PASSWORD": password}, stdout=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            ready = subprocess.run(
                ["docker", "exec", container, "pg_isready", "-h", "127.0.0.1", "-U", "kohmar", "-d", "kohmar"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            if ready.returncode == 0:
                break
            time.sleep(0.5)
        else:
            docker("logs", container)
            raise RuntimeError("The browser test database did not start")
        endpoint = docker("port", container, "5432", capture_output=True, text=True).stdout.strip()
        with TemporaryDirectory(prefix="kohmar-web-") as fixture:
            env = os.environ | {
                "KOHMAR_TEST_DB_CONTAINER": container,
                "KOHMAR_TEST_DB_PORT": endpoint.rsplit(":", 1)[1],
                "SPRING_DATASOURCE_PASSWORD": password,
            }
            env.setdefault("KOHMAR_WEB_FIXTURE_DIR", fixture)
            return subprocess.run([FRONTEND / "node_modules/.bin/playwright", "test", *sys.argv[1:]],
                                  cwd=FRONTEND, env=env).returncode
    finally:
        docker("stop", container, stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    sys.exit(main())
