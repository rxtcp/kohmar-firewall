"""Local-only TLS identities and operator registration for the Compose lab."""
import hashlib
import ipaddress
import json
from pathlib import Path
import secrets
import ssl
import subprocess
import tempfile


WEB_SECRETS = ("server.p12", "device-ca.pem", "access.json", "server.ssl.key-store-password", "postgres-password")


def issue_certificates(directory, clients, days, *, server_ip="127.0.0.1", server_localhost=False,
                       server_client_usage=False):
    server_ip = ipaddress.IPv4Address(server_ip)

    def openssl(*arguments):
        subprocess.run(["openssl", *arguments], cwd=directory, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", str(days),
            "-subj", "/CN=Kohmar local CA", "-keyout", "ca.key", "-out", "ca.pem",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash")
    for identity in ("server", *clients):
        usage = "serverAuth" if identity == "server" else "clientAuth"
        if identity == "server" and server_client_usage:
            usage += ",clientAuth"
        names = f"IP:{server_ip}"
        if server_localhost and identity == "server":
            if not server_ip.is_loopback:
                raise ValueError("loopback certificate")
            names += ",DNS:localhost"
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={identity}",
                "-keyout", identity + ".key", "-out", identity + ".csr")
        (directory / "extensions").write_text(
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
            "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n"
            f"extendedKeyUsage={usage}\nsubjectAltName={names}\n"
        )
        openssl("x509", "-req", "-in", identity + ".csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-CAcreateserial", "-out", identity + ".pem", "-days", str(days), "-extfile", "extensions")
    openssl("pkcs12", "-export", "-inkey", "server.key", "-in", "server.pem", "-certfile", "ca.pem",
            "-out", "server.p12", "-passout", "file:server.ssl.key-store-password")


def fingerprint(certificate):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(certificate.read_text())).hexdigest()


def write_device_config(directory, port):
    config = {
        "device_id": "lab", "endpoint": f"https://127.0.0.1:{port}/device/v1/exchange",
        "ca_certificate": "ca.pem", "certificate": "device.pem", "private_key": "device.key",
    }
    pending = directory / "device.json.new"
    pending.write_text(json.dumps(config))
    pending.replace(directory / "device.json")


def provision(directory, port):
    if not directory.exists():
        # Publish one complete set. PostgreSQL retains its first password in its volume.
        with tempfile.TemporaryDirectory(dir=directory.parent) as temp:
            path = Path(temp)
            for name in ("postgres-password", "server.ssl.key-store-password"):
                (path / name).write_text(secrets.token_urlsafe(32))
            issue_certificates(path, ("device",), days=365)
            for name in ("ca.key", "ca.srl", "server.key", "server.csr", "device.csr", "extensions"):
                (path / name).unlink(missing_ok=True)
            (path / "device.key").chmod(0o600)
            (path / "device-ca.pem").write_bytes((path / "ca.pem").read_bytes())
            (path / "access.json").write_text(json.dumps({
                "devices": {"lab": fingerprint(path / "device.pem")},
                "accounts": {"operator": {"devices": ["lab"], "operator": True}},
            }))
            # Compose bind mounts are read by distinct non-root UIDs inside the containers.
            for name in WEB_SECRETS:
                (path / name).chmod(0o444)
            path.rename(directory)
    if directory.is_symlink() or directory.stat().st_mode & 0o077:
        raise RuntimeError(f"Expected a private credentials directory (0700): {directory}")
    for name in (*WEB_SECRETS, "ca.pem", "device.key", "device.pem", "server.pem"):
        if not (directory / name).is_file():
            raise RuntimeError(f"Incomplete lab credentials. Restore {directory / name} before starting.")
    write_device_config(directory, port)
