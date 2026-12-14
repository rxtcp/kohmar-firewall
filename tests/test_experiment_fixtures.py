"""Supply deterministic PCAP inputs to the Qt experiment screen tests."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from pcap_fixture import ASSETS, SECOND, START, ethernet, pcap, tcp, udp

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    pcap(root / "small.pcap", [
        (START, ethernet(tcp(2))),
        (START, ethernet(tcp(18, ack=1, reverse=True))),
        (START + SECOND, ethernet(udp())),
        (START + 2 * SECOND, ethernet(bytes(40), 0x86DD)),
        (START + 2 * SECOND, ethernet(tcp(16, 1, 1))),
    ])
    pcap(root / "large.pcap", [(START + i, ethernet(tcp(16, i))) for i in range(1100)])
    pcap(root / "empty.pcap", [])
    pcap(root / "skipped.pcap", [(START, ethernet(bytes(40), 0x86DD))])
    (root / "broken.pcap").write_bytes(b"bad")
    pcap(root / "mixed.pcap", [
        (START, ethernet(tcp(2))),
        (START + 1000, ethernet(udp())),
        (START + 2000, ethernet(udp(source_port=1234))),
    ])
    zeek_rows = [
        f"{START / SECOND:.6f}\tC1\t10.0.0.8\t80\t192.168.64.3\t51000\ttcp\t0\tMalicious",
        f"{(START + 1000) / SECOND:.6f}\tC2\t10.0.0.8\t53\t192.168.64.3\t51000\tudp\t0\tBenign",
    ]
    (root / "conn.log").write_text(
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tduration\tlabel\n"
        + "\n".join(zeek_rows) + "\n")
    for name, filename in [("normal", "small.pcap"), ("missed", "large.pcap")]:
        subprocess.run([sys.argv[2], "score", "--pcap", root / filename, "--capture", name, "--profile", ASSETS,
                        "--output", root / name, "--packets"], check=True)
    missed = root / "missed"
    metadata = json.loads((missed / "run.json").read_text())
    metadata["counts"].update(scores={"pst": 0, "som": 0}, alerts={"pst": 0, "som": 0})
    metadata.update(has_observations=False, score_sha256=hashlib.sha256(b"").hexdigest())
    (missed / "run.json").write_text(json.dumps(metadata))
    (missed / "scores.jsonl").write_text("")
    dense = root / "dense"
    subprocess.run([sys.argv[2], "score", "--pcap", root / "large.pcap", "--capture", "dense",
                    "--profile", ASSETS, "--output", dense, "--packets"], check=True)
    metadata = json.loads((dense / "run.json").read_text())
    scores = [json.loads(line) for line in (dense / "scores.jsonl").read_text().splitlines()]
    digest = hashlib.sha256()
    for row in scores:
        row["alert"] = (row["detector"], row["observation_id"]) == ("pst", 570)
        row["score"] = row["threshold"] if row["alert"] else 0
        digest.update((f"{b'dense'.hex()},{row['detector']},{row['observation_id']},"
                       f"{row['score']:g},{row['threshold']:g},{int(row['alert'])}\n").encode())
    metadata["counts"]["alerts"] = {"pst": 1, "som": 0}
    metadata["score_sha256"] = digest.hexdigest()
    (dense / "run.json").write_text(json.dumps(metadata))
    (dense / "scores.jsonl").write_text("".join(json.dumps(row) + "\n" for row in scores))
    env = os.environ | {"ADS_EXPERIMENT_FIXTURES": directory,
                        "ADS_EXPERIMENT_EVAL": str(Path(sys.argv[2]).resolve())}
    subprocess.run([sys.argv[1]], check=True, env=env)
