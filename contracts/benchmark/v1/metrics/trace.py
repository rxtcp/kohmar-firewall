"""Generate a small, deliberately non-ideal paired trace in two unrelated clock domains."""
import json
from pathlib import Path


def observations():
    study = json.loads((Path(__file__).parent.parent / "manifest.json").read_bytes())
    run = study["runs"][0]
    for i in range(101):
        base = dict(schema_version=1, study_id=study["study_id"], variant_id=run["variant_id"], run_id=run["run_id"],
                    attempt_id=run["attempt_id"], phase="measure" if i else "warmup", source_id="1", stream_id="main",
                    sequence=str(i), correlation_id=f"1-{i}", send_index=0, operation="alert", direction="cpp_to_java",
                    payload_bytes=64, duplicate=False, out_of_order=False, content_verified=True)
        sent = max(0, i - 1) * 100
        submit = sent + (60 if i == 80 else 1)
        sender = base | dict(role="sender", node_id="cpp", clock_id="cpp-1-steady", scheduled_ns=str(sent),
                             deadline_ns=str(sent + 150), outcome="ok", ack_level="handler")
        if i > 98:
            yield sender | dict(outcome="rejected", reason_code="overflow", ack_level="none")
            continue
        sender.update(submitted_ns=str(submit), encoded_bytes="90", framed_bytes="200",
                      batch_id=f"batch-{(i-1)//2}", batch_count=2)
        if i <= 92:
            sender.update(ack_received_ns=str(submit + i + 1))
        elif i == 93:
            sender.update(ack_received_ns="10020", outcome="late", reason_code="deadline")
        elif i == 94:
            sender.update(ack_level="broker", ack_received_ns=str(submit + 1), outcome="timeout",
                          reason_code="missing_consumer_ack")
        else:
            sender.update(outcome="timeout", ack_level="none", reason_code="deadline")
        yield sender
        if i <= 95:
            received = 100000 + sent
            receiver = base | dict(node_id="java", role="receiver", clock_id="java-1-nano", received_ns=str(received),
                                   handled_ns=str(received + (500 if i == 94 else 1)), ack_level="handler", outcome="ok")
            yield receiver
            if i in (4, 5):
                yield receiver | dict(duplicate=True)


if __name__ == "__main__":
    with Path(__file__).with_name("events.jsonl").open("w", encoding="utf-8") as output:
        for record in observations():
            print(json.dumps(record, sort_keys=True, separators=(",", ":")), file=output)
