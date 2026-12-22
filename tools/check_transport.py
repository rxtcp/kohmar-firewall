"""Recompute an accepted polling attempt from downloaded files without either agent or JVM."""

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
import runpy

from check_interaction import distribution, verify

REFERENCE = runpy.run_path(str(Path(__file__).resolve().parents[1] / "contracts/benchmark/v1/reference.py"))
encode = REFERENCE["encode"]
digest = REFERENCE["digest"]


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def checksum(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def rows(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def journal(folder, identity, node, role):
    directory = folder / node
    index = read(directory / "index.json")
    require(index["missing"] == "0", "incomplete journal")
    records = []
    for i, block in enumerate(index["blocks"]):
        name = f"block-{i}.jsonl"
        require(block["name"] == name, "block order")
        data = (directory / name).read_bytes()
        require(len(data) == block["bytes"] and checksum(data) == block["sha256"], "block integrity")
        lines = data.splitlines()
        require(len(lines) == block["rows"], "row count")
        for line in lines:
            row = json.loads(line)
            expected = identity | dict(node_id=node, role=role)
            require(all(row.get(k) == v for k, v in expected.items()), "identity")
            require(row["correlation_id"] == row["source_id"] + "-" + row["sequence"], "correlation")
            if row["phase"] == "warmup":
                require(role == "receiver" and row["content_verified"] and row["ack_level"] == "handler", "warmup")
                continue
            require(row["phase"] == "measure", "phase")
            records.append(row)
    return records


def global_ordinal(source, sequence, devices):
    require(1 <= int(source) <= devices and int(sequence) >= 1, "logical source")
    return (int(sequence) - 1) * devices + int(source)


def calculate(sends, receipts, rate, size, seconds, drain, scenario=None, *, seed=0, repeat=0, devices=1):
    first = {}
    sent = {}
    transmissions = {}
    delivered = {}
    confirmed = {}
    timeouts = set()
    frames = {}
    planned = seconds * rate
    end = (seconds + drain) * 10**9
    outcomes = ("ok", "rejected") if scenario in ("S04", "S05") else ("ok",)
    for row in sends:
        key = global_ordinal(row["source_id"], row["sequence"], devices)
        index = row["send_index"]
        require(index == 0 if key not in first else index > 0, "send order")
        first.setdefault(key, row)
        expected = REFERENCE["scheduled_ns"](key - 1, planned, rate, scenario, seed=seed, repeat=repeat)
        require(int(row["scheduled_ns"]) == expected and int(row["deadline_ns"]) == end, "schedule")
        if "submitted_ns" not in row:
            require(row["outcome"] == "rejected" and "ack_received_ns" not in row, "rejection")
            continue
        require(int(row["submitted_ns"]) >= int(row["scheduled_ns"]), "negative lag")
        sent.setdefault(key, row)
        require((key, index) not in transmissions and (not index or (key, index - 1) in transmissions), "send index")
        transmissions[key, index] = row
        if "batch_id" in row:
            frame = row["batch_id"]
            require(frames.setdefault(frame, row["framed_bytes"]) == row["framed_bytes"], "batch bytes")
        if row["outcome"] == "timeout":
            timeouts.add(key)
        if "ack_received_ns" in row:
            require(row["ack_level"] == "handler" and row["content_verified"] and row["outcome"] in outcomes, "ack level")
            require(int(sent[key]["submitted_ns"]) <= int(row["ack_received_ns"]) <= end, "ack interval")
            confirmed.setdefault(key, row)
    require(set(first) == set(range(1, planned + 1)), "planned IDs")
    for row in receipts:
        key = global_ordinal(row["source_id"], row["sequence"], devices)
        require((key, row["send_index"]) in transmissions and row["content_verified"], "unmatched delivery")
        require(int(row["handled_ns"]) >= int(row["received_ns"]), "negative processing")
        require(row["duplicate"] == (key in delivered), "multiple effects")
        delivered.setdefault(key, row)
    require(confirmed.keys() <= delivered.keys() <= sent.keys() <= first.keys(), "ID balance")
    p, s, d, a = map(len, (first, sent, delivered, confirmed))
    window = sum(int(row["ack_received_ns"]) < seconds * 10**9 for row in confirmed.values())
    start = sum(int(row["submitted_ns"]) < seconds * 10**9 for row in sent.values())
    counts = dict(planned=p, submitted=s, delivered=d, acknowledged=a, unsent=p-s, notDelivered=s-d,
                  unconfirmed=d-a, duplicates=len(receipts)-d, transmissions=len(transmissions),
                  missing=0, conflicts=0, brokerAcks=0, unmatched=s-d, late=0, duringDrain=a-window,
                  timeouts=len(timeouts), errors=p-a+sum(r["outcome"] == "rejected" for r in confirmed.values()),
                  reordered=sum(r["out_of_order"] for r in receipts),
                  payloadBytes=size * len(transmissions))
    report = {key: str(n) for key, n in counts.items()}
    for name in ("encoded", "framed"):
        known = transmissions and all(name + "_bytes" in row for row in transmissions.values())
        volume = frames.values() if name == "framed" else (r.get("encoded_bytes") for r in transmissions.values())
        report[name + "Bytes"] = str(sum(map(int, volume))) if known else None
    loss = 100 * (s-d) / s if s else None
    return dict(report, valid=True, ackLevel="handler", lossReason=None if s else "no_submissions",
                unmatchedPercent=loss, lossPercent=loss, errorPercent=100 * counts["errors"] / p if p else None,
                timeoutPercent=100 * len(timeouts) / p if p else None, plannedRate=rate * 1.0, submittedRate=start / seconds,
                usefulRate=window / seconds, plannedBytesPerSecond=p * size / seconds,
                submittedBytesPerSecond=start * size / seconds, usefulBytesPerSecond=window * size / seconds,
                drainFraction=(a-window) / a if a else None,
                generatorLag=distribution(int(r["submitted_ns"]) - int(r["scheduled_ns"]) for r in sent.values()),
                rtt=distribution(int(r["ack_received_ns"]) - int(sent[k]["submitted_ns"]) for k, r in confirmed.items()
                                 if r["outcome"] == "ok"),
                scheduledRtt=distribution(int(r["ack_received_ns"]) - int(r["scheduled_ns"]) for r in confirmed.values()
                                          if r["outcome"] == "ok"),
                processing=distribution(int(r["handled_ns"]) - int(r["received_ns"]) for r in delivered.values()),
                oneWay=distribution([]), oneWayReason="incompatible_clocks" if delivered else "no_pairs")


def verify_ipc(polls, handlers, summary, result, settings, reverse):
    protocol = settings["protocol"]
    ring = protocol == "mmap"
    require(settings["security"] == "same_uid" and protocol == summary["protocol"] and protocol in ("uds", "mmap")
            and settings["ack"] == summary["ack"] == "handler" and "certificate_profile" not in settings, "IPC profile")
    if ring:
        require(settings["ring_abi"] == summary["ring_abi"] == 1
                and settings["slot_capacity"] == summary["slot_capacity"] == 8, "ring layout")
    pids = result["processes"]
    require(pids.keys() == {"cpp", "java"} and min(pids.values()) > 0 and pids["cpp"] != pids["java"], "process isolation")
    require(len(polls) == len(handlers) == summary["messages"] > 0 and summary["stream_closed"]
            and not summary["stream_errors"], "UDS completion")
    required = dict(poll_ms=0, in_flight=1, batch_limit=1, body_limit=1048576, compression="off",
                    method="stream", connection="reuse")
    require(all(settings[key] == value for key, value in required.items()), "UDS settings")
    expected = dict(protocol=protocol, attempt_id=result["attempt_id"], generation=result["generation"], session=1)
    order = []
    last = 0
    lengths = ("request_bytes", "response_bytes", "request_frame_bytes", "response_frame_bytes")
    for i, (poll, handler) in enumerate(zip(polls, handlers, strict=True), 1):
        require(all(poll.get(k) == handler.get(k) == v for k, v in expected.items()), "UDS provenance")
        require(all(k not in poll and k not in handler for k in ("http", "tls", "cipher", "client_port", "server_port")),
                "UDS metadata")
        require(poll["snapshot"] == handler["snapshot"] == str(i) and int(poll["sent_ns"]) >= last
                and poll["published"] and poll["acknowledged"], "UDS publication")
        last = int(poll["finished_ns"])
        require(last >= int(poll["sent_ns"]), "UDS time")
        if ring:
            require(all(poll[key] == handler[key] == str(i) for key in ("request_publication", "response_publication")),
                    "ring publication")
            require(all(1 <= row["ring_peak"] <= 8 for row in (poll, handler)), "ring depth")
            size = int(poll["request_bytes"]) + int(poll["response_bytes"])
            require(int(poll["copy_bytes"]) == size and int(handler["copy_bytes"]) == 2 * size, "ring copies")
        require(all(poll[k] == handler[k] for k in lengths)
                and all(0 < int(poll[role + "_bytes"]) <= settings["body_limit"] and
                        int(poll[role + "_frame_bytes"]) == int(poll[role + "_bytes"]) + (16 if ring else 4)
                        for role in ("request", "response")), "UDS frame length")
        if reverse:
            require(poll.get("result_id") == handler.get("result_id") and poll.get("command_id") == handler.get("command_id"),
                    "UDS command trace")
            if "command_id" in poll:
                order.append((poll["command_id"], handler["send_index"]))
        elif poll["events"]:
            fields = ("event_id", "event_sha256", "event_send_index")
            require(poll["events"] == 1 and all(poll[k] == handler[k] for k in fields), "UDS event trace")
            order.append((poll["event_id"], poll["event_send_index"]))
    for k in lengths:
        require(sum(int(row[k]) for row in polls) == int(summary[k]), k)
    if ring:
        for role, records in (("cpp", polls), ("java", handlers)):
            require(max(row["ring_peak"] for row in records) == summary["ring_peak"][role], "ring depth")
            require(sum(int(row["copy_bytes"]) for row in records) == int(summary["copy_bytes"][role]), "ring copy total")
    return order


def broker_metrics(qos, polls, handlers, broker):
    def timing(records, field):
        return distribution(int(row[field]) for row in records if field in row)

    return dict(qos=qos, version=broker["version"], placement=broker["placement"],
                request_publish=timing(polls, "request_publish_ns"),
                response_publish=timing(handlers, "response_publish_ns"),
                request_broker_ack=timing(polls, "request_broker_ack_ns"),
                response_broker_ack=timing(handlers, "response_broker_ack_ns"),
                handler=timing(handlers, "handle_ns"),
                cpu_ns=max((x["cpu_ns"] for x in broker["resources"]), default=0),
                rss_bytes=max((x["rss"] for x in broker["resources"]), default=0),
                persisted_bytes=broker["persisted_bytes"])


def quic_metrics(polls):
    phases = {row["quic_phase"]: row for row in polls if "handshake_ns" in row}
    return {
        "initial_ns": phases.get("initial", {}).get("handshake_ns"),
        "resumption_ns": phases.get("resumed", {}).get("handshake_ns"),
        "ticket_wait_ns": phases.get("resumed", {}).get("ticket_wait_ns"),
        "steady": {lane: distribution(int(row["response_ns"]) for row in polls
                                      if row.get("quic_phase") == "steady" and row.get("lane") == lane and row["acknowledged"])
                   for lane in ("telemetry", "commands")},
    }


def idle_metrics(polls, events, processes):
    measured = [event for event in events if event["phase"] == "measuring" and "resources" in event]
    links = [row for row in polls if row["phase"] == "measure"]
    require(measured and all(row["events"] == 0 for row in links), "idle samples")
    nodes = {}
    for role, pid in processes.items():
        samples = [event["resources"]["groups"][str(pid)] for event in measured]
        nodes[role] = dict(cpu_ns=samples[-1]["cpu_ns"] - samples[0]["cpu_ns"],
                           rss_peak_bytes=max(s["rss"] for s in samples),
                           voluntary_switches=max(0, samples[-1]["voluntary_switches"] - samples[0]["voluntary_switches"]))
    return dict(background_exchanges=len(links), exchange_wakeups=max(0, len(links) - bool(links and links[0] == polls[0])),
                request_bytes=sum(int(row["request_bytes"]) for row in links),
                response_bytes=sum(int(row["response_bytes"]) for row in links),
                samples=len(measured), sample_ns=int(measured[-1]["time_ns"]) - int(measured[0]["time_ns"]), nodes=nodes)


def burst_metrics(polls, sends, rate, count, seconds):
    boundaries = (0, count // 4, count // 4 + count // 2, count)
    phases = []
    for name, left, right in zip(("baseline", "burst", "recovery"), boundaries[:-1], boundaries[1:], strict=True):
        start = REFERENCE["scheduled_ns"](left, count, rate, "S03")
        end = seconds * 10**9 if right == count else REFERENCE["scheduled_ns"](right, count, rate, "S03")
        records = [row for row in sends if left < int(row["sequence"]) <= right]
        submitted = {row["sequence"] for row in records if "submitted_ns" in row}
        acknowledged = {row["sequence"] for row in records if "ack_received_ns" in row}
        phases.append(dict(name=name, start_ns=start, end_ns=end, planned=right - left, submitted=len(submitted),
                           acknowledged=len(acknowledged), rejected=right - left - len(submitted)))
    depth = [row["queue_depth"] for row in polls]
    observed = depth + [row["queue_depth_before"] for row in polls]
    require(observed and all(0 <= value <= 512 for value in observed), "burst queue")
    return dict(phases=phases, observed_queue_peak=max(observed), final_queue_depth=depth[-1])


def mixed_metrics(sends, receipts, handlers):
    commands = [row for row in handlers if "urgent_issued_ns" in row]
    results = [row for row in handlers if "urgent_result_ns" in row]
    require(len(commands) == len(results) == 1, "urgent command and result")
    scheduled = int(commands[0]["urgent_scheduled_ns"])
    issued = int(commands[0]["urgent_issued_ns"])
    completed = int(results[0]["urgent_result_ns"])
    require(0 <= scheduled <= issued <= completed, "urgent command timeline")
    lanes = {}
    for kind in ("snapshot", "alert"):
        planned = {row["correlation_id"] for row in sends if row["operation"] == kind}
        delivered = {row["correlation_id"] for row in receipts if row["operation"] == kind}
        require(delivered <= planned, "mixed delivery")
        lanes[kind] = dict(planned=len(planned), delivered=len(delivered), missing=len(planned - delivered))
    fractions = [lane["delivered"] / lane["planned"] for lane in lanes.values() if lane["planned"]]
    squares = sum(value * value for value in fractions)
    return dict(streams=lanes, fairness=sum(fractions)**2 / (len(fractions) * squares) if squares else None,
                urgent=dict(scheduled_ns=scheduled, issued_ns=issued, completed_ns=completed, wait_ns=issued - scheduled,
                            result_ns=completed - issued))


def network_metrics(evidence, polls, manifest):
    catalog = read(Path(__file__).resolve().parents[1] / "contracts/benchmark/v1/scenarios.json")
    scenario = next(item for item in catalog["scenarios"] if item["id"] == "S08")
    request = manifest["request"]
    profile = request["fault_profile"]
    require(evidence["profile"] == profile and evidence["parameters"] == scenario["network_profiles"][profile],
            "network profile")
    expected_start = request["timing"]["warmup_s"] * 10**9 + scenario["offset_after_warmup_ms"] * 10**6
    duration = scenario["duration_ms"] * 10**6
    applied, restored, recovered = (evidence[field] for field in ("applied", "restored", "first_recovered_ack"))
    require(evidence["clean"] and applied and restored and recovered, "network recovery")
    start, end = applied["actual_ns"], restored["actual_ns"]
    require(evidence["planned_start_ns"] == expected_start and evidence["planned_duration_ns"] == duration
            and applied["deviation_ns"] == start - expected_start >= 0 and end - start >= duration
            and recovered["recovery_ns"] == recovered["actual_ns"] - end > 0
            and recovered["acknowledged"] > restored["acknowledged"] >= applied["acknowledged"] > 0, "network timeline")
    require(all(item["kind"] != "netem" for item in evidence["before"] + restored["state"]), "network cleanup")
    queues = [item for item in restored["impact"] if item["kind"] == "netem" and item["handle"] == "1:"]
    require(len(queues) == 1, "network discipline")
    queue, = queues
    packets, dropped, traffic = (queue[key] for key in ("packets", "drops", "bytes"))
    require(packets + dropped > 0 and (profile != "network_outage" or dropped > 0 and packets == 0)
            and (profile != "network_loss" or 0 < dropped and 0 < packets), "network effect")
    windows = {"baseline": [], "affected": [], "recovery": []}
    for row in polls:
        sent, finished = (int(row[key]) for key in ("sent_ns", "finished_ns"))
        if row.get("acknowledged"):
            window = "baseline" if finished < start else "recovery" if sent > end else "affected"
            windows[window].append(finished - sent)
    require(windows["baseline"] and windows["affected"] and windows["recovery"], "network observations")
    result = {"profile": profile, "packets": packets, "dropped": dropped, "bytes": traffic,
              "planned_start_ns": expected_start, "actual_start_ns": start, "duration_ns": end - start,
              "recovery_ns": recovered["recovery_ns"], "exchanges": {name: len(samples) for name, samples in windows.items()},
              "exchange_ns": {name: distribution(samples) for name, samples in windows.items()}}
    if "requested_ns" in applied or "requested_ns" in restored:
        require(all({"requested_ns", "progress_sample_ns"} <= row.keys() for row in (applied, restored)),
                "qdisc transition timestamps")
        restore_start = restored["requested_ns"]
        require(expected_start <= applied["progress_sample_ns"] <= applied["requested_ns"] <= start
                and start + duration <= restored["progress_sample_ns"] <= restore_start <= end, "qdisc command bounds")
        # Progress replies precede tc and can lag actual handler confirmations from a fast sender.
        confirmations = [row for row in polls if row["acknowledged"] and row["events"]]
        require(all("handler_ack_ns" in row and int(row["sent_ns"]) <= int(row["finished_ns"]) <= int(row["handler_ack_ns"])
                    for row in confirmations), "network handler timestamp")
        during = sum(row["events"] for row in confirmations if start <= int(row["handler_ack_ns"]) < restore_start)
        require(profile != "network_outage" or during == 0, "handler confirmation during outage")
        result.update(handler_confirmations_during=during, restore_requested_ns=restore_start)
    return result


def scale_metrics(sends, receipts, polls, events, process, workload):
    devices, = workload["devices"]
    nominal, = workload["rate_per_second"]
    basis = workload["rate_basis"]
    offered = devices * nominal if basis == "per_device" else nominal
    planned = Counter(row["source_id"] for row in sends if row["send_index"] == 0)
    received = Counter(row["source_id"] for row in receipts if not row["duplicate"])
    elapsed = defaultdict(list)
    for row in sends:
        if "ack_received_ns" in row:
            elapsed[row["source_id"]].append(int(row["ack_received_ns"]) - int(row["scheduled_ns"]))
    require(set(planned) == {str(number) for number in range(1, devices + 1)}, "source coverage")
    records = [dict(source_id=source, planned=count, delivered=received[source], missing=count - received[source],
                    scheduled_p95_ns=distribution(elapsed[source])["p95"]) for source, count in planned.items()]
    records.sort(key=lambda row: (-row["missing"], -int(row["scheduled_p95_ns"] or 0), int(row["source_id"])))
    sessions = {(row["client_port"], row["server_port"]) for row in polls if "client_port" in row and "server_port" in row}
    routing_ids = sorted({row["routing_id"] for row in polls if row.get("protocol") == "zmq"})
    points = [event["resources"]["groups"][str(process)] for event in events if "resources" in event]
    require(len(points) > 1, "scale resource samples")
    return dict(logical_sources=len(planned), observed_sources=len(received), rate_basis=basis, offered_rate=offered,
                endpoints=len(sessions) if sessions else None,
                generator=dict(cpu_ns=points[-1]["cpu_ns"] - points[0]["cpu_ns"], rss_peak_bytes=max(p["rss"] for p in points)),
                worst=records[:10], **({"routing_ids": routing_ids} if routing_ids else {}))


def verify_mqtt(folder, polls, handlers, summary, result, manifest, reverse, events):
    settings = manifest["plan"]["settings"]["transport"]
    qos = settings["mqtt_qos"]
    broker = read(folder / "broker.json")
    topic = f"kohmar/{manifest['study_id']}/{result['attempt_id']}/{result['generation']}"
    require(qos in (0, 1, 2) and summary["protocol"] == settings["protocol"] == "mqtt"
            and summary["profile"] == f"mqtt-qos{qos}" and settings["security"] == "mtls"
            and summary["ack"] == settings["ack"] == "handler"
            and summary["poll_ms"] == settings["poll_ms"] == 0, "MQTT profile")
    require(broker["clean"] and broker["security"] == "mtls_acl" and broker["clean_session"]
            and broker["placement"] == "same_host" and broker["protocol"] == "MQTT 3.1.1"
            and broker["topic"] == topic and broker["version"]
            and not broker["persistence"] and not broker["retained_messages"]
            and broker["persisted_bytes"] == 0 and broker["max_in_flight"] == 1
            and broker["queue_capacity"] == 512, "broker profile")
    pids = result["processes"]
    require(pids.keys() == {"cpp", "java"} and len({*pids.values(), broker["pid"]}) == 3
            and min(*pids.values(), broker["pid"]) > 0, "broker isolation")
    resources = [event["resources"]["groups"][str(broker["pid"])] for event in events if "resources" in event]
    require(resources == broker["resources"], "broker resource samples")
    require(len(polls) == len(handlers) == summary["messages"] > 0 and summary["stream_closed"]
            and not summary["stream_errors"], "MQTT completion")
    order = []
    last = -1
    for i, (poll, handler) in enumerate(zip(polls, handlers, strict=True), 1):
        require(poll["attempt_id"] == result["attempt_id"] and poll["generation"] == result["generation"]
                and poll["mqtt_session"] == 1 and poll["published"] and poll["acknowledged"]
                and poll["snapshot"] == handler["snapshot"] == handler["mqtt_snapshot"] == str(i), "MQTT publication")
        for field, value in (("mqtt_qos", qos), ("protocol", "mqtt"), ("request_topic", f"{topic}/cpp/to-java/{i}"),
                             ("response_topic", f"{topic}/java/to-cpp/{i}")):
            require(poll[field] == handler[field] == value, "MQTT route")
        require(last <= int(poll["sent_ns"]) <= int(poll["finished_ns"]), "MQTT exchange order")
        last = int(poll["finished_ns"])
        for row, role in ((poll, "request"), (handler, "response")):
            duration = int(row[role + "_publish_ns"])
            ack = row.get(role + "_broker_ack_ns")
            require(duration >= 0 and (ack is None if qos == 0 else isinstance(ack, str) and int(ack) == duration),
                    "MQTT broker acknowledgment")
        require(int(poll["request_publish_ns"]) <= int(poll["response_ns"]) and int(handler["handle_ns"]) >= 0, "MQTT time")
        for field in ("request_bytes", "response_bytes"):
            require(poll[field] == handler[field] and 0 < int(poll[field]) <= settings["body_limit"], "MQTT payload")
        if reverse:
            require(poll.get("result_id") == handler.get("result_id") and poll.get("command_id") == handler.get("command_id"),
                    "MQTT command trace")
            if "command_id" in poll:
                order.append((poll["command_id"], handler["send_index"]))
        elif poll["events"]:
            require(poll["events"] == 1 and all(poll[key] == handler[key] for key in
                    ("event_id", "event_sha256", "event_send_index")), "MQTT event trace")
            order.append((poll["event_id"], poll["event_send_index"]))
    for field in ("request_bytes", "response_bytes"):
        require(sum(int(row[field]) for row in polls) == int(summary[field]), "MQTT totals")
    verify(broker_metrics(qos, polls, handlers, broker), summary["broker"], "broker metrics")
    return order


def rabbit_metrics(polls, handlers, broker):
    def timing(records, field):
        return distribution(int(row[field]) for row in records if field in row)

    return dict(version=broker["version"], persistence=broker["durability"], delivery_mode=broker["delivery_mode"],
                request_publish=timing(polls, "request_publish_ns"),
                request_broker_ack=timing(polls, "request_broker_ack_ns"),
                before_handler=timing(handlers, "consumer_wait_ns"), handler=timing(handlers, "handle_ns"),
                response_publish=timing(handlers, "response_publish_ns"),
                response_broker_ack=timing(handlers, "response_broker_ack_ns"),
                request_consumer_ack=timing(handlers, "request_consumer_ack_ns"),
                request_redelivered=sum(row.get("request_redelivered", False) for row in handlers),
                response_redelivered=sum(row.get("response_redelivered", False) for row in polls),
                cpu_ns=max((x["cpu_ns"] for x in broker["resources"]), default=0),
                rss_bytes=max((x["rss"] for x in broker["resources"]), default=0),
                persisted_bytes=broker["persisted_bytes"])


def verify_rabbit(folder, polls, handlers, summary, result, manifest, reverse, events):
    broker = read(folder / "broker.json")
    settings = manifest["plan"]["settings"]["transport"]
    topic = f"kohmar.{manifest['study_id']}.{result['attempt_id']}.{result['generation']}"
    expected = dict(clean=True, placement="same_host", topic=topic, protocol="AMQP 0-9-1", security="mtls13_vhost",
                    exchange="direct", virtual_host="/kohmar", queue="classic", durability=True, delivery_mode=2,
                    publisher_confirms=True, manual_consumer_ack=True, prefetch=1, queue_capacity=512, queue_bytes=67108864)
    require(all(broker[k] == v for k,v in expected.items()) and broker["persisted_bytes"] > 0, "RabbitMQ durability")
    require(settings["security"] == "mtls13" and settings["protocol"] == summary["protocol"] == "rabbitmq"
            and settings["ack"] == summary["ack"] == "handler" and settings["poll_ms"] == summary["poll_ms"] == 0
            and summary["profile"] == "rabbit-durable", "RabbitMQ profile")
    pids = result["processes"]
    require(pids.keys() == {"cpp", "java"} and len({*pids.values(), broker["pid"]}) == 3, "RabbitMQ isolation")
    resources = [event["resources"]["groups"][str(broker["pid"])] for event in events if "resources" in event]
    require(resources == broker["resources"], "RabbitMQ resources")
    require(len(polls) == len(handlers) == summary["messages"] > 0 and summary["stream_closed"]
            and not summary["stream_errors"], "RabbitMQ completion")
    order = []
    end = -1
    for i, (poll, handler) in enumerate(zip(polls, handlers, strict=True), 1):
        require(poll["snapshot"] == handler["snapshot"] == handler["rabbit_snapshot"] == str(i)
                and poll["acknowledged"] and poll["published"] and poll["response_consumer_ack"] and handler["request_consumer_ack"]
                and poll["session"] == 1, "RabbitMQ acknowledgment")
        require(all(poll[k] == handler[k] == value for k, value in {
            "protocol": "rabbitmq", "security": "mtls13_vhost", "exchange": topic,
            "request_route": "request", "response_route": "response"}.items()), "RabbitMQ routing")
        require(end <= int(poll["sent_ns"]) <= int(poll["finished_ns"]), "RabbitMQ order")
        end = int(poll["finished_ns"])
        require(0 <= int(poll["request_publish_ns"]) <= int(poll["request_broker_ack_ns"]) <= int(poll["response_ns"])
                and 0 <= int(handler["response_publish_ns"]) <= int(handler["response_broker_ack_ns"])
                and int(handler["request_consumer_ack_ns"]) >= 0, "RabbitMQ separate confirmations")
        for role in ("request","response"):
            require(poll[role + "_bytes"] == handler[role + "_bytes"]
                    and 2 <= int(poll[role + "_bytes"]) <= settings["body_limit"]
                    and poll[role + "_sha256"] == handler[role + "_sha256"]
                    and re.fullmatch(r"[a-f0-9]{64}", poll[role + "_sha256"]), "RabbitMQ body")
        if reverse:
            require(poll.get("result_id") == handler.get("result_id") and poll.get("command_id") == handler.get("command_id"),
                    "RabbitMQ command trace")
            if "command_id" in poll:
                order.append((poll["command_id"], handler["send_index"]))
        elif poll["events"]:
            require(poll["events"] == 1 and all(poll[k] == handler[k] for k in ("event_id","event_sha256","event_send_index")),
                    "RabbitMQ event")
            order.append((poll["event_id"], poll["event_send_index"]))
    for role in ("request","response"):
        field = role + "_bytes"
        require(sum(int(row[field]) for row in polls) == int(summary[field]), "RabbitMQ totals")
    verify(rabbit_metrics(polls, handlers, broker), summary["broker"], "RabbitMQ broker metrics")
    return order


def nats_metrics(polls, handlers, broker):
    def timing(records, field):
        return distribution(int(row[field]) for row in records if field in row)

    return dict(version=broker['version'], persistence=broker['persistence'],
                request_publish=timing(polls, 'request_publish_ns'), request_flush=timing(polls, 'request_flush_ns'),
                request_broker_ack=timing(polls, 'request_broker_ack_ns'), handler=timing(handlers, 'handle_ns'),
                request_consumer_ack=timing(handlers, 'request_consumer_ack_ns'),
                response_publish=timing(handlers, 'response_publish_ns'), response_flush=timing(handlers, 'response_flush_ns'),
                response_broker_ack=timing(handlers, 'response_broker_ack_ns'),
                response_consumer_ack=timing(polls, 'response_consumer_ack_ns'),
                cpu_ns=max((x['cpu_ns'] for x in broker['resources']), default=0),
                rss_bytes=max((x['rss'] for x in broker['resources']), default=0), persisted_bytes=broker['persisted_bytes'])


def verify_nats(folder, polls, handlers, summary, result, manifest, reverse, events):
    broker = read(folder / 'broker.json')
    settings = manifest['plan']['settings']['transport']
    delivery = settings['nats_delivery']
    durable = delivery == 'jetstream'
    namespace = f"kohmar.{manifest['study_id']}.{result['attempt_id']}.{result['generation']}"
    expected = dict(clean=True, placement='same_host', topic=namespace, protocol='NATS', security='mtls13',
                    persistence=durable, publisher_ack=durable, manual_ack=durable, max_in_flight=1,
                    queue_capacity=512, queue_bytes=67108864)
    require(all(broker[k] == value for k, value in expected.items()) and (broker['persisted_bytes'] > 0) == durable,
            'NATS broker policy')
    require(settings['security'] == 'mtls13' and settings['protocol'] == summary['protocol'] == 'nats'
            and settings['ack'] == summary['ack'] == 'handler' and settings['poll_ms'] == summary['poll_ms'] == 0
            and summary['profile'] == 'nats-' + delivery, 'NATS profile')
    processes = result['processes']
    require(processes.keys() == {'cpp', 'java'} and len({*processes.values(), broker['pid']}) == 3, 'NATS isolation')
    resources = [event['resources']['groups'][str(broker['pid'])] for event in events if 'resources' in event]
    require(resources == broker['resources'], 'NATS resources')
    require(len(polls) == len(handlers) == summary['messages'] > 0 and summary['stream_closed']
            and not summary['stream_errors'], 'NATS completion')
    order = []
    end = -1
    for index, (poll, handler) in enumerate(zip(polls, handlers, strict=True), 1):
        require(poll['acknowledged'] and poll['published'] and poll['snapshot'] == handler['snapshot']
                == handler['nats_snapshot'] == str(index), 'NATS handler receipt')
        require(all(poll[k] == handler[k] == value for k, value in dict(protocol='nats', security='mtls13',
            jetstream=durable, request_subject=namespace + '.request', response_subject=namespace + '.response').items()),
            'NATS subject')
        require(end <= int(poll['sent_ns']) <= int(poll['finished_ns']), 'NATS exchange order')
        end = int(poll['finished_ns'])
        for side, row in (('request', poll), ('response', handler)):
            ack = '_broker_ack_ns' if durable else '_flush_ns'
            require(int(row[side + ack]) >= int(row[side + '_publish_ns']) >= 0, 'NATS publish completion')
            require(poll[side + '_bytes'] == handler[side + '_bytes']
                    and 2 <= int(poll[side + '_bytes']) <= settings['body_limit']
                    and poll[side + '_sha256'] == handler[side + '_sha256']
                    and re.fullmatch(r'[a-f0-9]{64}', poll[side + '_sha256']), 'NATS body')
            if durable:
                require(poll[side + '_stream_sequence'] == handler[side + '_stream_sequence'] == str(index)
                        and not row[side + '_duplicate_publish'], 'JetStream ordering')
        if durable:
            require(int(handler['request_consumer_ack_ns']) >= 0 and int(poll['response_consumer_ack_ns']) >= 0
                    and handler['request_delivery_count'] == poll['response_delivery_count'] == '1', 'JetStream consumer ACK')
        if reverse:
            require(poll.get('result_id') == handler.get('result_id') and poll.get('command_id') == handler.get('command_id'),
                    'NATS command trace')
            if 'command_id' in poll:
                order.append((poll['command_id'], handler['send_index']))
        elif poll['events']:
            require(poll['events'] == 1 and all(poll[k] == handler[k] for k in ('event_id', 'event_sha256', 'event_send_index')),
                    'NATS event')
            order.append((poll['event_id'], poll['event_send_index']))
    for side in ('request', 'response'):
        field = side + '_bytes'
        require(sum(int(row[field]) for row in polls) == int(summary[field]), 'NATS totals')
    verify(nats_metrics(polls, handlers, broker), summary['broker'], 'NATS metrics')
    return order


def kafka_metrics(polls, handlers, broker):
    def timing(records, field):
        return distribution(int(row[field]) for row in records if field in row)

    return dict(version=broker["version"], persistence=True, key=broker["key"], partitions=broker["partition_count"],
                replicas=broker["replicas"], request_publish=timing(polls, "request_publish_ns"),
                request_broker_ack=timing(polls, "request_broker_ack_ns"), handler=timing(handlers, "handle_ns"),
                request_consumer_ack=timing(handlers, "request_commit_ns"), request_lag=timing(handlers, "request_lag"),
                response_publish=timing(handlers, "response_publish_ns"),
                response_broker_ack=timing(handlers, "response_broker_ack_ns"),
                response_commit=timing(polls, "response_commit_ns"),
                cpu_ns=max((x["cpu_ns"] for x in broker["resources"]), default=0),
                rss_bytes=max((x["rss"] for x in broker["resources"]), default=0), persisted_bytes=broker["persisted_bytes"])


def verify_kafka(folder, polls, handlers, sends, summary, result, manifest, reverse, events):
    broker = read(folder / "broker.json")
    settings = manifest["plan"]["settings"]["transport"]
    namespace = f"kohmar.{manifest['study_id']}.{result['attempt_id']}.{result['generation']}"
    expected = dict(clean=True, placement="same_host", topic=namespace, protocol="Kafka", security="mtls13",
                    partition_count=1, replicas=1, key="lab", batch_size=1, linger_ms=0, acknowledgments="all",
                    auto_commit=False, flush_interval_messages=1)
    require(all(broker[k] == value for k, value in expected.items()) and broker["persisted_bytes"] > 0, "Kafka policy")
    require(settings["security"] == "mtls13" and settings["protocol"] == summary["protocol"] == "kafka"
            and settings["ack"] == summary["ack"] == "handler" and settings["poll_ms"] == summary["poll_ms"] == 0
            and summary["profile"] == "kafka-ordered", "Kafka profile")
    pids = result["processes"]
    require(pids.keys() == {"cpp", "java"} and len({*pids.values(), broker["pid"]}) == 3, "Kafka isolation")
    resources = [event["resources"]["groups"][str(broker["pid"])] for event in events if "resources" in event]
    require(resources == broker["resources"], "Kafka resources")
    require(len(polls) == len(handlers) == summary["messages"] > 0 and summary["stream_closed"]
            and not summary["stream_errors"], "Kafka completion")
    order = []
    late_batches = []
    timing = manifest["request"]["timing"]
    deadline = sum(timing[key] for key in ("warmup_s", "measure_s", "drain_s")) * 10**9
    end = -1
    for offset, (poll, handler) in enumerate(zip(polls, handlers, strict=True)):
        snapshot = str(offset + 1)
        late = poll.get("late_ack_ns")
        if late is None:
            require(poll["acknowledged"], "Kafka handler receipt")
        else:
            require(not poll["acknowledged"] and offset + 1 == len(polls)
                    and int(poll["sent_ns"]) < deadline < int(late)
                    and int(poll["finished_ns"]) <= int(late), "Kafka late ACK timing")
        require(poll["published"] and poll["snapshot"] == handler["snapshot"]
                == handler["kafka_snapshot"] == snapshot, "Kafka handler receipt")
        require(all(poll[k] == handler[k] == value for k, value in dict(
            protocol="kafka", security="mtls13", key="lab", partition=0, request_topic=namespace + ".request",
            response_topic=namespace + ".response", request_offset=str(offset), response_offset=str(offset)).items()), "Kafka record order")
        require(end <= int(poll["sent_ns"]) <= int(poll["finished_ns"]), "Kafka exchange order")
        end = int(poll["finished_ns"])
        require(0 <= int(poll["request_publish_ns"]) <= int(poll["request_broker_ack_ns"]) <= int(poll["response_ns"])
                and 0 <= int(handler["response_publish_ns"]) <= int(handler["response_broker_ack_ns"])
                and int(poll["response_commit_ns"]) >= 0 and int(handler["request_commit_ns"]) >= 0
                and int(handler["request_lag"]) >= 0, "Kafka broker and offset confirmations")
        for role in ("request", "response"):
            require(poll[role + "_bytes"] == handler[role + "_bytes"] == poll.get("uncompressed_bytes" if role == "request" else "response_bytes")
                    and 2 <= int(poll[role + "_bytes"]) <= settings["body_limit"]
                    and poll[role + "_sha256"] == handler[role + "_sha256"]
                    and re.fullmatch(r"[a-f0-9]{64}", poll[role + "_sha256"]), "Kafka body")
        if reverse:
            expected_command = handler.get("command_id") if late is None else None
            require(poll.get("result_id") == handler.get("result_id") and poll.get("command_id") == expected_command,
                    "Kafka command trace")
            if "command_id" in poll:
                order.append((poll["command_id"], handler["send_index"]))
        elif poll["events"]:
            require(poll["events"] == 1 and all(poll[k] == handler[k] for k in ("event_id", "event_sha256", "event_send_index")),
                    "Kafka event")
            order.append((poll["event_id"], poll["event_send_index"]))
            if late is not None:
                late_batches.append((snapshot, poll["event_id"]))
    require(late_batches == [(row["batch_id"], row["correlation_id"]) for row in sends
                             if row["outcome"] == "timeout" and row.get("reason_code") == "ack_after_deadline"],
            "Kafka late ACK journal")
    for role in ("request", "response"):
        field = role + "_bytes"
        require(sum(int(row[field]) for row in polls) == int(summary[field]), "Kafka totals")
    verify(kafka_metrics(polls, handlers, broker), summary["broker"], "Kafka broker metrics")
    return order


def long_poll_metrics(polls, hold_ms):
    return dict(hold_ms=hold_ms, empty_timeouts=sum(row.get("poll_outcome") == "timeout" for row in polls),
                command_waits=sum(row.get("poll_outcome") == "command" and int(row["poll_wait_ns"]) > 0 for row in polls),
                max_wait_ns=str(max((int(row.get("poll_wait_ns", 0)) for row in polls), default=0)))


def sse_metrics(notifications, publications, polls, handlers):
    observed = [row for row in notifications if "sse_id" in row]
    sent = {(row["client_port"], row["server_port"], str(row["id"]), row["send_index"]): row for row in publications}
    require(len(sent) == len(publications), "SSE publication identity")
    ports = {(row["client_port"], row["server_port"]) for row in polls if "client_port" in row}
    positions = {}
    for row in observed:
        key = (row["sse_client_port"], row["sse_server_port"], row["sse_id"], row["sse_send_index"])
        publication = sent.get(key)
        require(publication is not None and key[:2] not in ports, "independent SSE connection")
        require(publication["method"] == "GET" and publication["route"] == "/benchmark/v1/sse/events"
                and publication["media"] == "text/event-stream" and publication["http"] == "HTTP/1.1"
                and publication["tls"] == row["sse_tls"] and row["sse_tls"] in ("TLSv1.2", "TLSv1.3")
                and publication["client"] == row["sse_client"] and publication["server"] == row["sse_server"]
                and publication["command_id"] == row["sse_command_id"] and publication["resume"] == int(row["sse_resume"])
                and publication["sha256"] == row["sse_sha256"] and publication["event_bytes"] == int(row["sse_bytes"]),
                "SSE event bytes and resume")
        position = int(row["sse_id"])
        previous = positions.setdefault(row["sse_command_id"], row)
        if previous is not row:
            require(row["sse_session"] > previous["sse_session"] and row["sse_send_index"] >= previous["sse_send_index"]
                    and row["sse_resume"] == row["sse_id"] == previous["sse_id"], "SSE replay position")
            positions[row["sse_command_id"]] = row
        require(position <= len(positions) and position != 0, "SSE position")
    results_by_snapshot = {row["snapshot"]: row for row in handlers}
    for poll in polls:
        if not poll["acknowledged"]:
            continue
        handler = results_by_snapshot.get(poll["snapshot"])
        require(handler is not None, "REST response identity")
        require(handler["commands"] == 0, "REST response carries no notification")
        if poll.get("result_id"):
            require(poll["result_id"] in positions and poll["result_id"] == handler.get("result_id"), "SSE result identity")
    return dict(observed=len(observed), published=len(publications), unique=len(positions),
                repeats=len(observed) - len(positions), sessions=len({row["sse_session"] for row in observed}),
                reconnect_errors=len(notifications) - len(observed), received_bytes=str(sum(int(row["sse_bytes"]) for row in observed)),
                results=sum(row.get("result_id") is not None for row in handlers))


def verify_attempt(folder):
    config = read(folder / "plan.json")
    manifest = config["manifest"]
    repeat = config["repeat"]
    run = manifest["runs"][repeat]
    plan = manifest["plan"]
    request = manifest["request"]
    load = request["workload"]
    choice, = request["variants"]
    rate, = load["rate_per_second"]
    devices, = load["devices"]
    if load.get("rate_basis") == "per_device":
        rate *= devices
    size, = load["payload_bytes"]
    seconds = request["timing"]["measure_s"]
    count = rate * seconds
    scenario = request.get("scenario", {}).get("id")
    seed = int(load["seed"])
    summary = read(folder / "summary.json")
    result = read(folder / "result.json")
    adapters = {"T01": ("json", "application/json", "/device/v1/exchange"),
                "T05": ("protobuf", "application/grpc+proto", "/kohmar.transport.v1.Exchange/Transfer"),
                "T04": ("protobuf", "application/x-protobuf", "/benchmark/v1/stream"),
                "T03": ("json", "application/json", "/benchmark/v1/stream"),
                "T02": ("protobuf", "application/x-protobuf", "/benchmark/v1/protobuf")}
    adapters.update(T06=("protobuf", None, None), T07=("protobuf", None, None), T10=("protobuf", None, None),
                    T12=("json", None, None), T13=adapters["T05"], T14=("json", "application/json", "/benchmark/v1/long-poll"),
                    T15=("json", "application/json", "/benchmark/v1/sse/results"), T16=("protobuf", None, None),
                    T17=("protobuf", "application/grpc+proto", "/kohmar.transport.v1.ExchangeUnary/Transfer"),
                    T18=("protobuf", None, None), T19=("protobuf", None, None), T20=("protobuf", None, None),
                    T21=("protobuf", None, None), T22=("protobuf", None, None))
    adapter = config["adapter"]
    local = adapter in ("T06", "T07", "T12")
    unix_rpc = adapter == "T13"
    long_poll = adapter == "T14"
    sse = adapter == "T15"
    tcp = adapter == "T16"
    unary = adapter == "T17"
    curve = adapter == "T18"
    quic = adapter == "T19"
    mqtt = adapter == "T10"
    rabbit = adapter == "T20"
    kafka = adapter == "T21"
    nats = adapter == "T22"
    require(adapter in adapters and adapter == choice["adapter"] == summary["adapter"], "adapter")
    codec, media, route = adapters[adapter]
    require(choice["codec"] == codec, "codec")
    if adapter in ("T05", "T13"):
        require((folder / "service.proto").read_bytes() == (REFERENCE["ROOT"] / "codec/service.proto").read_bytes(), "service")
    if unary:
        require((folder / "unary.proto").read_bytes() == (REFERENCE["ROOT"] / "codec/service_unary.proto").read_bytes(), "unary service")
    if codec == "protobuf":
        for name in ("messages.proto", "transport.proto"):
            require((folder / name).read_bytes() == (REFERENCE["ROOT"] / "codec" / name).read_bytes(), "schema")
    require(summary["profile"] == choice["profile"] and request == plan["parameters"], "profile")
    require(manifest["plan_sha256"] == digest(plan) == summary["plan_sha256"], "plan hash")
    variant = json.loads(encode(plan))
    del variant["parameters"]["repetitions"]
    require(run["variant_id"] == digest(variant) and run["attempt_id"] == result["attempt_id"], "variant or attempt")
    require(result["clean"] and result["status"] == "complete", "incomplete")
    require(result["plan"] == checksum((folder / "plan.json").read_bytes()), "execution hash")
    for side in ("before", "after"):
        passport = read(folder / (side + ".json"))
        require(all(passport[k] == result[k] for k in ("attempt_id", "generation", "plan")), "passport")
        if unix_rpc:
            require(passport["network"] is None, "local RPC passport")
    events = read(folder / "events.json")
    require([e["command"] for e in events if e["command"] != "status"] == ["link", "start", "drain", "report", "stop"],
            "control order")
    require(all(a["sequence"] < b["sequence"] and int(a["time_ns"]) <= int(b["time_ns"])
                for a, b in zip(events, events[1:])), "control sequence")
    require(run["count"] == str(count) and run["repeat_index"] == repeat, "count")
    require(digest([str(REFERENCE["scheduled_ns"](i, count, rate, scenario, seed=seed, repeat=repeat)) for i in range(count)])
            == run["schedule_sha256"], "schedule hash")
    expected = hashlib.sha256()
    expected_content = {}
    operations = {}
    for i in range(count):
        alert = (scenario == "S02" and i % 20 == 0) or (scenario == "S06" and i % 4 != 0)
        corpus = "alert" if alert else load["corpus"]
        obj = REFERENCE["message"](seed, repeat, i, corpus, size, scenario, devices=devices)
        expected.update(encode(obj) + b"\n")
        expected_content[obj["correlation_id"]] = obj["content_sha256"]
        operations[obj["correlation_id"]] = corpus
    require(run["inputs_sha256"] == expected.hexdigest() == summary["inputs_sha256"], "inputs")
    reverse = load["direction"] == "java_to_cpp"
    require(load["direction"] == summary["direction"], "direction")
    identity = {k: run[k] for k in ("attempt_id", "variant_id", "run_id")}
    identity.update(schema_version=1, study_id=manifest["study_id"], stream_id="main",
                    direction=load["direction"], payload_bytes=size)
    if local or mqtt or rabbit or kafka or nats:
        require(request["placement"] == "same_host" and (mqtt or rabbit or kafka or nats or choice["profile"] == "local")
                and config["generation"] == result["generation"], "placement or generation")
        identity["generation"] = result["generation"]
    sends = journal(folder, identity, "java" if reverse else "cpp", "sender")
    receipts = journal(folder, identity, "cpp" if reverse else "java", "receiver")
    require(all(row["operation"] == operations.get(row["correlation_id"]) for row in sends + receipts), "operation")
    report = calculate(sends, receipts, rate, size, seconds, request["timing"]["drain_s"], scenario,
                       seed=seed, repeat=repeat, devices=devices)
    polls = rows(folder / "polls.jsonl")
    handlers = rows(folder / "handler.jsonl")
    all_handlers = handlers
    if sse:
        notifications, publications = ([row for row in records if row.get("channel") == "sse"] for records in (polls, handlers))
        polls, handlers = ([row for row in records if row.get("channel") != "sse"] for records in (polls, handlers))
    if quic:
        # A reply may reach the client before its worker appends the journal row.
        handlers = sorted(handlers, key=lambda row: int(row["snapshot"]))
    if scenario == "S01":
        require(request["placement"] == "same_host" and count == 0 and not receipts and not sends
                and all(row["events"] == 0 for row in polls), "idle workload")
        verify(idle_metrics(polls, events, result["processes"]), summary["idle"], "idle resources")
    if scenario in ("S03", "S06"):
        verify(burst_metrics(polls, sends, rate, count, seconds), summary["burst"], "burst timeline")
    if scenario == "S06":
        require(summary["commands"] == 1, "urgent effect")
        verify(mixed_metrics(sends, receipts, all_handlers), summary["mixed"], "mixed workload")
    if sse:
        verify(sse_metrics(notifications, publications, polls, handlers), summary["sse"], "SSE and REST summary")
        if reverse:
            events_received = [(row["sse_command_id"], row["sse_send_index"]) for row in notifications if "sse_id" in row]
            if request.get("fault_profile") == "command_timeout":
                events_received = [entry for entry in events_received if entry[0] != "1-1"]
            require(events_received == [(row["correlation_id"], row["send_index"]) for row in receipts]
                    and all(row["events"] == 0 and row["results"] == 1 for row in polls), "SSE command handler boundary")
    if scenario == "S08":
        verify(network_metrics(read(folder / "network.json"), polls, manifest), summary["network"], "network effects")
    if scenario == "S09":
        verify(scale_metrics(sends, receipts, polls, events, result["processes"]["cpp"], load), summary["scale"], "source scale")
    if scenario == "S10":
        from interaction.endurance import metrics
        verify(metrics(folder), summary["endurance"], "endurance observations")
    if local or mqtt or rabbit or kafka or nats:
        if adapter == "T07":
            for side in ("before", "after"):
                require(read(folder / (side + ".json"))["artifacts"]["ring"] == config["ring_sha256"], "ring build")
        if rabbit:
            order = verify_rabbit(folder, polls, handlers, summary, result, manifest, reverse, events)
            if config.get("test_fault") == "redeliver":
                requeued = [row for row in handlers if row["request_redelivered"]]
                require(len(requeued) == 1 and requeued[0]["consumer_epoch"] == 2 and requeued[0]["consumer_reconnected"]
                        and sum(row["duplicate"] for row in receipts) == 1, "RabbitMQ consumer redelivery")
            else:
                require(not any(row["request_redelivered"] for row in handlers), "unexpected RabbitMQ redelivery")
        elif nats:
            order = verify_nats(folder, polls, handlers, summary, result, manifest, reverse, events)
        elif kafka:
            order = verify_kafka(folder, polls, handlers, sends, summary, result, manifest, reverse, events)
        elif mqtt:
            order = verify_mqtt(folder, polls, handlers, summary, result, manifest, reverse, events)
        else:
            order = verify_ipc(polls, handlers, summary, result, plan["settings"]["transport"], reverse)
        if request.get("fault_profile") == "command_timeout":
            order = [entry for entry in order if entry[0] != "1-1"]
        observed = [(row["correlation_id"], row["send_index"]) for row in receipts
                    if not (rabbit and config.get("test_fault") == "redeliver" and row["duplicate"])]
        sequences = [global_ordinal(*key.split("-"), devices) for key, _ in order]
        require(order == observed and sequences == sorted(sequences if scenario == "S04" else set(sequences)), "delivery order")
        require(all(row.get("payload_sha256") == expected_content[row["correlation_id"]] and row["ack_level"] == "handler"
                    for row in receipts)
                and all(row.get("payload_sha256") == expected_content[row["correlation_id"]]
                        for row in sends if "batch_id" in row)
                and all(row["event_sha256"] == expected_content[row["event_id"]] for row in polls if "event_id" in row),
                "delivery content")
        verify(report, read(folder / "report.json"), "report")
        verify(report, summary["report"], "summary")
        return report
    grpc = adapter == "T05" or unix_rpc or unary
    stream = grpc or tcp or curve or quic or adapter in ("T03", "T04")
    protocol = "grpc" if grpc else "tcp" if tcp else "zmq" if curve else "quic" if quic else "wss" if stream else "https"
    require(len(polls) == len(handlers) == summary["messages" if stream else "http_requests"]
            and (bool(polls) or (sse and reverse and report["acknowledged"] == "0")), "frames")
    if stream:
        require(summary["protocol"] == protocol and summary["poll_ms"] == 0, "stream profile")
        require(summary["stream_closed"] and not summary["stream_errors"], "stream close")
    settings = plan["settings"]["transport"]
    security = ("curve",) if curve else ("mtls13",) if quic else ("mtls", "mtls12")
    require(settings["security"] in security and settings["protocol"] == protocol and settings["ack"] == "handler"
            and settings["poll_ms"] == summary["poll_ms"], "settings")
    addresses = {"client": "127.0.0.1", "server": "127.0.0.1"}
    if unix_rpc:
        require(request["placement"] == "same_host" and choice["profile"] == "local", "local RPC placement")
    if curve:
        require(request["placement"] == "same_host" and choice["profile"] == "controlled"
                and settings.get("key_profile") == "curve-fixture" and "certificate_profile" not in settings
                and summary["security"] == "curve" and summary["kind"] == "agents-zmq", "CURVE placement and keys")
        for side in ("before", "after"):
            passport = read(folder / (side + ".json"))
            require(passport["network"]["interface"] == "lo" and passport["network"]["transport"] == "tcp"
                    and all(name in passport["dependencies"] for name in ("jeromq-0.6.0.jar", "jnacl-1.0.0.jar"))
                    and any(name.startswith("libzmq.so.") for name in passport["dependencies"]), "ZeroMQ runtime")
    if quic:
        require(request["placement"] == "same_host" and choice["profile"] == "controlled"
                and settings.get("certificate_profile") == "fixture" and summary["security"] == "mtls13"
                and summary["kind"] == "agents-quic", "QUIC placement and TLS")
        for side in ("before", "after"):
            passport = read(folder / (side + ".json"))
            require(passport["network"]["interface"] == "lo" and passport["network"]["transport"] == "udp"
                    and "libkohmar_quic.so" in passport["dependencies"], "QUIC runtime")
        require(len(polls) >= 2 and [row["quic_phase"] for row in polls] ==
                ["initial", "resumed"] + ["steady"] * (len(polls) - 2), "QUIC handshake stages")
        require(len({(row["session"], row["stream_id"]) for row in polls}) == len(polls), "QUIC stream reuse")
        verify(quic_metrics(polls), summary["quic"], "QUIC handshake and steady streams")
    if request["placement"] == "two_hosts":
        for key, role in (("client", "cpp"), ("server", "java")):
            node = result["agents"][role]["node"]
            require(node["clean"] and node["before"] == node["after"], "node cleanup")
            addresses[key] = node["before"]["ip"]
        require(addresses["client"] != addresses["server"], "node separation")
    if stream:
        expected = dict(connection="cold" if unary and choice["profile"] == "unary-cold" else "reuse",
                        security="curve" if curve else "mtls13" if quic else "mtls", compression="off", method="unary" if unary else "stream", batch_limit=1,
                        initial_poll="none", missed_tick="none")
        require(all(settings[key] == value for key, value in expected.items()), "stream settings")
    elif long_poll:
        require(choice["profile"] == "long-poll" and settings["hold_ms"] == 750
                and settings["poll_ms"] == (0 if reverse else 500) and settings["batch_limit"] == 64
                and settings["connection"] == "reuse" and settings["security"] == "mtls"
                and settings["method"] == "POST", "long-poll settings")
    elif sse:
        require(choice["profile"] == "sse-rest" and settings["notification"] == "sse"
                and settings["poll_ms"] == (0 if reverse else 500) and settings["batch_limit"] == 64
                and settings["connection"] == "reuse" and settings["security"] == "mtls"
                and settings["method"] == "POST", "SSE and REST settings")
    else:
        require(settings["poll_ms"] in (100, 500, 2000) and settings["batch_limit"] == 64
                and settings["method"] == "POST", "HTTP settings")
    tcp_fields = ("client", "server", "client_port", "server_port")
    unix_fields = {"socket_family": "AF_UNIX", "socket_path": "../ipc.sock", "socket_driver": "netty-epoll"}
    sessions = {row["transport_id"] if unary else row["session"] if unix_rpc or curve or quic else (row["client_port"], row["server_port"]) for row in polls}
    expected_sessions = {"two": 2, "cold": len(polls)}.get(settings["connection"], int(bool(polls)))
    require(len(sessions) == (2 if quic else expected_sessions), "connections")
    timing = request["timing"]
    deadline = (timing["warmup_s"] + seconds + timing["drain_s"]) * 10**9
    late_batches = []
    last = -1
    for i, (poll, handler) in enumerate(zip(polls, handlers, strict=True)):
        require(poll.get("compression", "off") == settings["compression"] == handler.get("compression", "off"), "compression")
        if not (curve or quic) and ("uncompressed_bytes" in poll or "uncompressed_bytes" in handler or settings["compression"] != "off"):
            require(poll["uncompressed_bytes"] == handler["uncompressed_bytes"], "inflated size")
            if settings["compression"] == "off":
                require(poll["uncompressed_bytes"] == poll["request_bytes"], "body size")
        if settings["security"] == "mtls12":
            require(poll["tls"] == "TLSv1.2", "TLS restriction")
        if not (tcp or curve or quic) and (adapter != "T01" or "media" in poll or "media" in handler):
            require(poll["media"] == handler["media"] == media and poll["route"] == handler["route"] == route, "protocol")
        require(poll["snapshot"] == str(i+1) and int(poll["sent_ns"]) >= last, "overlap")
        last = int(poll["finished_ns"])
        require(all(poll[k] == handler[k] for k in ("snapshot", "request_bytes", "response_bytes")), "path")
        if quic:
            require(all(poll[k] == handler[k] for k in ("lane", "session", "resumed", "stream_id"))
                    and poll["protocol"] == handler["protocol"] == "quic"
                    and poll["security"] == handler["security"] == "mtls13"
                    and poll["session"] == (1 if i == 0 else 2) and poll["resumed"] == (i > 0)
                    and int(poll["stream_id"]) % 4 == 0 and poll["lane"] in ("commands", "telemetry")
                    and (not poll["events"] if poll["lane"] == "commands" else not poll["results"])
                    and (not reverse or poll["lane"] == "commands")
                    and (("handshake_ns" in poll) == (i < 2)) and (i >= 2 or int(poll["handshake_ns"]) > 0),
                    "QUIC lane and handshake evidence")
        elif curve:
            require(all(poll[k] == handler[k] == v for k, v in
                        {"protocol": "zmq", "security": "curve", "mode": "router-dealer", "routing_id": "client-cpp"}.items())
                    and handler["zmq_snapshot"] == poll["snapshot"] and poll["session"] == 1
                    and poll["reused"] == (i > 0) and not any("http" in row or "tls" in row for row in (poll, handler)),
                    "ZeroMQ routing")
        else:
            protocol_fields = ("protocol", "framing", "session") if tcp else ("http",)
            require(all(poll[k] == handler[k] for k in ("cipher", "tls", *protocol_fields))
                    and poll["tls"] in ("TLSv1.2", "TLSv1.3"), "TLS")
        if unix_rpc:
            require(not any(k in poll or k in handler for k in tcp_fields)
                    and all(poll[k] == handler[k] == v for k, v in unix_fields.items()), "AF_UNIX path")
        elif not (curve or quic):
            require(all(poll[k] == handler[k] for k in tcp_fields)
                    and all(poll[k] == v for k, v in addresses.items()), "TCP path")
        if unary:
            cold = settings["connection"] == "cold"
            require(poll["http"] == "HTTP/2" and poll["session"] == handler["session"] == i + 1
                    and poll["channel"] == (i + 1 if cold else 1) and poll["reused"] == (not cold and i > 0)
                    and poll["transport_id"] == handler["transport_id"] > 0
                    and ("setup_and_first_reply_ns" in poll) == (cold or i == 0) and poll["library_retries"] == 0
                    and "half_closed" not in poll and poll["rpc_status"] == 0 and 0 < poll["deadline_ms"] <= 5000
                    and poll["peer"] == "ipv4:" + addresses["server"] + ":" + str(handler["server_port"])
                    and int(handler["rpc_wait_ns"]) >= 0, "unary RPC lifecycle")
        elif grpc:
            peer = "unix:../ipc.sock" if unix_rpc else "ipv4:" + addresses["server"] + ":" + str(handler["server_port"])
            require(poll["http"] == "HTTP/2" and poll["session"] == handler["session"] == 1
                    and poll["library_retries"] == 0 and poll["peer"] == peer, "RPC")
            if count and scenario != "S06" and i + 1 == len(polls) and report["acknowledged"] == report["planned"]:
                require(poll["half_closed"] and poll["rpc_status"] == 0, "half-close")
        elif tcp or curve or quic:
            require(curve or quic or (poll["protocol"] == "tcp" and poll["framing"] == "uint32be:protobuf-v1" and poll["session"] == 1
                    and not any("http" in row or "route" in row for row in (poll, handler))), "TCP framing")
            for kind in ("request", "response"):
                require(re.fullmatch(r"[a-f0-9]{64}", poll[kind + "_sha256"]) is not None
                        and poll[kind + "_sha256"] == handler[kind + "_sha256"]
                        and int(poll[kind + "_frame_bytes"]) == int(handler[kind + "_frame_bytes"]) == int(poll[kind + "_bytes"]) + (8 if curve else 5 if quic else 4)
                        and 2 <= int(poll[kind + "_bytes"]) <= settings["body_limit"], "wire bytes")
        elif stream:
            require(poll["http"] == "WebSocket/13" and handler["session"] == 1 and handler["fragments"] == 2
                    and poll["upgrade"] == handler["upgrade"] == 101 and poll["opcode"] == handler["opcode"] == (2 if adapter == "T04" else 1)
                    and poll["request_frame_bytes"] == handler["request_frame_bytes"]
                    and poll["response_frame_bytes"] == handler["response_frame_bytes"], "websocket")
        else:
            require(poll["http"] == "HTTP/1.1" and int(poll["request_http_bytes"]) > int(poll["request_bytes"])
                    and int(poll["response_http_bytes"]) > int(poll["response_bytes"]), "HTTP envelope")
        if long_poll:
            hold = int(poll["poll_wait_ns"])
            outcome = poll["poll_outcome"]
            budget = poll["poll_budget_ms"]
            require(budget == handler["poll_budget_ms"] and 0 <= budget <= settings["hold_ms"]
                    and poll["poll_wait_ns"] == handler["poll_wait_ns"] and outcome == handler["poll_outcome"]
                    and not handler.get("reply_write_failed") and 0 <= hold <= int(poll["response_ns"]), "long-poll hold")
            if not reverse or poll["results"]:
                require(outcome == "immediate" and hold == 0, "immediate exchange")
            elif outcome == "timeout":
                require(budget > 0 and hold >= budget * 10**6 and handler["commands"] == 0, "long-poll timeout")
            elif outcome == "command":
                require(handler["commands"] == 1, "command arrived")
            else:
                require(outcome == "immediate" and hold == 0 and handler["commands"] == 0, "completed command series")
        require(last >= int(poll["sent_ns"]) and 0 <= poll["events"] <= settings["batch_limit"], "exchange")
        if "late_ack_ns" in poll:
            verified = int(poll["late_ack_ns"])
            require(grpc and not poll["acknowledged"] and i + 1 == len(polls)
                    and int(poll["sent_ns"]) < deadline < verified and last <= verified, "late ACK timing")
            if not reverse and poll["events"]:
                late_batches.append((poll["snapshot"], poll["pending_id"]))
        else:
            require(poll["acknowledged"], "exchange acknowledgment")
        if reverse:
            expected_command = handler.get("command_id") if poll["acknowledged"] else None
            require(poll.get("result_id") == handler.get("result_id")
                    and poll.get("command_id") == expected_command, "command trace")
    require(late_batches == [(row["batch_id"], row["correlation_id"]) for row in sends
                             if row["outcome"] == "timeout" and row.get("reason_code") == "ack_after_deadline"],
            "late ACK journal")
    for key in ("request_bytes", "response_bytes"):
        require(sum(int(row[key]) for row in polls) == int(summary[key]), key)
    if tcp or curve or quic:
        for key in ("request_frame_bytes", "response_frame_bytes"):
            require(sum(int(row[key]) for row in polls) == int(summary[key]), key)
    if long_poll:
        verify(long_poll_metrics(polls, settings["hold_ms"]), summary["long_poll"], "long-poll summary")
    verify(report, read(folder / "report.json"), "report")
    verify(report, summary["report"], "summary")
    return report


def compare_mqtt_qos(folders):
    groups = {}
    seen = set()
    for folder in folders:
        report = verify_attempt(folder)
        config = read(folder / "plan.json")
        require(config["adapter"] == "T10" and report["ackLevel"] == "handler" and report["duplicates"] == "0"
                and report["planned"] == report["acknowledged"], "MQTT control")
        manifest = config["manifest"]
        plan = manifest["plan"]
        qos = plan["settings"]["transport"].pop("mqtt_qos")
        plan["parameters"]["variants"][0]["profile"] = "mqtt"
        run = manifest["runs"][config["repeat"]]
        require(run["attempt_id"] not in seen, "duplicate attempt")
        seen.add(run["attempt_id"])
        passport = read(folder / "before.json")
        conditions = {name: passport[name] for name in
                      ("artifacts", "dependencies", "source_sha256", "kernel", "cpu", "affinity", "cgroup", "jvm")}
        key = digest([plan, config["repeat"], run["inputs_sha256"], run["schedule_sha256"], conditions])
        group = groups.setdefault(key, {})
        require(qos not in group, "ambiguous MQTT control")
        group[qos] = dict(attempt=run["attempt_id"], repeat=config["repeat"],
                          direction=plan["parameters"]["workload"]["direction"],
                          inputs=run["inputs_sha256"], schedule=run["schedule_sha256"],
                          rtt=report["rtt"], processed=report["acknowledged"], broker=read(folder / "summary.json")["broker"])
    for group in groups.values():
        require(group.keys() == {0, 1, 2}, "unmatched MQTT profile or conditions")
    return dict(groups=len(groups), results=[dict(conditions=key, observations=group) for key, group in groups.items()])


def format_pairs(folders, *, transports=False, local_ipc=False, uds_formats=False, grpc_paths=False, long_poll=False, sse_rest=False,
                 tcp_frames=False, grpc_calls=False):
    groups = {}
    seen = set()
    for folder in folders:
        report = verify_attempt(folder)
        require(report["valid"] and report["errors"] == "0" and report["ackLevel"] == "handler", "invalid control")
        config = read(folder / "plan.json")
        manifest = config["manifest"]
        run = manifest["runs"][config["repeat"]]
        require(run["attempt_id"] not in seen, "duplicate attempt")
        seen.add(run["attempt_id"])
        plan = manifest["plan"]
        variant, = plan["parameters"].pop("variants")
        adapter = config["adapter"]
        local_profile = uds_formats or local_ipc and adapter in ("T06", "T07") or grpc_paths and adapter == "T13"
        profile = ("long-poll" if (long_poll or sse_rest) and adapter == "T14" else "sse-rest" if sse_rest and adapter == "T15"
                   else "local" if local_profile else "controlled")
        require(variant["profile"] in ("unary-reuse", "unary-cold") if grpc_calls and adapter == "T17"
                else variant["profile"] == profile, "control profile")
        environment = read(folder / "before.json")
        conditions = {name: environment[name] for name in ("source_sha256", "kernel", "cpu", "affinity", "cgroup", "jvm")}
        if plan["parameters"]["placement"] == "two_hosts":
            nodes = read(folder / "result.json")["agents"]
            conditions["nodes"] = {role: entry["node"]["before"]["network"] for role, entry in nodes.items()}
        settings = plan["settings"]["transport"].copy()
        polls = [row for row in rows(folder / "polls.jsonl") if row.get("channel") != "sse"]
        if grpc_paths or grpc_calls:
            require(adapter in (("T05", "T13") if grpc_paths else ("T05", "T17"))
                    and variant["codec"] == "protobuf" and settings["protocol"] == "grpc"
                    and plan["parameters"]["placement"] == "same_host" and report["planned"] == report["acknowledged"]
                    and report["duplicates"] == "0", "gRPC control")
            conditions.update({k: environment[k] for k in ("artifacts", "compile_sha256", "dependencies")})
            conditions["tls"] = sorted({(row["tls"], row["cipher"]) for row in polls})
            native_access = "--enable-native-access=ALL-UNNAMED"
            if adapter == "T13":
                require(conditions["jvm"].count(native_access) == 1, "Netty native access")
                conditions["jvm"] = [flag for flag in conditions["jvm"] if flag != native_access]
            if grpc_calls:
                for field in ("method", "connection"):
                    del plan["settings"]["transport"][field]
        if long_poll or sse_rest:
            require(adapter in (("T14", "T15") if sse_rest else ("T01", "T14"))
                    and variant["codec"] == "json" and settings["protocol"] == "https"
                    and settings["security"] == "mtls" and settings["connection"] == "reuse"
                    and report["planned"] == report["acknowledged"] and report["duplicates"] == "0", "HTTPS poll control")
            conditions.update({k: environment[k] for k in ("artifacts", "compile_sha256", "dependencies")})
            conditions["tls"] = sorted({(row["tls"], row["cipher"]) for row in polls})
            if plan["parameters"]["workload"]["direction"] == "java_to_cpp":
                require(settings["poll_ms"] == (100 if adapter == "T01" else 0), "command poll cadence")
                for field in ("poll_ms", "missed_tick"):
                    del plan["settings"]["transport"][field]
            plan["settings"]["transport"].pop("hold_ms", None)
            plan["settings"]["transport"].pop("notification", None)
        if uds_formats:
            require(adapter in ("T06", "T12") and variant["codec"] == ("protobuf" if adapter == "T06" else "json")
                    and settings["protocol"] == "uds" and settings["security"] == "same_uid"
                    and plan["parameters"]["placement"] == "same_host" and environment["network"] is None
                    and report["planned"] == report["acknowledged"] and report["duplicates"] == "0", "UDS format control")
            conditions["artifacts"] = {name: environment["artifacts"][name] for name in ("java", "jdk", "jvm")}
            conditions["compiler"] = environment["compiler"]
            conditions["flags"] = environment["flags"]
        if tcp_frames:
            require(adapter in ("T04", "T16") and variant["codec"] == "protobuf"
                    and settings["protocol"] == ("wss" if adapter == "T04" else "tcp")
                    and settings["security"] == "mtls" and settings["poll_ms"] == 0
                    and report["planned"] == report["acknowledged"] and report["duplicates"] == "0", "TCP frame control")
            conditions.update({k: environment[k] for k in ("artifacts", "compile_sha256", "dependencies")})
            conditions["tls"] = sorted({(row["tls"], row["cipher"]) for row in polls})
            plan["settings"]["transport"].pop("protocol")
        if local_ipc:
            require(config["adapter"] in ("T04", "T06", "T07") and variant["codec"] == "protobuf"
                    and plan["parameters"]["placement"] == "same_host" and settings["ack"] == "handler"
                    and settings["poll_ms"] == 0 and settings["compression"] == "off"
                    and report["planned"] == report["acknowledged"] and report["duplicates"] == "0", "local IPC control")
            for name in ("protocol", "security", "certificate_profile", "ring_abi", "slot_capacity"):
                plan["settings"]["transport"].pop(name, None)
            native_access = "--enable-native-access=ALL-UNNAMED"
            if config["adapter"] == "T07" and native_access in conditions["jvm"]:
                require(environment.get("ipc", {}).get("native_access") is True
                        and conditions["jvm"].count(native_access) == 1, "mmap native access")
                conditions["jvm"] = [flag for flag in conditions["jvm"] if flag != native_access]
            conditions["artifacts"] = {name: environment["artifacts"][name] for name in ("cpp", "java", "jdk", "jvm")}
        if transports:
            require(variant["codec"] == "protobuf" and settings["security"] == "mtls"
                    and settings["compression"] == "off" and settings["connection"] == "reuse"
                    and report["planned"] == report["acknowledged"] and report["duplicates"] == "0", "control")
            require(settings["poll_ms"] == (500 if config["adapter"] == "T02" else 0), "period")
            # Only these declared transport differences may vary. Keep every other factor in the key.
            for field in ("protocol", "method", "initial_poll", "missed_tick", "poll_ms", "batch_limit"):
                del plan["settings"]["transport"][field]
        key = digest([plan, run["inputs_sha256"], run["schedule_sha256"], config["repeat"], conditions])
        group = groups.setdefault(key, {})
        label = variant["profile"] if grpc_calls and adapter == "T17" else adapter
        require(label not in group, "ambiguous pair")
        stream = adapter in ("T03", "T04")
        framed = adapter in ("T06", "T07", "T12", "T16")
        envelope = "frame_bytes" if stream or framed else "http_bytes"
        observation = group[label] = dict(attempt=run["attempt_id"], repeat=config["repeat"],
                              direction=manifest["request"]["workload"]["direction"],
                              inputs=run["inputs_sha256"], schedule=run["schedule_sha256"],
                              p95_ns=int(report["scheduledRtt"]["p95"]),
                              body_bytes=sum(int(p["request_bytes"]) + int(p["response_bytes"]) for p in polls),
                              messages=len(polls), frames=len(polls) * 3 if stream else len(polls) * 2 if framed else None,
                              settings=settings, planned=report["planned"], acknowledged=report["acknowledged"],
                              rtt_count=report["rtt"]["count"], errors=report["errors"], timeouts=report["timeouts"],
                              retransmissions=int(report["transmissions"]) - int(report["submitted"]),
                              overflow=int(report["unsent"]))
        if local_ipc:
            observation["jvm"] = environment["jvm"]
            observation["artifacts"] = conditions["artifacts"]
        if uds_formats:
            observation["encoding_build"] = {key: environment[key] for key in ("artifacts", "compile_sha256", "dependencies")}
        if tcp_frames:
            observation.update(tls=conditions["tls"], artifacts=conditions["artifacts"])
        if long_poll or sse_rest:
            waiting = long_poll_metrics(polls, settings.get("hold_ms", 0))
            observation.update(command_waits=waiting["command_waits"], empty_timeouts=waiting["empty_timeouts"],
                               tls=conditions["tls"], artifacts=conditions["artifacts"])
            if sse_rest:
                notification = read(folder / "summary.json").get("sse")
                observation["sse"] = notification
                observation["body_bytes"] += int(notification["received_bytes"]) if notification else 0
        if adapter in ("T05", "T13", "T17"):
            # 5-byte gRPC message prefix. HTTP/2 headers, flow-control frames and TLS are excluded.
            observation["grpc_message_bytes"] = observation["body_bytes"] + 10 * len(polls)
            if grpc_paths:
                observation.update(socket_family="AF_UNIX" if adapter == "T13" else "AF_INET",
                                   peer=polls[0]["peer"], tls=conditions["tls"], artifacts=conditions["artifacts"],
                                   jvm=environment["jvm"])
            if grpc_calls:
                connection_key = "transport_id" if adapter == "T17" else "client_port"
                observation.update(connections=len({row[connection_key] for row in polls}), tls=conditions["tls"],
                                   artifacts=conditions["artifacts"],
                                   setup_ns=distribution(int(row["setup_and_first_reply_ns"]) for row in polls if "setup_and_first_reply_ns" in row))
        else:
            observation[envelope] = sum(int(p["request_" + envelope]) + int(p["response_" + envelope]) for p in polls)
    output = []
    for key, group in groups.items():
        if grpc_calls:
            require(group.keys() == {"T05", "unary-reuse", "unary-cold"}, "unmatched gRPC lifecycle or conditions")
            changes = {}
            for left, right in (("T05", "unary-reuse"), ("unary-reuse", "unary-cold")):
                changes[right + "/" + left] = {
                    metric: dict(delta=group[right][metric] - group[left][metric],
                                 ratio=group[right][metric] / group[left][metric] if group[left][metric] else None)
                    for metric in ("p95_ns", "body_bytes", "grpc_message_bytes")
                }
            output.append(dict(control=key, observations=group, changes=changes))
            continue
        if local_ipc and "T07" in group:
            require(group.keys() == {"T04", "T06", "T07"}, "unmatched IPC or conditions")
            changes = {}
            for left, right in (("T04", "T06"), ("T04", "T07"), ("T06", "T07")):
                changes[right + "-" + left] = {
                    metric: dict(delta=group[right][metric] - group[left][metric],
                                 ratio=group[right][metric] / group[left][metric] if group[left][metric] else None)
                    for metric in ("p95_ns", "body_bytes", "frame_bytes")
                }
            output.append(dict(control=key, observations=group, changes=changes))
            continue
        if transports:
            require(group.keys() == {"T02", "T04", "T05"}, "unmatched transport or conditions")
            base = group["T02"]
            changes = {}
            for adapter in ("T04", "T05"):
                changes[adapter] = {
                    metric: dict(delta=group[adapter][metric] - base[metric],
                                 ratio=group[adapter][metric] / base[metric] if base[metric] else None)
                    for metric in ("p95_ns", "body_bytes")
                }
            output.append(dict(control=key, observations=group, changes=changes))
            continue
        stream = "T03" in group or local_ipc or uds_formats or tcp_frames
        pair = (("T01", "T14") if long_poll else ("T14", "T15") if sse_rest else ("T05", "T13") if grpc_paths else ("T06", "T12") if uds_formats else ("T04", "T06") if local_ipc
                else ("T04", "T16") if tcp_frames
                else ("T03", "T04") if stream else ("T01", "T02"))
        require(group.keys() == set(pair), "unmatched format or conditions")
        left, right = (group[id_] for id_ in pair)
        changes = {metric: dict(delta=right[metric]-left[metric],
                                ratio=right[metric]/left[metric] if left[metric] else None)
                   for metric in ("p95_ns", "body_bytes", "grpc_message_bytes" if grpc_paths else "frame_bytes" if stream else "http_bytes")}
        output.append(dict(control=key, observations=group, changes=changes))
    return dict(pairs=len(output), results=output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folders", type=Path, nargs="+")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--format-pairs", action="store_true")
    mode.add_argument("--transports", action="store_true")
    mode.add_argument("--local-ipc", action="store_true")
    mode.add_argument("--uds-formats", action="store_true")
    mode.add_argument("--grpc-paths", action="store_true")
    mode.add_argument("--grpc-unary", action="store_true")
    mode.add_argument("--long-poll", action="store_true")
    mode.add_argument("--sse-rest", action="store_true")
    mode.add_argument("--tcp-frames", action="store_true")
    mode.add_argument("--mqtt-qos", action="store_true")
    args = parser.parse_args()
    if args.mqtt_qos:
        print(json.dumps(compare_mqtt_qos(args.folders), sort_keys=True, indent=2))
    elif any((args.format_pairs, args.transports, args.local_ipc, args.uds_formats, args.grpc_paths, args.long_poll, args.sse_rest,
              args.tcp_frames, args.grpc_unary)):
        report = format_pairs(args.folders, transports=args.transports, local_ipc=args.local_ipc,
                              uds_formats=args.uds_formats, grpc_paths=args.grpc_paths, long_poll=args.long_poll, sse_rest=args.sse_rest,
                              tcp_frames=args.tcp_frames, grpc_calls=args.grpc_unary)
        print(json.dumps(report, sort_keys=True, indent=2))
    else:
        for path in args.folders:
            print(path.name, json.dumps(verify_attempt(path), sort_keys=True))
