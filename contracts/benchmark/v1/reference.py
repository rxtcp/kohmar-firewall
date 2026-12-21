"""Rebuild v1 examples independently of both implementations."""
from hashlib import sha256
import json
from pathlib import Path

ROOT = Path(__file__).parent
MASK = (1 << 64) - 1
VERSION = {"schema_version": 1}


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def digest(value):
    return sha256(encode(value)).hexdigest()


def scheduled_ns(index, count, rate, scenario=None, *, seed=0, repeat=0):
    if scenario == "S04":
        start = index * 10**9 // rate
        end = (index + 1) * 10**9 // rate
        return start + word(seed, repeat, index) % (end - start)
    if scenario not in ("S03", "S06"):
        return index * 10**9 // rate
    baseline = min(index, count // 4)
    burst = min(index - baseline, count // 2)
    recovery = index - baseline - burst
    return (4 * baseline + burst + 2 * recovery) * 10**9 // (2 * rate)


def write(name, value):
    (ROOT / name).write_bytes(json.dumps(value, ensure_ascii=False, indent=2).encode() + b"\n")


def word(seed, repeat, index):
    z = (seed + (1 + index + (repeat << 48)) * 0x9E3779B97F4A7C15) & MASK
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK
    return z ^ (z >> 31)


def message(seed, repeat, index, corpus, size, scenario=None, *, devices=1):
    number = word(seed, repeat, index)
    sequence, source = divmod(index, devices)
    key = f"{source + 1}-{sequence + 1}"
    body = {
        "empty": {},
        "bytes": {"hex": bytes((number + i) % 256 for i in range(size)).hex()},
        "snapshot": {"packets": str(number), "capture_active": True, "cpu_milli_pct": 0},
        "alert": {"alert_id": str(number), "detector": "pst", "score_milli": number % 100001,
                  "label": "Тревога", "rule_id": -1},
        "command": {"command_id": key, "type": "policy_sync"},
        "command_result": {"command_id": key, "status": "applied"},
        "policy": {"version": str(number), "rule_id": 1, "priority": 0, "enabled": False},
        "som": {"row": 0, "column": 1, "weights_milli": [((number >> (8 * i)) & 255) - 128 for i in range(8)]},
    }[corpus]
    if scenario == "S05" and corpus == "command":
        cycle, step = divmod(index, 8)
        actions = ("create", "create", "edit", "reorder", "edit", "delete", "model_snapshot", "model_cell")
        versions = (0, 1, 2, 3, 0, 4, 5, 5)
        priorities = (100, 200, 150, 50, 300, 0, 0, 0)
        rule = step - 6 if step >= 6 else cycle * 2 + (2 if step in (1, 3) else 1)
        body.update(policy_action=actions[step], expected_version=str(cycle * 5 + versions[step]),
                    rule_id=rule, priority=priorities[step])
    if corpus not in ("empty", "bytes"):
        body["pad"] = ""
        assert size >= len(encode(body))
        body["pad"] = "x" * (size - len(encode(body)))
    data = VERSION | dict(corpus=corpus, source_id=str(source + 1), stream_id="main", sequence=str(sequence + 1),
                          correlation_id=key, payload_bytes=size, actual_bytes=size, body=body)
    return data | {"content_sha256": digest(data)}


def vector(seed, repeat, corpus, count):
    size = {"empty": 0, "bytes": 64}.get(corpus, 256)
    messages = [message(seed, repeat, i, corpus, size) for i in range(count)]
    schedule = [str(i * 10**9 // 10) for i in range(count)]
    return dict(seed=str(seed), repeat_index=repeat, corpus=corpus, payload_bytes=size, count=count,
                rate=10, words=[str(word(seed, repeat, i)) for i in range(3)], first=messages[0],
                inputs_sha256=sha256(b"".join(encode(m) + b"\n" for m in messages)).hexdigest(),
                schedule_sha256=digest(schedule))


def generate():
    request = json.loads((ROOT / "request.json").read_bytes())
    profile = json.loads((ROOT / "profile.json").read_bytes())
    plan = VERSION | dict(parameters=request, settings=profile)
    write("resolved.json", plan)
    vectors = [vector(seed, repeat, "alert", 100) for seed in (42, MASK) for repeat in range(2)]
    vectors += [vector(42, 0, c, 4) for c in ("empty", "bytes", "snapshot", "command", "command_result", "policy", "som")]
    write("vectors.json", vectors)
    cases = []

    def case(kind, value, error=None):
        data = {"file": value} if isinstance(value, str) else {"value": value}
        cases.append({"kind": kind} | data | ({"error": error} if error else {}))

    case("request", "request.json")
    case("profile", "profile.json")
    case("plan", "resolved.json")
    case("request", {k: v for k, v in request.items() if k not in ("fault_profile", "resource_profile")})
    case("request", request | {"extra": "no"}, "unknown /extra")
    idle = request | {"scenario": {"version": 1, "id": "S01"}, "workload": request["workload"] | {
        "corpus": "empty", "payload_bytes": [0], "rate_per_second": [0]}}
    case("request", idle)
    case("plan", plan | {"parameters": idle})
    case("request", idle | {"scenario": {"id": "S01", "version": 2}}, "range /scenario/version")
    case("request", idle | {"placement": "two_hosts"}, "combination /placement")
    case("request", idle | {"workload": idle["workload"] | {"rate_per_second": [1]}},
         "combination /workload/rate_per_second")
    case("request", {k: v for k, v in idle.items() if k != "scenario"}, "range /workload/rate_per_second/0")
    telemetry = request | {"scenario": {"version": 1, "id": "S02"},
                           "workload": request["workload"] | {"corpus": "snapshot"}}
    case("request", telemetry)
    case("plan", plan | {"parameters": telemetry})
    case("request", telemetry | {"workload": telemetry["workload"] | {"corpus": "alert"}},
         "combination /workload/corpus")
    burst = request | {"scenario": {"version": 1, "id": "S03"}}
    case("request", burst)
    case("plan", plan | {"parameters": burst})
    case("request", burst | {"workload": burst["workload"] | {"rate_per_second": [11]}},
         "choice /workload/rate_per_second/0")
    commands = request | {"scenario": {"version": 1, "id": "S04"}, "fault_profile": "command_retry",
                          "workload": request["workload"] | {"corpus": "command", "direction": "java_to_cpp"}}
    case("request", commands)
    case("request", {k: v for k, v in commands.items() if k != "scenario"}, "combination /fault_profile")
    rules = commands | {"scenario": {"version": 1, "id": "S05"}, "fault_profile": "none",
                        "workload": commands["workload"] | {"rate_per_second": [8]}}
    case("request", rules)
    mixed = telemetry | {"scenario": {"version": 1, "id": "S06"}}
    case("request", mixed)
    case("plan", plan | {"parameters": mixed})
    failure = request | {"scenario": {"version": 1, "id": "S07"}, "fault_profile": "stop_java_after"}
    case("request", failure)
    case("plan", plan | {"parameters": failure})
    case("request", failure | {"placement": "two_hosts"}, "combination /placement")
    network = request | {"scenario": {"version": 1, "id": "S08"}, "fault_profile": "network_delay"}
    case("request", network)
    case("request", network | {"fault_profile": "none"}, "combination /fault_profile")
    case("request", network | {"timing": network["timing"] | {"measure_s": 4}}, "capacity /timing")
    case("request", network | {"variants": [{"adapter": "T06", "codec": "protobuf", "profile": "local"}]},
         "combination /variants")
    case("request", network | {"variants": [{"adapter": "T12", "codec": "json", "profile": "local"}]},
         "combination /variants")
    case("request", network | {"variants": [{"adapter": "T13", "codec": "protobuf", "profile": "local"}]},
         "combination /variants")
    scale = request | {"scenario": {"version": 1, "id": "S09"},
                       "workload": request["workload"] | {"rate_basis": "per_device", "devices": [10]}}
    case("request", scale)
    case("plan", plan | {"parameters": scale})
    case("request", scale | {"workload": scale["workload"] | {"devices": [2]}}, "choice /workload/devices")
    endurance = request | {"scenario": {"version": 1, "id": "S10", "duration_profile": "pilot"}}
    case("request", endurance)
    case("plan", plan | {"parameters": endurance})
    case("request", endurance | {"scenario": {"version": 1, "id": "S10"}}, "combination /scenario/duration_profile")
    case("request", endurance | {"resource_profile": "research", "scenario": {"version": 1, "id": "S10", "duration_profile": "24h"},
                                  "timing": request["timing"] | {"measure_s": 86400}})
    validation = burst | {"resource_profile": "validation"}
    case("plan", plan | {"parameters": validation, "settings": profile | {"resource_profile": "validation"}})
    case("plan", plan | {"parameters": validation}, "combination /settings/resource_profile")
    case("request", request | {"timing": request["timing"] | {"drain_s": -1}}, "range /timing/drain_s")
    case("request", request | {"variants": [{"adapter": "T01", "codec": "protobuf", "profile": "poll-v1"}]},
         "choice /variants/0/codec")
    reverse = request | {"workload": request["workload"] | {"direction": "java_to_cpp", "corpus": "command"}}
    long_poll = {"adapter": "T14", "codec": "json", "profile": "long-poll"}
    case("request", request | {"variants": [long_poll]})
    case("request", reverse | {"variants": [long_poll | {"profile": "controlled"}]}, "choice /variants/0/profile")
    long_settings = profile | {"transport": profile["transport"] | dict(hold_ms=750, poll_ms=500)}
    case("plan", plan | {"parameters": request | {"variants": [long_poll]}, "settings": long_settings})
    wait_settings = long_settings | {"transport": long_settings["transport"] | dict(poll_ms=0, missed_tick="none")}
    case("plan", plan | {"parameters": reverse | {"variants": [long_poll]}, "settings": wait_settings})
    case("plan", plan | {"parameters": reverse | {"variants": [long_poll]}, "settings": long_settings},
         "combination /settings/transport")
    binary = {"adapter": "T02", "codec": "protobuf", "profile": "controlled"}
    case("request", request | {"variants": [binary]})
    case("request", reverse | {"variants": [*request["variants"], binary]})
    case("request", request | {"variants": [binary | {"codec": "json"}]}, "choice /variants/0/codec")
    case("request", request | {"variants": [binary | {"profile": "poll-v1"}]}, "choice /variants/0/profile")
    stream = {"adapter": "T03", "codec": "json", "profile": "controlled"}
    case("request", request | {"variants": [stream]})
    case("request", reverse | {"variants": [binary, stream]})
    case("request", reverse | {"variants": [stream | {"codec": "protobuf"}]}, "choice /variants/0/codec")
    case("request", reverse | {"variants": [stream | {"profile": "poll-v1"}]}, "choice /variants/0/profile")
    stream_binary = binary | {"adapter": "T04"}
    case("request", request | {"variants": [stream_binary, stream]})
    case("request", reverse | {"variants": [stream_binary | {"codec": "json"}]}, "choice /variants/0/codec")
    case("request", reverse | {"variants": [stream_binary | {"profile": "poll-v1"}]}, "choice /variants/0/profile")
    rpc = binary | {"adapter": "T05"}
    case("request", request | {"variants": [rpc, binary, stream_binary]})
    case("request", reverse | {"variants": [rpc | {"codec": "json"}]}, "choice /variants/0/codec")
    case("request", reverse | {"variants": [rpc | {"profile": "poll-v1"}]}, "choice /variants/0/profile")
    rpc_unix = rpc | {"adapter": "T13", "profile": "local"}
    case("request", request | {"variants": [rpc, rpc_unix]})
    case("request", request | {"variants": [rpc_unix], "placement": "two_hosts"}, "combination /placement")
    case("request", request | {"variants": [rpc_unix | {"profile": "controlled"}]}, "choice /variants/0/profile")
    rpc_settings = profile | {"transport": profile["transport"] | dict(protocol="grpc", method="stream", poll_ms=0,
                            batch_limit=1, initial_poll="none", missed_tick="none")}
    case("plan", plan | {"parameters": request | {"variants": [rpc_unix]}, "settings": rpc_settings})
    uds = binary | {"adapter": "T06", "profile": "local"}
    case("request", request | {"variants": [uds]})
    case("request", reverse | {"variants": [uds, stream_binary]})
    case("request", request | {"placement": "two_hosts", "variants": [uds]}, "combination /placement")
    case("request", request | {"variants": [uds | {"profile": "controlled"}]}, "choice /variants/0/profile")
    local_profile = profile | {"transport": {k: v for k, v in profile["transport"].items() if k != "certificate_profile"}}
    local_profile["transport"].update(protocol="uds", security="same_uid", method="stream", poll_ms=0,
                                      batch_limit=1, initial_poll="none", missed_tick="none")
    local = plan | {"parameters": request | {"variants": [uds]}, "settings": local_profile}
    case("plan", local)
    case("plan", local | {"settings": profile}, "combination /settings/transport")
    uds_json = uds | {"adapter": "T12", "codec": "json"}
    case("request", request | {"variants": [uds, uds_json]})
    case("request", request | {"placement": "two_hosts", "variants": [uds_json]}, "combination /placement")
    case("request", request | {"variants": [uds_json | {"codec": "protobuf"}]}, "choice /variants/0/codec")
    case("plan", local | {"parameters": request | {"variants": [uds_json]}})
    mapped = uds | {"adapter": "T07"}
    case("request", request | {"variants": [uds, mapped]})
    case("request", reverse | {"placement": "two_hosts", "variants": [mapped]}, "combination /placement")
    mapped_profile = local_profile | {"transport": local_profile["transport"] | {
        "protocol": "mmap", "slot_capacity": 8, "ring_abi": 1}}
    case("plan", local | {"parameters": request | {"variants": [mapped]}, "settings": mapped_profile})
    case("plan", local | {"parameters": request | {"variants": [mapped]}}, "combination /settings/transport")
    jni = {"adapter": "T08", "codec": "bytes", "profile": "local"}
    native_request = request | {"variants": [jni], "placement": "in_process",
                                "workload": request["workload"] | {"corpus": "bytes", "direction": "java_native"}}
    native_profile = local_profile | {"transport": local_profile["transport"] | {
        "protocol": "jni", "security": "agent_process", "ack": "local", "method": "call",
        "client": "java", "native_abi": 1, "batch_limit": 4}}
    case("request", native_request)
    case("request", native_request | {"placement": "two_hosts"}, "combination /placement")
    case("plan", local | {"parameters": native_request, "settings": native_profile})
    ffm = jni | {"adapter": "T09"}
    ffm_request = native_request | {"variants": [ffm]}
    case("request", native_request | {"variants": [jni, ffm]})
    case("request", ffm_request | {"placement": "same_host"}, "combination /placement")
    case("plan", local | {"parameters": ffm_request, "settings": native_profile | {
        "transport": native_profile["transport"] | {"protocol": "ffm"}}})
    jna = jni | {"adapter": "T11"}
    jna_request = native_request | {"variants": [jna]}
    jna_profile = native_profile | {"transport": native_profile["transport"] | {"protocol": "jna"}}
    case("request", native_request | {"variants": [jni, ffm, jna]})
    case("request", jna_request | {"placement": "two_hosts"}, "combination /placement")
    case("request", jna_request | {"variants": [jna | {"codec": "protobuf"}]}, "choice /variants/0/codec")
    case("plan", local | {"parameters": jna_request, "settings": jna_profile})
    case("plan", local | {"parameters": jna_request, "settings": native_profile}, "combination /settings/transport")
    for qos in range(3):
        mqtt = binary | {"adapter": "T10", "profile": f"mqtt-qos{qos}"}
        mqtt_request = reverse | {"variants": [mqtt]}
        mqtt_profile = profile | {"transport": profile["transport"] | {
            "protocol": "mqtt", "method": "stream", "poll_ms": 0, "batch_limit": 1,
            "initial_poll": "none", "missed_tick": "none", "mqtt_qos": qos}}
        case("request", mqtt_request)
        case("plan", plan | {"parameters": mqtt_request, "settings": mqtt_profile})
        case("request", mqtt_request | {"placement": "two_hosts"}, "combination /placement")
        case("plan", plan | {"parameters": mqtt_request, "settings": mqtt_profile | {
            "transport": mqtt_profile["transport"] | {"mqtt_qos": (qos + 1) % 3}}},
             "combination /settings/transport")
    case("request", reverse)
    case("request", reverse | {"placement": "two_hosts"})
    case("request", request | {"placement": "two_hosts"})
    case("request", request | {"placement": "external"}, "choice /placement")
    for field, value, reason in [
        ("seed", str(MASK + 1), "u64"), ("seed", "01", "u64"), ("seed", 42, "u64"),
        ("devices", [], "length"), ("direction", "java_to_cpp", "choice"),
        ("rate_per_second", [0], "range"), ("payload_bytes", [65537], "range"),
        ("corpus", "empty", "combination"),
    ]:
        suffix = "/0" if reason == "range" else ""
        case("request", request | {"workload": request["workload"] | {field: value}},
             f"{reason} /workload/{field}{suffix}")
    for size in (65535, 65536):
        case("request", request | {"workload": request["workload"] | {"payload_bytes": [size]}})
    case("request", request | {"repetitions": 10000,
         "workload": request["workload"] | {"devices": [1, 2, 3]}}, "capacity /repetitions")
    case("request", "duplicate.invalid", "duplicate /workload/seed")
    case("message", "truncated.invalid", "syntax /")
    case("batch", VERSION | {"messages": []})
    for v in vectors:
        case("message", v["first"])
    first = vectors[0]["first"]
    case("message", first | {"schema_version": 2}, "range /schema_version")
    case("message", first | {"sequence": "9"}, "checksum /content_sha256")
    case("message", first | {"actual_bytes": 1}, "size /actual_bytes")
    case("message", first | {"body": {}}, "required /body/alert_id")
    case("message", first | {"body": first["body"] | {"score_milli": "NaN"}}, "range /body/score_milli")
    key = "0194b678-82c4-7a13-8d75-123456789abc"
    variant = json.loads(encode(plan))
    del variant["parameters"]["repetitions"]
    runs = [dict(variant_id=digest(variant), run_id=f"{key[:-1]}{i}", attempt_id=f"{key[:-1]}{i+2}",
                 repeat_index=i, count="100", inputs_sha256=v["inputs_sha256"], schedule_sha256=v["schedule_sha256"])
            for i, v in enumerate(vectors[:2])]
    manifest = VERSION | dict(study_id=key, relation="root", request=request, plan=plan, plan_sha256=digest(plan),
                              inputs_sha256=digest([r["inputs_sha256"] for r in runs]),
                              schedule_sha256=digest([r["schedule_sha256"] for r in runs]), runs=runs)
    write("manifest.json", manifest)
    case("manifest", "manifest.json")
    case("manifest", manifest | {"relation": "derive"}, "required /parent_study_id")
    case("manifest", manifest | {"plan_sha256": "0"*64}, "checksum /plan_sha256")
    case("manifest", manifest | {"runs": [runs[0], runs[0]]}, "duplicate /runs/1/run_id")
    for field in ("inputs_sha256", "schedule_sha256"):
        case("manifest", manifest | {field: "0" * 64}, "checksum /" + field)
    for field, value, reason in (("variant_id", "0" * 64, "checksum"), ("count", "120", "mismatch"),
                                 ("repeat_index", 0, "mismatch"), ("attempt_id", runs[0]["attempt_id"], "duplicate")):
        case("manifest", manifest | {"runs": [runs[0], runs[1] | {field: value}]}, f"{reason} /runs/1/{field}")
    case("manifest", manifest | {"runs": runs[:1]}, "length /runs")
    case("manifest", manifest | {"relation": "derive", "parent_study_id": key}, "combination /parent_study_id")
    case("manifest", manifest | {"relation": "reproduce", "parent_study_id": key[:-1] + "a"})
    case("manifest", manifest | {"request": request | {"repetitions": 3}}, "mismatch /request")
    case("plan", plan | {"settings": profile | {"quotas": profile["quotas"] | {"deadline_s": 18}}},
         "capacity /parameters/timing")
    case("plan", plan | {"parameters": request | {"workload": request["workload"] | {"devices": [2]}}},
         "combination /parameters/workload")
    case("request", request | {"workload": request["workload"] | {"payload_bytes": [256, 256]}},
         "duplicate /workload/payload_bytes/1")
    case("plan", plan | {"parameters": {k: v for k, v in request.items() if k != "fault_profile"}},
         "required /parameters/fault_profile")
    case("plan", plan | {"settings": profile | {"quotas": profile["quotas"] | {"max_messages": 199}}},
         "capacity /parameters/repetitions")
    case("plan", plan | {"parameters": reverse}, "capacity /parameters/timing")
    for option in ({"security": "mtls12"}, {"connection": "two"}, {"compression": "deflate_request"}):
        settings = profile | {"transport": profile["transport"] | option}
        case("plan", plan | {"settings": settings}, "combination /settings/transport")
    for period, name, error in ((100, "controlled", None), (500, "controlled", None), (500, "poll-v1", "combination /settings/transport/poll_ms"), (499, "controlled", "combination /settings/transport/poll_ms")):
        selected = request["variants"][0] | {"profile": name}
        settings = profile | {"transport": profile["transport"] | {"poll_ms": period}}
        case("plan", plan | {"parameters": request | {"variants": [selected]}, "settings": settings}, error)
    case("observation", "nonfinite.invalid", "syntax /")
    (ROOT / "nonfinite.invalid").write_text('{"scheduled_ns":NaN}')
    builds = [dict(role="cpp", version="example", sha256="0" * 64)]
    env = VERSION | dict(node_id="test", os="Linux", kernel="test", architecture="x86_64", cpu="example",
                         cores=4, ram_bytes="8589934592", builds=builds, builds_sha256=digest(builds))
    case("environment", env | dict(environment_sha256=digest(env)))
    case("environment", env | dict(environment_sha256="0" * 64), "checksum /environment_sha256")
    observation = VERSION | dict(study_id=key, variant_id=digest(plan), run_id=key, attempt_id=key, role="sender",
                                 phase="measure", node_id="test", source_id="1", stream_id="main", sequence=str(MASK),
                                 correlation_id="x", send_index=0, operation="alert", direction="cpp_to_java",
                                 clock_id="steady", scheduled_ns="0", submitted_ns="1", ack_received_ns="22",
                                 payload_bytes=256, outcome="ok", ack_level="handler", duplicate=False,
                                 out_of_order=False, content_verified=True)
    case("observation", observation)
    case("observation", observation | {"scheduled_ns": "-1"}, "u64 /scheduled_ns")
    status = VERSION | dict(attempt_id=key, phase="measuring", validity="incomplete")
    case("status", status)
    case("status", status | {"phase": "unknown"}, "choice /phase")
    index = VERSION | dict(files=[dict(id="sample", size_bytes="0", sha256=sha256(b"").hexdigest())])
    case("index", index)
    case("index", VERSION | dict(files=[index["files"][0] | {"id": "../etc"}]), "id /files/0/id")
    summary = VERSION | dict(attempt_id=key, planned="100", submitted="98", delivered="95", acknowledged="93",
                             duplicates="2", errors="0", p50_ns="123")
    case("summary", summary)
    case("summary", summary | {"p50_ns": None}, "u64 /p50_ns")
    (ROOT / "duplicate.invalid").write_bytes(encode(request).replace(b'"seed":"42"', b'"seed":"42","se\\u0065d":"43"'))
    (ROOT / "truncated.invalid").write_bytes(encode(first)[:-1])
    write("cases.json", cases)


if __name__ == "__main__":
    generate()
