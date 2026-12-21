import argparse
from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[1]
INCLUDE = re.compile(r'^\s*#\s*include\s*[<"]([^>"]+)[>"]', re.MULTILINE)
EXTERNAL_IO = re.compile(
    r"^(linux/|arpa/|sys/(socket|mman)\.h|Qt(Sql|Network)(/|$)"
    r"|Q(Sql|HostAddress|HostInfo|TcpSocket|UdpSocket))"
)
QT_GUI = re.compile(
    r"^(Qt(Gui|Widgets|Quick(?:Widgets)?|Qml)(/|$)|ui_.*\.h$"
    r"|Q(Application|GuiApplication|Widget\w*|MainWindow|Dialog\w*|MessageBox|FileDialog|Window"
    r"|Action\w*|Color|Font\w*|Icon|Pixmap|Image|Painter\w*|Label|Frame|Layout\w*|TableWidget\w*"
    r"|Quick\w*|Qml\w*)(\.h)?$)",
    re.IGNORECASE,
)
CORE = {"Qt6::Core"}
THREADS = {"Threads::Threads"}
NETWORK = {"Qt6::Network"}
CONTEXT_OPERATIONS = {"detection_application", "policy_application"}
ADAPTERS = {"packet_capture", "sqlite_policy", "netlink_transport", "ads_data_paths"}
PUBLIC_LINKS = {
    "policy_domain": CORE,
    "detection_domain": CORE,
    "policy_application": {"policy_domain"} | THREADS,
    "detection_application": {"detection_domain"} | THREADS,
    "alert_reactions": CONTEXT_OPERATIONS,
    "pst_model": CORE,
    "pst_dot": CORE,
    "pst_demo": set(),
    "som_model": CORE,
    "som_demo": set(),
    "ads_device": {"ads_runtime", "Qt6::Network"},
    "ads_device_protobuf": set(),
    "adsd": set(),
    "ads_platform": CORE | THREADS,
    "ads_data_paths": CORE,
    "dns_resolution": NETWORK,
    "sqlite_policy": {"policy_application"},
    "netlink_transport": {"policy_domain", "policy_application"},
    "packet_capture": {"ads_platform", "detection_domain", "pst_model", "som_model"},
    "ads_runtime": CONTEXT_OPERATIONS,
    "packet_replay": {"packet_capture"},
    "ads_evaluation": {"packet_replay"},
    "ads_eval": set(),
    "ads_policy_messages": CORE,
    "ads_cli": set(),
    "ADS": set(),
}
PRIVATE_LINKS = {
    "pst_dot": {"pst_model"},
    "som_demo": {"som_model"},
    "ads_device": {"ads_policy_messages", "ads_device_protobuf"},
    "ads_device_protobuf": CORE | {"protobuf::libprotobuf"},
    "adsd": {"ads_device", "ads_data_paths"},
    "pst_demo": {"pst_model", "pst_dot"},
    "dns_resolution": THREADS | {"policy_application"},
    "sqlite_policy": {"ads_data_paths", "Qt6::Sql"} | NETWORK,
    "netlink_transport": THREADS,
    "packet_capture": {"ads_data_paths"},
    "packet_replay": {"ads_data_paths"},
    "ads_eval": {"ads_evaluation"},
    "ads_runtime": ADAPTERS | {"alert_reactions", "dns_resolution"},
    "ads_policy_messages": {"policy_domain"},
    "ads_cli": {"ads_runtime", "ads_data_paths", "ads_policy_messages"},
    "ADS": {"ads_cli"},
}


def check(root, sources, allowed, directories, shared=(), external_io=False):
    for source in sorted(sources):
        relative = source.relative_to(root)
        if not any(relative.is_relative_to(Path(directory)) for directory in directories) and relative not in shared:
            yield f"{relative} belongs outside this target"
            continue
        if relative.suffix == ".ui":
            yield f"{relative} is a Qt Widgets form"
            continue
        for header in INCLUDE.findall(source.read_text()):
            candidates = ((source.parent / header).resolve(), (root / header).resolve())
            forbidden = any(path.is_file() and path.is_relative_to(root) and path not in allowed
                            for path in candidates)
            if forbidden or (not external_io and EXTERNAL_IO.match(header)) or QT_GUI.match(header):
                yield f"{relative} cannot include {header}"


def source_errors(layers, root=ROOT):
    def files(*targets):
        return set().union(*(layers.get(target, set()) for target in targets))

    def headers(*paths):
        return {root / path for path in paths}

    background = Path("Platform/qt/background_task.h")
    worker = {root / background}
    correction = headers("Application/alert_correction.h")
    protocol = headers("KernelAbi/ads_abi.h")
    client_api = files("runtime-api")
    operations = files("policy_application", "detection_application", "policy_domain", "detection_domain") | worker
    messages = files("ads_policy_messages")
    runtime = files("ads_runtime", "alert_reactions", *ADAPTERS) | operations | headers(
        "Policy/adapters/dns/policy_name_resolver.h"
    )

    yield from check(root, files("policy_domain"), files("policy_domain"), ("Policy/domain",))
    yield from check(root, files("detection_domain"), files("detection_domain"), ("Detection/domain",))
    yield from check(root, files("policy_application"), files("policy_application", "policy_domain") | worker,
                     ("Policy/application",), {background})
    yield from check(root, files("detection_application"), files("detection_application", "detection_domain") | worker,
                     ("Detection/application",))
    yield from check(root, files("alert_reactions"), files("alert_reactions") | operations, ("Application",))
    yield from check(root, files("pst_model"), files("pst_model"), ("PST",))
    yield from check(root, files("pst_dot"), files("pst_dot", "pst_model"), ("PST",))
    yield from check(root, files("pst_demo"), files("pst_dot", "pst_model"), ("PST",))
    yield from check(root, files("som_model"), files("som_model") | headers("Detection/domain/som_training_parameters.h"),
                     ("SOM",))
    yield from check(root, files("ads_platform"), files("ads_platform"), ("Platform/config", "Platform/logging", "Platform/qt"), external_io=True)
    yield from check(root, files("ads_data_paths"), files("ads_data_paths"), ("Runtime/data",))
    yield from check(root, files("dns_resolution"), files("dns_resolution") | headers(
        "Policy/application/policy_ports.h"
    ), ("Policy/adapters/dns",), external_io=True)
    yield from check(root, files("sqlite_policy"),
                     files("sqlite_policy", "policy_domain", "ads_data_paths")
                     | headers("Policy/application/policy_ports.h"),
                     ("Policy/adapters/sqlite",), external_io=True)
    yield from check(root, files("netlink_transport"),
                     files("netlink_transport", "policy_domain") | protocol | headers("Policy/application/policy_ports.h"),
                     ("Policy/adapters/netlink",), external_io=True)
    yield from check(root, files("packet_capture"),
                     files("packet_capture", "ads_platform", "ads_data_paths", "detection_domain", "pst_model", "som_model")
                     | protocol | headers("config.h", "Detection/application/detector_registry.h"),
                     ("Capture",), external_io=True)
    yield from check(root, files("ads_runtime"), runtime | files("pst_model", "som_model"), ("Runtime",),
                     external_io=True)
    yield from check(root, files("packet_replay"),
                     files("packet_replay", "packet_capture", "ads_data_paths") | operations,
                     ("Capture",), external_io=True)
    yield from check(root, files("ads_evaluation"),
                     files("ads_evaluation", "packet_replay", "packet_capture") | operations
                     | headers("Runtime/adapters/capture_scores.h"),
                     ("Runtime",), external_io=True)
    yield from check(root, files("ads_eval"),
                     files("ads_eval", "ads_evaluation", "som_model"),
                     ("ADS/cli",), external_io=True)
    yield from check(root, files("som_demo"), files("som_demo", "som_model") | headers(
        "Detection/domain/som_training_parameters.h"
    ), ("SOM",))
    yield from check(root, files("ads_device", "adsd"),
                     client_api | files("ads_device", "adsd", "ads_data_paths") | operations | messages,
                     ("ADS/daemon",), external_io=True)
    yield from check(root, files("ads_device_protobuf"),
                     headers("ADS/daemon/device_protocol.h", "ADS/daemon/device_wire.h"), ("ADS/daemon",))
    yield from check(root, client_api, client_api | operations | correction, ("Runtime",))
    yield from check(root, messages, messages | files("policy_domain"), ("ADS/messages",))
    yield from check(root, files("ads_cli"), client_api | files("ads_cli", "ads_data_paths") | operations | messages,
                     ("ADS/cli",))
    yield from check(root, files("ADS"), files("ads_cli"), ("ADS/cli",))

def read_graph(file):
    graph = {}
    exposed = {}
    sources = {}
    for line in file.read_text().splitlines():
        target, links, interface, paths = line.split("|")
        deps = {dependency for dependency in (links + ";" + interface).split(";") if dependency}
        graph[target] = {
            dependency.removeprefix("$<LINK_ONLY:").removesuffix(">") for dependency in deps
        }
        exposed[target] = {
            dependency
            for dependency in interface.split(";")
            if dependency and not dependency.startswith("$<LINK_ONLY:")
        }
        sources[target] = {Path(path).resolve() for path in paths.split(";") if path}
    return graph, exposed, sources


def reachable(graph, source):
    pending = list(graph.get(source, ()))
    seen = set()
    while pending:
        target = pending.pop()
        if target not in seen:
            seen.add(target)
            pending.extend(graph.get(target, ()))
    return seen


def link_errors(graph, exposed=None):
    expected = {target: links | PRIVATE_LINKS.get(target, set()) for target, links in PUBLIC_LINKS.items()}
    if "ads_device_protobuf" not in graph:
        expected.pop("ads_device_protobuf")
        expected["ads_device"].discard("ads_device_protobuf")
    evaluation_targets = {"packet_replay", "ads_evaluation", "ads_eval"}
    if not evaluation_targets.intersection(graph):
        for target in evaluation_targets:
            expected.pop(target)
    for target, direct in expected.items():
        if target not in graph:
            yield f"{target} is missing from the link graph"
            continue
        for dependency in sorted(graph[target] - direct):
            yield f"{target} links directly to forbidden target {dependency}"
        for dependency in sorted(reachable(graph, target) - reachable(expected, target)):
            yield f"{target} reaches forbidden link target {dependency}"
        for dependency in sorted(direct - graph[target]):
            yield f"{target} lacks direct link target {dependency}"
        if exposed is not None:
            for dependency in sorted(reachable(exposed, target) - reachable(PUBLIC_LINKS, target)):
                yield f"{target} exposes forbidden link target {dependency}"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--graph", type=Path, required=True)
    parser.add_argument("--runtime-api", nargs="+", required=True, type=Path)
    args = parser.parse_args()
    graph, exposed, sources = read_graph(args.graph)
    sources["runtime-api"] = {path.resolve() for path in args.runtime_api}
    errors = [*source_errors(sources), *link_errors(graph, exposed)]
    for error in errors:
        print(error, file=sys.stderr)
    return bool(errors)


if __name__ == "__main__":
    sys.exit(main())
