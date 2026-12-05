import argparse
from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[1]
INCLUDE = re.compile(r'^\s*#\s*include\s*[<"]([^>"]+)[>"]', re.MULTILINE)
EXTERNAL_IO = re.compile(r"^(linux/|arpa/|sys/(socket|mman)\.h|Qt(Sql|Widgets)(/|$)|Q(Sql|Widget|Dialog))")
LAYERS = (
    "policy-domain", "detection-domain", "policy-application", "detection-application",
    "coordinator", "support", "runtime", "runtime-api", "widgets", "entrypoint",
)


def check(root, sources, allowed, directories, shared=(), external_io=False):
    for source in sorted(sources):
        relative = source.relative_to(root)
        if not any(relative.is_relative_to(Path(directory)) for directory in directories) and relative not in shared:
            yield f"{relative} belongs outside this target"
            continue
        for header in INCLUDE.findall(source.read_text()):
            candidates = ((source.parent / header).resolve(), (root / header).resolve())
            forbidden = any(path.is_file() and path.is_relative_to(root) and path not in allowed
                            for path in candidates)
            if forbidden or (not external_io and EXTERNAL_IO.match(header)):
                yield f"{relative} cannot include {header}"


def source_errors(layers, root=ROOT):
    policy, detection, policy_app, detection_app, coordinator, support, runtime, runtime_api, widgets, entry = (
        layers.get(layer, set()) for layer in LAYERS
    )
    background_task = Path("Common/utils/background_task.h")
    utilities = {root / background_task}
    correction = {root / "Application/alert_correction.h"}
    presentation = {root / path for path in ("Common/adressresolver.h", "Common/policy_rule.h", "Common/structs.h")}
    public_operations = policy | detection | policy_app | detection_app | utilities
    widget_headers = widgets | runtime_api | public_operations | correction | presentation
    runtime_headers = runtime | public_operations | coordinator | support
    runtime_headers.update(root / path for path in ("Common/ads_paths.h", "Common/dbmanager.h",
                                                     "Common/netlinkmanager.h", "Common/packsreceiver.h"))

    yield from check(root, policy, policy, ("Policy/domain",))
    yield from check(root, detection, detection, ("Detection/domain",))
    yield from check(root, policy_app, policy_app | policy | utilities, ("Policy/application",), {background_task})
    yield from check(root, detection_app, detection_app | detection | utilities, ("Detection/application",))
    yield from check(root, coordinator, coordinator | public_operations, ("Application",))
    yield from check(root, support, support | policy | detection, ("Common", "PST", "SOM"))
    yield from check(root, runtime, runtime_headers, ("Runtime", "Common"), external_io=True)
    yield from check(root, runtime_api, runtime_api | public_operations | correction, ("Runtime",))
    yield from check(root, widgets, widget_headers, ("ADS",), external_io=True)
    yield from check(root, entry, widget_headers | {root / "Runtime/compose.h", root / "Common/ads_paths.h"},
                     ("ADS",), external_io=True)


def read_graph(file):
    graph = {}
    for line in file.read_text().splitlines():
        target, links, interface = line.split("|")
        graph[target] = {
            re.sub(r"^Qt[56]::", "Qt::", dependency.removeprefix("$<LINK_ONLY:").removesuffix(">"))
            for dependency in (links + ";" + interface).split(";") if dependency
        }
    return graph


def reachable(graph, source):
    pending = list(graph[source])
    seen = set()
    while pending:
        target = pending.pop()
        if target not in seen:
            seen.add(target)
            pending.extend(graph.get(target, ()))
    return seen


def link_errors(graph):
    qt_core = {"Qt::Core"}
    policy = {"policy_application", "policy_domain"}
    detection = {"detection_application", "detection_domain"}
    applications = policy | detection | qt_core
    model_support = {"Qt::Network", "Threads::Threads", "policy_domain"} | qt_core
    common = model_support | {"ads_model_support", "detection_domain", "Qt::Sql"}
    runtime = applications | common | {"ads_common", "alert_reactions"}
    widgets = runtime | {"ads_runtime", "Qt::Widgets"}
    expected = {
        "policy_domain": qt_core,
        "detection_domain": qt_core,
        "policy_application": {"policy_domain"} | qt_core,
        "detection_application": {"detection_domain"} | qt_core,
        "alert_reactions": applications,
        "ads_model_support": model_support,
        "ads_common": common,
        "ads_runtime": runtime,
    }
    if "ADS" in graph or "ads_components" in graph:
        expected.update(ads_components=widgets, ADS=widgets | {"ads_components"})

    for target, allowed in expected.items():
        if target not in graph:
            yield f"{target} is missing from the link graph"
            continue
        links = reachable(graph, target)
        for dependency in sorted(links - allowed):
            yield f"{target} reaches forbidden link target {dependency}"
        for dependency in sorted(allowed - links):
            yield f"{target} cannot reach required link target {dependency}"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--graph", type=Path, required=True)
    for layer in LAYERS:
        parser.add_argument(f"--{layer}", nargs="*", required=True, type=Path)
    args = parser.parse_args()
    sources = {layer: {path.resolve() for path in getattr(args, layer.replace("-", "_"))} for layer in LAYERS}
    errors = [*source_errors(sources), *link_errors(read_graph(args.graph))]
    for error in errors:
        print(error, file=sys.stderr)
    return bool(errors)


if __name__ == "__main__":
    sys.exit(main())
