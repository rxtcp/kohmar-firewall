from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from check_architecture import link_errors, read_graph, source_errors


class ArchitectureRejections(unittest.TestCase):
    def assert_rejects_include(self, layer, source, header):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            for path in (source, header):
                (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / header).touch()
            (root / source).write_text(f'#include "{header}"\n')
            self.assertEqual(list(source_errors({layer: {root / source}}, root)),
                             [f"{source} cannot include {header}"])

    def test_application_contexts_cannot_reach_each_others_headers(self):
        cases = (
            ("policy_application", "Policy/application/scenario.cpp", "Detection/application/port.h"),
            ("detection_application", "Detection/application/scenario.cpp", "Policy/application/port.h"),
        )
        for layer, source, header in cases:
            with self.subTest(layer=layer):
                self.assert_rejects_include(layer, source, header)

    def test_application_layers_cannot_include_database_or_netlink(self):
        for layer, source in (
            ("policy_application", "Policy/application/scenario.cpp"),
            ("detection_application", "Detection/application/scenario.cpp"),
            ("alert_reactions", "Application/scenario.cpp"),
        ):
            for header in ("Policy/adapters/sqlite/dbmanager.h", "Policy/adapters/netlink/netlinkmanager.h"):
                with self.subTest(layer=layer, header=header):
                    self.assert_rejects_include(layer, source, header)

    def test_daemon_and_client_interface_cannot_include_model_implementation(self):
        self.assert_rejects_include("ads_device", "ADS/daemon/device_reporter.cpp", "SOM/selforganizedmap.h")
        self.assert_rejects_include("runtime-api", "Runtime/application.h", "Capture/packet_receiver.h")

    def test_daemon_cannot_include_sqlite_or_netlink_adapters(self):
        for header in ("Policy/adapters/sqlite/dbmanager.h", "Policy/adapters/netlink/netlinkmanager.h"):
            with self.subTest(header=header):
                self.assert_rejects_include("ads_device", "ADS/daemon/device_reporter.h", header)

    def test_non_ui_components_cannot_include_qt_gui_headers(self):
        cases = (
            ("detection_application", "Detection/application/scenario.cpp", "QMainWindow"),
            ("packet_capture", "Capture/capture.cpp", "QtGui/QColor"),
            ("ads_runtime", "Runtime/application.cpp", "QMessageBox"),
            ("ads_cli", "ADS/cli/policy_cli.cpp", "QtWidgets/QApplication"),
        )
        for layer, source, header in cases:
            with self.subTest(layer=layer, header=header):
                with TemporaryDirectory() as directory:
                    root = Path(directory)
                    path = root / source
                    path.parent.mkdir(parents=True)
                    path.write_text(f'#include <{header}>\n')
                    self.assertEqual(list(source_errors({layer: {path}}, root)),
                                     [f"{source} cannot include {header}"])

    def test_model_headers_cannot_import_policy_or_sqlite(self):
        for layer, model in (("pst_model", "PST/model.h"), ("som_model", "SOM/model.h")):
            for header in ("Policy/domain/saved_policy.h", "Policy/adapters/sqlite/dbmanager.h"):
                with self.subTest(layer=layer, header=header):
                    self.assert_rejects_include(layer, model, header)

    def test_qt5_is_rejected_even_when_qt6_is_also_linked(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "links.txt"
            path.write_text("policy_domain|Qt6::Core;Qt5::Core|Qt6::Core|\n")
            graph, exposed, _ = read_graph(path)
        errors = [error for error in link_errors(graph, exposed) if error.startswith("policy_domain ")]
        self.assertIn("policy_domain links directly to forbidden target Qt5::Core", errors)
        self.assertFalse(any("Qt6::Core" in error for error in errors))

    def test_capture_cannot_include_or_link_the_pst_exporter(self):
        self.assert_rejects_include("packet_capture", "Capture/receiver.cpp", "PST/pst_dot.h")
        graph = {"packet_capture": {"pst_dot"}, "pst_dot": {"pst_model", "Qt6::Core"}}
        self.assertIn("packet_capture links directly to forbidden target pst_dot", list(link_errors(graph)))

    def test_sqlite_cannot_include_kernel_abi(self):
        self.assert_rejects_include("sqlite_policy", "Policy/adapters/sqlite/dbmanager.cpp", "KernelAbi/ads_abi.h")

    def test_adapter_source_must_belong_to_its_target(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "Policy/adapters/netlink/transport.cpp"
            source.parent.mkdir(parents=True)
            source.touch()
            self.assertEqual(list(source_errors({"sqlite_policy": {source}}, root)),
                             ["Policy/adapters/netlink/transport.cpp belongs outside this target"])

    def test_transitive_project_link_cannot_bypass_context_boundary(self):
        graph = {
            "policy_application": {"policy_domain"},
            "policy_domain": {"Qt6::Core", "adapter"},
            "adapter": {"detection_application"},
            "detection_application": {"detection_domain"},
            "detection_domain": {"Qt6::Core"},
        }
        self.assertIn("policy_application reaches forbidden link target detection_application",
                      list(link_errors(graph)))

    def test_model_cannot_link_to_sqlite(self):
        graph = {
            "pst_model": {"Qt6::Core", "sqlite_policy"},
            "sqlite_policy": {"policy_application", "Qt6::Sql"},
            "policy_application": {"policy_domain"},
        }
        errors = list(link_errors(graph))
        self.assertIn("pst_model links directly to forbidden target sqlite_policy", errors)
        self.assertIn("pst_model reaches forbidden link target policy_domain", errors)

    def test_private_adapter_cannot_be_exposed_by_runtime_interface(self):
        graph = {"ads_runtime": {"sqlite_policy"}}
        self.assertIn("ads_runtime exposes forbidden link target sqlite_policy",
                      list(link_errors(graph, exposed=graph)))


if __name__ == "__main__":
    unittest.main()
