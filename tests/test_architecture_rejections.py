from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from check_architecture import link_errors, source_errors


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
            ("policy-application", "Policy/application/scenario.cpp", "Detection/application/port.h"),
            ("detection-application", "Detection/application/scenario.cpp", "Policy/application/port.h"),
        )
        for layer, source, header in cases:
            with self.subTest(layer=layer):
                self.assert_rejects_include(layer, source, header)

    def test_application_layers_cannot_include_database_or_netlink(self):
        for layer, source in (
            ("policy-application", "Policy/application/scenario.cpp"),
            ("detection-application", "Detection/application/scenario.cpp"),
            ("coordinator", "Application/scenario.cpp"),
        ):
            for header in ("Common/dbmanager.h", "Common/netlinkmanager.h"):
                with self.subTest(layer=layer, header=header):
                    self.assert_rejects_include(layer, source, header)

    def test_widget_and_client_interface_cannot_include_model_implementation(self):
        self.assert_rejects_include("widgets", "ADS/widget.cpp", "SOM/selforganizedmap.h")
        self.assert_rejects_include("runtime-api", "Runtime/application.h", "Common/packsreceiver.h")

    def test_transitive_project_link_cannot_bypass_context_boundary(self):
        graph = {
            "policy_application": {"policy_domain"},
            "policy_domain": {"Qt::Core", "adapter"},
            "adapter": {"detection_application"},
            "detection_application": {"detection_domain"},
            "detection_domain": {"Qt::Core"},
        }
        self.assertIn("policy_application reaches forbidden link target detection_application",
                      list(link_errors(graph)))


if __name__ == "__main__":
    unittest.main()
