import os
import tempfile
import unittest
from pathlib import Path

from scripts import labctl


class ScopeValidationTests(unittest.TestCase):
    def test_accepts_private_lab_subnet(self):
        self.assertEqual(str(labctl.private_network("192.168.56.0/24")), "192.168.56.0/24")

    def test_rejects_public_or_broad_subnets(self):
        for cidr in ("8.8.8.0/24", "10.0.0.0/8"):
            with self.subTest(cidr=cidr), self.assertRaises(labctl.LabError):
                labctl.private_network(cidr)

    def test_target_must_be_inside_configured_lab(self):
        network = labctl.private_network("192.168.56.0/24")
        with self.assertRaises(labctl.LabError):
            labctl.lab_ipv4("192.168.57.10", network, "TARGET_HOST")

    def test_attempt_budget_rejects_over_limit(self):
        labctl.require_attempt_budget(10, 20, "test")
        with self.assertRaises(labctl.LabError):
            labctl.require_attempt_budget(11, 20, "test")


class ArtifactPrivacyTests(unittest.TestCase):
    def test_private_artifact_has_restricted_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "credentials.log"
            with labctl.open_private_artifact(path) as artifact:
                artifact.write("sensitive output\n")
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                labctl.open_private_artifact(path)


if __name__ == "__main__":
    unittest.main()
