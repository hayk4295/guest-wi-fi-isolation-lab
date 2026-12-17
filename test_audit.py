import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent


class AuditCLI(unittest.TestCase):
    def setUp(self):
        self.site = json.loads((HERE / "site.example.json").read_text())
        self.policy = json.loads((HERE / "policy.example.json").read_text())

    def cli(self, *flags, raw_site=None):
        with tempfile.TemporaryDirectory() as temp:
            site, policy = Path(temp) / "site.json", Path(temp) / "policy.json"
            site.write_text(raw_site if raw_site is not None else json.dumps(self.site))
            policy.write_text(json.dumps(self.policy))
            return subprocess.run(
                [sys.executable, "-B", str(HERE / "audit.py"), str(site), str(policy), *flags],
                capture_output=True, text=True, check=False, timeout=5
            )

    def clean(self):
        self.site["segments"][-1]["vlan"] = 40
        self.site["ssids"][0]["client_isolation"] = True
        self.site["allowed_flows"] = list(self.policy["guest_service_flows"])

    def test_fixture_lists_four_independent_findings(self):
        result = self.cli("--json")
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["guest_ssids"], 1)
        self.assertEqual([row["code"] for row in report["findings"]], [
            "peer-isolation-off", "guest-vlan-reused", "unapproved-guest-flow",
            "missing-approved-guest-service"
        ])

    def test_clean_design_and_text_scope(self):
        self.clean()
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("0 finding(s); static declarations only", result.stdout)

    def test_overlap_with_distinct_vlan(self):
        self.clean()
        self.site["segments"][-1]["subnet"] = "192.0.2.64/26"
        result = self.cli()
        self.assertEqual(result.returncode, 1)
        self.assertIn("[guest-subnet-overlap]", result.stdout)
        self.assertNotIn("vlan-reused", result.stdout)

    def test_wrong_guest_and_staff_assignments(self):
        self.clean()
        self.site["ssids"][0]["segment"] = "Office"
        self.site["ssids"][1]["segment"] = "VisitorClients"
        result = self.cli()
        self.assertEqual(result.returncode, 1)
        self.assertIn("[guest-on-non-guest-segment]", result.stdout)
        self.assertIn("[staff-on-non-trusted-segment]", result.stdout)

    def test_reverse_to_guest_is_not_implicitly_approved(self):
        self.clean()
        self.site["allowed_flows"].append({
            "source": "VisitorServices", "destination": "VisitorClients", "service": "dns",
        })
        result = self.cli()
        self.assertEqual(result.returncode, 1)
        self.assertIn("[unapproved-guest-flow] VisitorServices", result.stdout)

    def test_same_guest_segment_declared_route_is_not_an_exception(self):
        self.clean()
        self.site["allowed_flows"].append({
            "source": "VisitorClients", "destination": "VisitorClients", "service": "printing",
        })
        result = self.cli()
        self.assertEqual(result.returncode, 1)
        self.assertIn("[unapproved-guest-flow]", result.stdout)

    def test_bad_policy_cannot_approve_access_to_management(self):
        self.policy["guest_service_flows"][0]["destination"] = "Admin"
        result = self.cli("--json")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("only guest-to-guest-services", result.stderr)

    def test_unknown_segment_fails_instead_of_inventing_evidence(self):
        self.site["ssids"][0]["segment"] = "Unknown"
        result = self.cli()
        self.assertEqual(result.returncode, 2)
        self.assertIn("unknown segment", result.stderr)

    def test_duplicate_keys_and_wildcards_rejected(self):
        self.assertIn("duplicate JSON key", self.cli(raw_site='{"ssids": [], "ssids": []}').stderr)
        self.site["allowed_flows"][0]["service"] = "*"
        result = self.cli()
        self.assertEqual(result.returncode, 2)
        self.assertIn("not a wildcard", result.stderr)


if __name__ == "__main__":
    unittest.main()
