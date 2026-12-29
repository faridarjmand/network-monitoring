"""End-to-end tests for the deterministic offline demo."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


REPO = Path(__file__).resolve().parent


class DemoTests(unittest.TestCase):
    def run_script(self, script, *args):
        return subprocess.run(
            [sys.executable, str(REPO / script), *map(str, args)],
            cwd=REPO, capture_output=True, text=True,
        )

    def test_demo_and_actual_cli(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work) / "demo"
            result = self.run_script("demo.py", folder)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = folder / "report.json"
            result = self.run_script(
                "dump.py", "-r", folder / "sample.pcap",
                "--allowlist", folder / "allowlist.txt",
                "--format", "json", "--report", report, "--limit", 0,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(report.read_text()), {
                "schema_version": 2,
                "packets_processed": 3,
                "ipv4_packets": 1,
                "ipv6_packets": 1,
                "vlan_tagged_packets": 1,
                "skipped_packets": 1,
                "endpoint_observations": 4,
                "unique_endpoints": 4,
                "unique_allowlisted_endpoints": 2,
                "unique_unlisted_endpoints": 2,
                "unlisted_endpoints": ["203.0.113.9", "2001:db8:2::1"],
            })
            text = folder / "report.txt"
            result = self.run_script(
                "dump.py", "-r", folder / "sample.pcap",
                "--allowlist", folder / "allowlist.txt",
                "--report", text, "--limit", 0,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(text.read_text(), "203.0.113.9\n2001:db8:2::1\n")

    def test_repeat_is_deterministic_and_does_not_overwrite(self):
        with tempfile.TemporaryDirectory() as work:
            first, second = Path(work) / "first", Path(work) / "second"
            for folder in (first, second):
                result = self.run_script("demo.py", folder)
                self.assertEqual(result.returncode, 0, result.stderr)
            for name in ("sample.pcap", "allowlist.txt"):
                self.assertEqual((first / name).read_bytes(), (second / name).read_bytes())
            altered = b"existing content"
            (first / "sample.pcap").write_bytes(altered)
            result = self.run_script("demo.py", first)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual((first / "sample.pcap").read_bytes(), altered)
            self.assertEqual((first / "allowlist.txt").read_bytes(),
                             (second / "allowlist.txt").read_bytes())


if __name__ == "__main__":
    unittest.main()
