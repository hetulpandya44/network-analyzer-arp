from pathlib import Path
import sys
import unittest


ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "src"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from network_analyzer_arp import core


class NetworkAnalyzerTests(unittest.TestCase):
    def setUp(self):
        core.clear_all()

    def tearDown(self):
        core.clear_all()

    def test_simulation_detects_expected_threats(self):
        results = core.simulate_arp_spoof()
        mitre_ids = {threat["mitre_id"] for threat in results["threats"]}

        self.assertIn("T1557.002", mitre_ids)
        self.assertIn("T1046", mitre_ids)
        self.assertIn("T1048.003", mitre_ids)
        self.assertGreater(results["stats"]["total_packets"], 10)
        self.assertTrue(any(row["status"] == "conflict detected" for row in results["arp_table"]))

    def test_demo_scan_filters_by_range(self):
        scan_result = core.scan_ip_range("192.168.1.0/28", demo_mode=True)

        self.assertEqual(scan_result["mode"], "demo-scan")
        self.assertEqual(scan_result["count"], 4)
        self.assertTrue(all(host["ip"].startswith("192.168.1.") for host in scan_result["hosts"]))

    def test_invalid_scan_range_raises_value_error(self):
        with self.assertRaises(ValueError):
            core.scan_ip_range("192.168.1.999/24", demo_mode=True)

    def test_text_export_contains_mapping(self):
        results = core.simulate_arp_spoof()
        output_path = ROOT_DIR / "output" / "test-network-summary.txt"
        core.save_results(results, output_path, output_format="text")
        saved_text = output_path.read_text(encoding="utf-8")

        self.assertIn("IP to MAC Mapping", saved_text)
        self.assertIn("192.168.1.1", saved_text)


if __name__ == "__main__":
    unittest.main()
