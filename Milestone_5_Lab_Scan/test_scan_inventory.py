import unittest
from pathlib import Path
from scan_inventory import parse_scan_text


class TestScanInventory(unittest.TestCase):
    def test_parses_synthetic_scan_fixture(self):
        scan_file = Path(__file__).with_name("synthetic-scan.txt")
        summary = parse_scan_text(scan_file.read_text(encoding="utf-8"))

        self.assertIn("127.0.0.1", summary["target"])
        self.assertEqual([p["port"] for p in summary["open_ports"]], [8765])
        self.assertEqual([p["port"] for p in summary["closed_ports"]], [22, 80])
        self.assertEqual(summary["open_ports"][0]["service_label"], "training-http")
        self.assertEqual(len(summary["defensive_checks"]), 1)

    def test_empty_input_returns_empty_lists(self):
        summary = parse_scan_text("")
        self.assertEqual(summary["open_ports"], [])
        self.assertEqual(summary["closed_ports"], [])
        self.assertEqual(summary["filtered_ports"], [])

    def test_filters_out_of_range_ports_and_tracks_filtered(self):
        sample = "\n".join([
            "Target: 127.0.0.1",
            "0/tcp open invalid-zero",
            "443/tcp filtered https",
            "70000/tcp open invalid-high",
        ])
        summary = parse_scan_text(sample)
        self.assertEqual(summary["open_ports"], [])
        self.assertEqual([p["port"] for p in summary["filtered_ports"]], [443])

    def test_case_insensitive_target_and_port_deduplication(self):
        sample = "\n".join([
            "target: 127.0.0.1",
            "8080/TCP open http-alt",
            "8080/tcp open http-alt",
        ])
        summary = parse_scan_text(sample)
        self.assertEqual(summary["target"], "127.0.0.1")
        self.assertEqual(len(summary["open_ports"]), 1)
        self.assertEqual(summary["open_ports"][0]["protocol"], "tcp")

    def test_case_insensitive_states_and_none_input(self):
        empty = parse_scan_text(None)
        self.assertEqual(empty["open_ports"], [])
        sample = "\n".join([
            "Target: 127.0.0.1",
            "443/TCP OPEN https",
            "22/tcp Filtered ssh",
            "80/tcp CLOSED http",
        ])
        summary = parse_scan_text(sample)
        self.assertEqual([p["port"] for p in summary["open_ports"]], [443])
        self.assertEqual([p["port"] for p in summary["filtered_ports"]], [22])
        self.assertEqual([p["port"] for p in summary["closed_ports"]], [80])


if __name__ == "__main__":
    unittest.main()
