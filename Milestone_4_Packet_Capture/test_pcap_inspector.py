import struct
import tempfile
import unittest
from pathlib import Path
from pcap_inspector import PCAP_MAGIC_LE, decode_dns_qname, parse_pcap


class TestPcapInspector(unittest.TestCase):
    def test_synthetic_pcap_extracts_dns_and_http(self):
        pcap_file = Path(__file__).with_name("synthetic.pcap")
        packets = parse_pcap(pcap_file)
        self.assertEqual(len(packets), 2)

        dns_pkt = packets[0]
        self.assertEqual(dns_pkt["protocol"], "DNS")
        self.assertEqual(dns_pkt["dns_query"], "training.example")
        self.assertEqual(dns_pkt["src_ip"], "192.0.2.10")
        self.assertEqual(dns_pkt["dst_ip"], "192.0.2.20")

        http_pkt = packets[1]
        self.assertEqual(http_pkt["protocol"], "HTTP")
        self.assertEqual(http_pkt["http_method"], "GET")
        self.assertEqual(http_pkt["http_path"], "/practice")
        self.assertEqual(http_pkt["http_host"], "training.example")

    def test_invalid_magic_header_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.pcap"
            bad.write_bytes(b"\x00" * 32)
            with self.assertRaises(ValueError):
                parse_pcap(bad)

    def test_dns_compression_pointer_and_truncated_pcap_safety(self):
        # DNS header (12 bytes) + "api" + pointer back to offset 12 + self-loop guard
        payload = b"\x00" * 12 + b"\x03api\x07example\x00"
        self.assertEqual(decode_dns_qname(payload, 12), "api.example")

        # Cyclic compression pointer must terminate safely without infinite loop
        cyclic = b"\x00" * 12 + b"\xc0\x0c"
        self.assertEqual(decode_dns_qname(cyclic, 12), "")

        with tempfile.TemporaryDirectory() as tmp:
            trunc = Path(tmp) / "trunc.pcap"
            global_hdr = struct.pack("<IHHiIII", PCAP_MAGIC_LE, 2, 4, 0, 0, 65535, 1)
            rec_hdr = struct.pack("<IIII", 1700000000, 0, 100, 100)
            trunc.write_bytes(global_hdr + rec_hdr + b"\x00" * 10)
            self.assertEqual(parse_pcap(trunc), [])


if __name__ == "__main__":
    unittest.main()
