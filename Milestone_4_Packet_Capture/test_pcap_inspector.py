import struct
import tempfile
import unittest
from pathlib import Path
from pcap_inspector import PCAP_MAGIC_LE, PCAP_MAGIC_NS_LE, decode_dns_qname, parse_pcap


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
        payload = b"\x00" * 12 + b"\x03api\x07example\x00"
        self.assertEqual(decode_dns_qname(payload, 12), "api.example")

        cyclic = b"\x00" * 12 + b"\xc0\x0c"
        self.assertEqual(decode_dns_qname(cyclic, 12), "")

        with tempfile.TemporaryDirectory() as tmp:
            trunc = Path(tmp) / "trunc.pcap"
            global_hdr = struct.pack("<IHHiIII", PCAP_MAGIC_LE, 2, 4, 0, 0, 65535, 1)
            rec_hdr = struct.pack("<IIII", 1700000000, 0, 100, 100)
            trunc.write_bytes(global_hdr + rec_hdr + b"\x00" * 10)
            self.assertEqual(parse_pcap(trunc), [])

    def test_big_endian_pcap_and_lf_http_headers(self):
        http_payload = b"GET /health HTTP/1.1\nHost: soc.example\n\n"
        tcp_hdr = struct.pack("!HHIIHHHH", 50000, 80, 1, 0, (5 << 12), 8192, 0, 0)
        ip_total_len = 20 + len(tcp_hdr) + len(http_payload)
        ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_total_len, 1, 0, 64, 6, 0, b"\xc0\x00\x02\x01", b"\xc0\x00\x02\x02")
        eth_hdr = b"\x00" * 12 + b"\x08\x00"
        frame = eth_hdr + ip_hdr + tcp_hdr + http_payload

        global_hdr = struct.pack(">IHHiIII", PCAP_MAGIC_LE, 2, 4, 0, 0, 65535, 1)
        rec_hdr = struct.pack(">IIII", 1700000001, 250, len(frame), len(frame))
        with tempfile.TemporaryDirectory() as tmp:
            be_pcap = Path(tmp) / "be_lf.pcap"
            be_pcap.write_bytes(global_hdr + rec_hdr + frame)
            packets = parse_pcap(be_pcap)

        self.assertEqual(len(packets), 1)
        self.assertEqual(packets[0]["protocol"], "HTTP")
        self.assertEqual(packets[0]["http_path"], "/health")
        self.assertEqual(packets[0]["http_host"], "soc.example")

    def test_nanosecond_pcap_formats_nine_fractional_digits(self):
        tcp_hdr = struct.pack("!HHIIHHHH", 44444, 443, 1, 0, (5 << 12), 8192, 0, 0)
        ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp_hdr), 1, 0, 64, 6, 0, b"\xc0\x00\x02\x01", b"\xc0\x00\x02\x02")
        frame = b"\x00" * 12 + b"\x08\x00" + ip_hdr + tcp_hdr

        global_hdr = struct.pack("<IHHiIII", PCAP_MAGIC_NS_LE, 2, 4, 0, 0, 65535, 1)
        rec_hdr = struct.pack("<IIII", 1700000002, 42, len(frame), len(frame))
        with tempfile.TemporaryDirectory() as tmp:
            ns_pcap = Path(tmp) / "ns.pcap"
            ns_pcap.write_bytes(global_hdr + rec_hdr + frame)
            packets = parse_pcap(ns_pcap)

        self.assertEqual(len(packets), 1)
        self.assertEqual(packets[0]["timestamp"], "1700000002.000000042")


if __name__ == "__main__":
    unittest.main()
