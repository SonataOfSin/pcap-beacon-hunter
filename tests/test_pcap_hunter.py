"""Unit tests for binary PCAP decoding and stateful anomaly detectors."""

from __future__ import annotations

import io
import json
from pathlib import Path
import struct
import tempfile
import unittest

from pcap_hunter.cli import main
from pcap_hunter.detectors import DetectionConfig, analyze_packets
from pcap_hunter.parser import (
    LINKTYPE_ETHERNET,
    PCAP_MAGIC_USEC_BE,
    PcapFormatError,
    TCP_ACK,
    TCP_PSH,
    TCP_SYN,
    iter_pcap_packets,
)
from pcap_hunter.sample_gen import (
    build_ethernet_arp,
    build_ethernet_ipv4_tcp,
    generate_lab_capture,
    write_pcap,
)


class PcapParserTests(unittest.TestCase):
    def test_rejects_invalid_magic_header(self) -> None:
        bad = io.BytesIO(b"NOT_A_PCAP_FILE_HEADER_24B")
        with self.assertRaises(PcapFormatError):
            list(iter_pcap_packets(bad))

    def test_parses_big_endian_pcap_header(self) -> None:
        frame = build_ethernet_ipv4_tcp(
            "aa:bb:cc:dd:ee:01",
            "aa:bb:cc:dd:ee:02",
            "192.168.1.10",
            "192.168.1.20",
            55123,
            443,
            TCP_SYN,
        )
        hdr = PCAP_MAGIC_USEC_BE + struct.pack(">HHiiii", 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET)
        rec = struct.pack(">IIII", 1700000000, 500000, len(frame), len(frame))
        packets = list(iter_pcap_packets(io.BytesIO(hdr + rec + frame)))

        self.assertEqual(len(packets), 1)
        self.assertAlmostEqual(packets[0].timestamp, 1700000000.5, places=5)
        self.assertEqual(packets[0].src_ip, "192.168.1.10")
        self.assertIsNotNone(packets[0].transport)
        assert packets[0].transport is not None
        self.assertEqual(packets[0].transport.dst_port, 443)


class DetectorTests(unittest.TestCase):
    def test_lab_capture_triggers_all_four_anomaly_classes(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            pcap_path = generate_lab_capture(Path(tmpdir) / "lab.pcap")
            with pcap_path.open("rb") as handle:
                summary = analyze_packets(iter_pcap_packets(handle))

        categories = {alert.category for alert in summary.alerts}
        self.assertEqual(
            categories,
            {"port_scan", "stealth_tcp_flags", "arp_spoofing", "c2_beaconing"},
        )

    def test_irregular_human_browsing_does_not_trigger_beacon_alert(self) -> None:
        offsets = [0.0, 2.4, 18.0, 21.1, 95.0, 180.0, 184.5, 310.0]
        records = [
            (
                1_700_000_000.0 + off,
                build_ethernet_ipv4_tcp(
                    "aa:bb:cc:00:00:01",
                    "aa:bb:cc:00:00:02",
                    "10.0.0.5",
                    "203.0.113.10",
                    50000 + idx,
                    443,
                    TCP_PSH | TCP_ACK,
                    payload=b"x" * (40 + idx * 65),
                ),
            )
            for idx, off in enumerate(offsets)
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "benign.pcap"
            write_pcap(path, records)
            with path.open("rb") as handle:
                summary = analyze_packets(iter_pcap_packets(handle))

        self.assertEqual(summary.alerts, [])

    def test_arp_spoofing_flags_conflicting_macs(self) -> None:
        records = [
            (10.0, build_ethernet_arp(2, "00:11:22:33:44:55", "10.1.1.1", "aa:aa:aa:aa:aa:aa", "10.1.1.9")),
            (11.0, build_ethernet_arp(2, "de:ad:be:ef:00:01", "10.1.1.1", "ff:ff:ff:ff:ff:ff", "10.1.1.1")),
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "arp.pcap"
            write_pcap(path, records)
            with path.open("rb") as handle:
                summary = analyze_packets(iter_pcap_packets(handle), DetectionConfig())

        self.assertEqual(len(summary.alerts), 1)
        self.assertEqual(summary.alerts[0].category, "arp_spoofing")

    def test_cli_json_demo_output(self) -> None:
        buf = io.StringIO()
        from contextlib import redirect_stdout

        with redirect_stdout(buf):
            rc = main(["--demo", "--format", "json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertGreaterEqual(len(parsed["alerts"]), 4)


if __name__ == "__main__":
    unittest.main()
