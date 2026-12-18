"""CLI entry point for pcap-beacon-hunter."""

from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys
import tempfile

from .detectors import CaptureSummary, DetectionConfig, analyze_packets
from .parser import PcapFormatError, iter_pcap_packets
from .sample_gen import generate_lab_capture


def format_text_report(source_label: str, summary: CaptureSummary) -> str:
    lines = [
        f"Capture: {source_label}",
        f"Packets: {summary.total_packets} ({summary.total_bytes} bytes) over {summary.duration_sec:.2f}s",
        "Protocols: "
        + (", ".join(f"{k}={v}" for k, v in summary.protocol_counts.items()) or "none"),
        "",
    ]
    if not summary.alerts:
        lines.append("Alerts: 0 anomalies detected.")
        return "\n".join(lines)

    lines.append(f"Alerts ({len(summary.alerts)}):")
    for idx, alert in enumerate(summary.alerts, start=1):
        lines.append(
            f"  [{idx}] [{alert.severity.upper()}] {alert.category}: {alert.src} -> {alert.target}"
        )
        lines.append(f"      {alert.summary}")
        evidence_str = ", ".join(f"{k}={v}" for k, v in alert.evidence.items())
        lines.append(f"      evidence: {evidence_str}")
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pcap-hunter",
        description="Analyze libpcap captures for port scans, ARP spoofing, and periodic C2 beacons.",
    )
    parser.add_argument("pcap", nargs="?", type=Path, help="Path to a .pcap capture file")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Generate an ephemeral lab .pcap and run all detectors against it",
    )
    parser.add_argument(
        "--generate-sample",
        type=Path,
        metavar="OUT_PCAP",
        help="Write the synthetic lab capture to OUT_PCAP and analyze it",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text)",
    )
    parser.add_argument(
        "--scan-ports",
        type=int,
        default=12,
        help="Minimum distinct TCP SYN destination ports inside window to flag scan (default: 12)",
    )
    parser.add_argument(
        "--scan-window",
        type=float,
        default=10.0,
        help="Sliding window in seconds for SYN scan detection (default: 10.0)",
    )
    parser.add_argument(
        "--beacon-cv",
        type=float,
        default=0.18,
        help="Maximum inter-arrival coefficient of variation for C2 beaconing (default: 0.18)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    cfg = DetectionConfig(
        scan_window_sec=args.scan_window,
        scan_min_unique_ports=args.scan_ports,
        beacon_max_cv=args.beacon_cv,
    )

    if args.generate_sample is not None:
        target = generate_lab_capture(args.generate_sample)
        return _run_on_file(target, str(target), cfg, args.format)

    if args.demo:
        with tempfile.TemporaryDirectory() as tmpdir:
            sample = generate_lab_capture(Path(tmpdir) / "demo_lab.pcap")
            return _run_on_file(sample, "synthetic-lab.pcap (demo)", cfg, args.format)

    if args.pcap is None:
        parser.print_help(sys.stderr)
        return 2

    return _run_on_file(args.pcap, str(args.pcap), cfg, args.format)


def _run_on_file(path: Path, label: str, cfg: DetectionConfig, out_format: str) -> int:
    try:
        with path.open("rb") as handle:
            summary = analyze_packets(iter_pcap_packets(handle), config=cfg)
    except FileNotFoundError:
        print(f"error: file not found: {path}", file=sys.stderr)
        return 1
    except PcapFormatError as exc:
        print(f"error: invalid pcap file: {exc}", file=sys.stderr)
        return 1

    if out_format == "json":
        payload = asdict(summary)
        payload["source"] = label
        print(json.dumps(payload, indent=2))
    else:
        print(format_text_report(label, summary))
    return 0
