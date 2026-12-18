"""Stateful anomaly detectors for port scanning, ARP spoofing, and C2 beaconing."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import asdict, dataclass
import math
from typing import Iterable

from .parser import (
    ParsedPacket,
    TCP_ACK,
    TCP_FIN,
    TCP_PSH,
    TCP_RST,
    TCP_SYN,
    TCP_URG,
)


@dataclass(frozen=True)
class DetectionConfig:
    scan_window_sec: float = 10.0
    scan_min_unique_ports: int = 12
    beacon_min_samples: int = 6
    beacon_min_interval_sec: float = 2.0
    beacon_max_cv: float = 0.18
    beacon_max_payload_cv: float = 0.25


@dataclass(frozen=True)
class Alert:
    category: str
    severity: str
    src: str
    target: str
    summary: str
    evidence: dict[str, object]

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class CaptureSummary:
    total_packets: int
    total_bytes: int
    duration_sec: float
    protocol_counts: dict[str, int]
    alerts: list[Alert]


def analyze_packets(
    packets: Iterable[ParsedPacket],
    config: DetectionConfig | None = None,
) -> CaptureSummary:
    cfg = config or DetectionConfig()

    total_packets = 0
    total_bytes = 0
    first_ts: float | None = None
    last_ts: float | None = None
    proto_counts: dict[str, int] = defaultdict(int)

    # Sliding window of (timestamp, dst_port) per (src_ip, dst_ip).
    syn_windows: dict[tuple[str, str], deque[tuple[float, int]]] = defaultdict(deque)
    reported_scans: set[tuple[str, str]] = set()
    stealth_flag_hits: dict[tuple[str, str, str], list[int]] = defaultdict(list)

    # IP -> ordered map of MAC -> first_seen packet index.
    arp_bindings: dict[str, dict[str, int]] = defaultdict(dict)
    arp_gratuitous_counts: dict[tuple[str, str], int] = defaultdict(int)

    # Flow key -> timestamps and payload sizes for outbound requests.
    flow_timestamps: dict[tuple[str, str, int, str], list[float]] = defaultdict(list)
    flow_payloads: dict[tuple[str, str, int, str], list[int]] = defaultdict(list)

    alerts: list[Alert] = []

    for pkt in packets:
        total_packets += 1
        total_bytes += pkt.wire_len
        if first_ts is None or pkt.timestamp < first_ts:
            first_ts = pkt.timestamp
        if last_ts is None or pkt.timestamp > last_ts:
            last_ts = pkt.timestamp

        if pkt.arp is not None:
            proto_counts["ARP"] += 1
            sender_ip = pkt.arp.sender_ip
            sender_mac = pkt.arp.sender_mac
            if sender_ip != "0.0.0.0":
                arp_bindings[sender_ip].setdefault(sender_mac, pkt.index)
                if pkt.arp.target_ip == sender_ip:
                    arp_gratuitous_counts[(sender_ip, sender_mac)] += 1
            continue

        if pkt.transport is None:
            proto_counts["OTHER"] += 1
            continue

        seg = pkt.transport
        proto_counts[seg.protocol] += 1
        if pkt.src_ip is None or pkt.dst_ip is None:
            continue

        if seg.protocol == "TCP":
            flag_kind = _classify_suspicious_tcp_flags(seg.tcp_flags)
            if flag_kind is not None:
                stealth_flag_hits[(pkt.src_ip, pkt.dst_ip, flag_kind)].append(seg.dst_port)

            is_syn_probe = seg.has_flag(TCP_SYN) and not seg.has_flag(TCP_ACK)
            if is_syn_probe:
                pair = (pkt.src_ip, pkt.dst_ip)
                win = syn_windows[pair]
                win.append((pkt.timestamp, seg.dst_port))
                cutoff = pkt.timestamp - cfg.scan_window_sec
                while win and win[0][0] < cutoff:
                    win.popleft()

                unique_ports = {port for _, port in win}
                if len(unique_ports) >= cfg.scan_min_unique_ports and pair not in reported_scans:
                    reported_scans.add(pair)
                    sample_ports = sorted(unique_ports)[:10]
                    alerts.append(
                        Alert(
                            category="port_scan",
                            severity="high",
                            src=pkt.src_ip,
                            target=pkt.dst_ip,
                            summary=(
                                f"TCP SYN sweep hit {len(unique_ports)} distinct ports "
                                f"within {cfg.scan_window_sec:.1f}s"
                            ),
                            evidence={
                                "unique_ports": len(unique_ports),
                                "window_sec": cfg.scan_window_sec,
                                "sample_ports": sample_ports,
                                "trigger_packet": pkt.index,
                            },
                        )
                    )

        # Record candidate outbound session initiations / datagrams for beacon analysis.
        # Restrict to common client->server destination ports (< 32768) so ephemeral server replies do not mirror flows.
        if seg.dst_port < 32768:
            is_tcp_initiation = seg.protocol == "TCP" and seg.has_flag(TCP_SYN) and not seg.has_flag(TCP_ACK)
            is_tcp_psh = seg.protocol == "TCP" and seg.has_flag(TCP_PSH) and seg.payload_len > 0
            is_udp_req = seg.protocol == "UDP" and seg.payload_len > 0
            if is_tcp_initiation or is_tcp_psh or is_udp_req:
                # For TCP, collapse on SYN initiations if present; track separately by event kind so PSH bursts in one session don't skew intervals.
                kind = "TCP-SYN" if is_tcp_initiation else f"{seg.protocol}-DATA"
                flow_key = (pkt.src_ip, pkt.dst_ip, seg.dst_port, kind)
                flow_timestamps[flow_key].append(pkt.timestamp)
                flow_payloads[flow_key].append(seg.payload_len)

    # Evaluate stealth TCP flag scans (NULL / FIN / XMAS).
    for (src_ip, dst_ip, flag_kind), ports in sorted(stealth_flag_hits.items()):
        unique_ports = sorted(set(ports))
        alerts.append(
            Alert(
                category="stealth_tcp_flags",
                severity="medium" if len(unique_ports) < 3 else "high",
                src=src_ip,
                target=dst_ip,
                summary=f"Observed {len(ports)} {flag_kind} probe(s) across {len(unique_ports)} port(s)",
                evidence={
                    "scan_type": flag_kind,
                    "packet_count": len(ports),
                    "ports": unique_ports[:12],
                },
            )
        )

    # Evaluate ARP spoofing / conflicting MAC claims.
    for ip_addr, mac_map in sorted(arp_bindings.items()):
        if len(mac_map) > 1:
            macs = list(mac_map.keys())
            gratuitous = sum(arp_gratuitous_counts.get((ip_addr, m), 0) for m in macs)
            alerts.append(
                Alert(
                    category="arp_spoofing",
                    severity="high",
                    src=macs[-1],
                    target=ip_addr,
                    summary=f"IPv4 {ip_addr} claimed by {len(macs)} distinct MAC addresses",
                    evidence={
                        "claimed_ip": ip_addr,
                        "mac_first_seen_packet": mac_map,
                        "gratuitous_arp_frames": gratuitous,
                    },
                )
            )

    # Evaluate periodic C2 beaconing.
    reported_beacon_flows: set[tuple[str, str, int]] = set()
    for (src_ip, dst_ip, dst_port, kind), stamps in sorted(flow_timestamps.items()):
        base_flow = (src_ip, dst_ip, dst_port)
        if base_flow in reported_beacon_flows or len(stamps) < cfg.beacon_min_samples:
            continue

        deltas = [stamps[i] - stamps[i - 1] for i in range(1, len(stamps))]
        # Filter out sub-millisecond retransmissions when evaluating periodic callbacks.
        clean_deltas = [d for d in deltas if d >= 0.25]
        if len(clean_deltas) < cfg.beacon_min_samples - 1:
            continue

        mean_dt = sum(clean_deltas) / len(clean_deltas)
        if mean_dt < cfg.beacon_min_interval_sec:
            continue

        variance = sum((d - mean_dt) ** 2 for d in clean_deltas) / len(clean_deltas)
        std_dt = math.sqrt(variance)
        cv = std_dt / mean_dt

        sizes = flow_payloads[(src_ip, dst_ip, dst_port, kind)]
        mean_size = sum(sizes) / len(sizes)
        if mean_size > 0:
            size_std = math.sqrt(sum((s - mean_size) ** 2 for s in sizes) / len(sizes))
            size_cv = size_std / mean_size
        else:
            size_cv = 0.0

        if cv <= cfg.beacon_max_cv and size_cv <= cfg.beacon_max_payload_cv:
            reported_beacon_flows.add(base_flow)
            alerts.append(
                Alert(
                    category="c2_beaconing",
                    severity="high",
                    src=src_ip,
                    target=f"{dst_ip}:{dst_port}",
                    summary=(
                        f"Periodic callback every {mean_dt:.2f}s (jitter CV={cv:.3f}, "
                        f"{len(stamps)} callbacks via {kind})"
                    ),
                    evidence={
                        "callback_count": len(stamps),
                        "signal_source": kind,
                        "mean_interval_sec": round(mean_dt, 3),
                        "std_interval_sec": round(std_dt, 3),
                        "interval_cv": round(cv, 4),
                        "mean_payload_bytes": round(mean_size, 1),
                    },
                )
            )

    duration = (last_ts - first_ts) if (first_ts is not None and last_ts is not None) else 0.0
    return CaptureSummary(
        total_packets=total_packets,
        total_bytes=total_bytes,
        duration_sec=round(duration, 3),
        protocol_counts=dict(sorted(proto_counts.items())),
        alerts=alerts,
    )


def _classify_suspicious_tcp_flags(flags: int) -> str | None:
    low6 = flags & 0x3F
    if low6 == 0:
        return "TCP_NULL"
    if low6 == TCP_FIN:
        return "TCP_FIN_ONLY"
    xmas_mask = TCP_FIN | TCP_PSH | TCP_URG
    if (low6 & xmas_mask) == xmas_mask and not (low6 & TCP_ACK):
        return "TCP_XMAS"
    return None
