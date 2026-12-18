"""Deterministic synthetic PCAP generator for offline testing and lab exercises."""

from __future__ import annotations

from pathlib import Path
import random
import socket
import struct

from .parser import (
    ETHERTYPE_ARP,
    ETHERTYPE_IPV4,
    IPPROTO_TCP,
    IPPROTO_UDP,
    LINKTYPE_ETHERNET,
    PCAP_MAGIC_USEC_LE,
    TCP_ACK,
    TCP_FIN,
    TCP_PSH,
    TCP_URG,
    TCP_SYN,
)


def _mac_bytes(mac: str) -> bytes:
    return bytes(int(part, 16) for part in mac.split(":"))


def build_ethernet_ipv4_tcp(
    src_mac: str,
    dst_mac: str,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    flags: int,
    payload: bytes = b"",
) -> bytes:
    eth = _mac_bytes(dst_mac) + _mac_bytes(src_mac) + struct.pack("!H", ETHERTYPE_IPV4)
    tcp = struct.pack("!HHIIBBHHH", src_port, dst_port, 1000, 0, 5 << 4, flags, 64240, 0, 0) + payload
    total_len = 20 + len(tcp)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        64,
        IPPROTO_TCP,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return eth + ip + tcp


def build_ethernet_ipv4_udp(
    src_mac: str,
    dst_mac: str,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
) -> bytes:
    eth = _mac_bytes(dst_mac) + _mac_bytes(src_mac) + struct.pack("!H", ETHERTYPE_IPV4)
    udp_len = 8 + len(payload)
    udp = struct.pack("!HHHH", src_port, dst_port, udp_len, 0) + payload
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(udp),
        1,
        0,
        64,
        IPPROTO_UDP,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return eth + ip + udp


def build_ethernet_arp(
    opcode: int,
    sender_mac: str,
    sender_ip: str,
    target_mac: str,
    target_ip: str,
) -> bytes:
    dst_mac = "ff:ff:ff:ff:ff:ff" if target_mac == "00:00:00:00:00:00" else target_mac
    eth = _mac_bytes(dst_mac) + _mac_bytes(sender_mac) + struct.pack("!H", ETHERTYPE_ARP)
    arp = struct.pack(
        "!HHBBH6s4s6s4s",
        1,
        ETHERTYPE_IPV4,
        6,
        4,
        opcode,
        _mac_bytes(sender_mac),
        socket.inet_aton(sender_ip),
        _mac_bytes(target_mac),
        socket.inet_aton(target_ip),
    )
    return eth + arp


def write_pcap(path: Path, records: list[tuple[float, bytes]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    global_hdr = PCAP_MAGIC_USEC_LE + struct.pack("<HHiiii", 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET)
    ordered = sorted(records, key=lambda item: item[0])
    with path.open("wb") as handle:
        handle.write(global_hdr)
        for ts, frame in ordered:
            sec = int(ts)
            usec = int(round((ts - sec) * 1_000_000))
            if usec >= 1_000_000:
                sec += 1
                usec -= 1_000_000
            handle.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
            handle.write(frame)


def generate_lab_capture(path: Path) -> Path:
    """Create a mixed capture with normal browsing, SYN scan, Xmas probe, ARP spoof, and jittered C2 beacon."""
    rng = random.Random(42)
    base_ts = 1_765_000_000.0
    records: list[tuple[float, bytes]] = []

    gw_mac = "00:1a:2b:3c:4d:01"
    workstation_mac = "aa:bb:cc:dd:ee:10"
    attacker_mac = "de:ad:be:ef:00:99"

    # 1. Normal ARP cache resolution for default gateway 10.0.10.1.
    records.append(
        (
            base_ts + 0.2,
            build_ethernet_arp(2, gw_mac, "10.0.10.1", workstation_mac, "10.0.10.25"),
        )
    )

    # 2. Normal irregular HTTPS traffic to 93.184.216.34:443.
    irregular_offsets = [1.1, 1.9, 9.4, 11.2, 41.0, 95.3]
    for idx, offset in enumerate(irregular_offsets):
        records.append(
            (
                base_ts + offset,
                build_ethernet_ipv4_tcp(
                    workstation_mac,
                    gw_mac,
                    "10.0.10.25",
                    "93.184.216.34",
                    51000 + idx,
                    443,
                    TCP_SYN,
                ),
            )
        )
        records.append(
            (
                base_ts + offset + 0.04,
                build_ethernet_ipv4_udp(
                    workstation_mac,
                    gw_mac,
                    "10.0.10.25",
                    "10.0.10.2",
                    53000 + idx,
                    53,
                    b"dns-query-example",
                ),
            )
        )

    # 3. Attacker host 10.0.10.77 runs a rapid SYN sweep across 18 ports on 10.0.10.50.
    common_ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 1433, 3306, 3389, 5432, 8080]
    for idx, dport in enumerate(common_ports):
        records.append(
            (
                base_ts + 5.0 + idx * 0.12,
                build_ethernet_ipv4_tcp(
                    attacker_mac,
                    workstation_mac,
                    "10.0.10.77",
                    "10.0.10.50",
                    44100 + idx,
                    dport,
                    TCP_SYN,
                ),
            )
        )

    # 4. Attacker sends Xmas tree stealth probes.
    for idx, dport in enumerate([22, 80, 443]):
        records.append(
            (
                base_ts + 12.0 + idx * 0.25,
                build_ethernet_ipv4_tcp(
                    attacker_mac,
                    workstation_mac,
                    "10.0.10.77",
                    "10.0.10.50",
                    49000 + idx,
                    dport,
                    TCP_FIN | TCP_PSH | TCP_URG,
                ),
            )
        )

    # 5. Attacker poisons gateway IP 10.0.10.1 with gratuitous ARP replies.
    for idx in range(3):
        records.append(
            (
                base_ts + 18.0 + idx * 0.5,
                build_ethernet_arp(2, attacker_mac, "10.0.10.1", "ff:ff:ff:ff:ff:ff", "10.0.10.1"),
            )
        )

    # 6. Compromised host 10.0.10.25 beacons to 198.51.100.44:8443 every ~30s with ~6% jitter.
    beacon_ts = base_ts + 3.0
    for seq in range(9):
        payload = f'{{"id":"host-25","seq":{seq:02d},"status":"idle"}}'.encode("ascii")
        records.append(
            (
                beacon_ts,
                build_ethernet_ipv4_tcp(
                    workstation_mac,
                    gw_mac,
                    "10.0.10.25",
                    "198.51.100.44",
                    56000 + seq,
                    8443,
                    TCP_PSH | TCP_ACK,
                    payload=payload,
                ),
            )
        )
        beacon_ts += 30.0 + rng.uniform(-1.8, 1.8)

    write_pcap(path, records)
    return path
