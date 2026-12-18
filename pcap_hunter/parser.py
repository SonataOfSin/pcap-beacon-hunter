"""Binary libpcap reader and Ethernet/IPv4/ARP/TCP/UDP decoder."""

from __future__ import annotations

from dataclasses import dataclass
import socket
import struct
from typing import BinaryIO, Iterator


PCAP_MAGIC_USEC_LE = b"\xd4\xc3\xb2\xa1"
PCAP_MAGIC_USEC_BE = b"\xa1\xb2\xc3\xd4"
PCAP_MAGIC_NSEC_LE = b"\x4d\x3c\xb2\xa1"
PCAP_MAGIC_NSEC_BE = b"\xa1\xb2\x3c\x4d"

LINKTYPE_ETHERNET = 1
ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_ARP = 0x0806

IPPROTO_TCP = 6
IPPROTO_UDP = 17

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20


class PcapFormatError(ValueError):
    """Raised when a capture file violates the libpcap binary format."""


@dataclass(frozen=True)
class ArpPacket:
    opcode: int
    sender_mac: str
    sender_ip: str
    target_mac: str
    target_ip: str


@dataclass(frozen=True)
class TransportSegment:
    protocol: str  # "TCP" or "UDP"
    src_port: int
    dst_port: int
    tcp_flags: int = 0
    payload_len: int = 0

    def has_flag(self, mask: int) -> bool:
        return (self.tcp_flags & mask) == mask


@dataclass(frozen=True)
class ParsedPacket:
    index: int
    timestamp: float
    wire_len: int
    src_mac: str
    dst_mac: str
    ethertype: int
    src_ip: str | None = None
    dst_ip: str | None = None
    transport: TransportSegment | None = None
    arp: ArpPacket | None = None


def _format_mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def iter_pcap_packets(stream: BinaryIO) -> Iterator[ParsedPacket]:
    """Yield decoded packets from a libpcap stream."""
    global_hdr = stream.read(24)
    if len(global_hdr) < 24:
        raise PcapFormatError("Capture header shorter than 24 bytes")

    magic = global_hdr[:4]
    if magic == PCAP_MAGIC_USEC_LE:
        endian, ts_scale = "<", 1_000_000.0
    elif magic == PCAP_MAGIC_USEC_BE:
        endian, ts_scale = ">", 1_000_000.0
    elif magic == PCAP_MAGIC_NSEC_LE:
        endian, ts_scale = "<", 1_000_000_000.0
    elif magic == PCAP_MAGIC_NSEC_BE:
        endian, ts_scale = ">", 1_000_000_000.0
    else:
        raise PcapFormatError(f"Unsupported pcap magic bytes: {magic.hex()}")

    _ver_maj, _ver_min, _thiszone, _sigfigs, _snaplen, network = struct.unpack(
        f"{endian}HHiiii", global_hdr[4:24]
    )
    if network != LINKTYPE_ETHERNET:
        raise PcapFormatError(f"Unsupported link-layer type {network}; expected Ethernet (1)")

    rec_struct = struct.Struct(f"{endian}IIII")
    index = 0

    while True:
        rec_hdr = stream.read(16)
        if not rec_hdr:
            break
        if len(rec_hdr) < 16:
            raise PcapFormatError(f"Truncated packet record header at packet {index + 1}")

        ts_sec, ts_subsec, incl_len, orig_len = rec_struct.unpack(rec_hdr)
        frame = stream.read(incl_len)
        if len(frame) < incl_len:
            raise PcapFormatError(f"Truncated packet payload at packet {index + 1}")

        index += 1
        timestamp = ts_sec + (ts_subsec / ts_scale)
        parsed = decode_ethernet_frame(index=index, timestamp=timestamp, wire_len=orig_len, frame=frame)
        if parsed is not None:
            yield parsed


def decode_ethernet_frame(
    index: int,
    timestamp: float,
    wire_len: int,
    frame: bytes,
) -> ParsedPacket | None:
    """Decode an Ethernet II frame into IPv4/TCP/UDP or ARP metadata."""
    if len(frame) < 14:
        return None

    dst_mac = _format_mac(frame[0:6])
    src_mac = _format_mac(frame[6:12])
    ethertype = struct.unpack("!H", frame[12:14])[0]
    payload = frame[14:]

    # Handle single 802.1Q VLAN tag if present.
    if ethertype == 0x8100:
        if len(payload) < 4:
            return None
        ethertype = struct.unpack("!H", payload[2:4])[0]
        payload = payload[4:]

    if ethertype == ETHERTYPE_ARP:
        arp = _decode_arp(payload)
        return ParsedPacket(
            index=index,
            timestamp=timestamp,
            wire_len=wire_len,
            src_mac=src_mac,
            dst_mac=dst_mac,
            ethertype=ethertype,
            src_ip=arp.sender_ip if arp else None,
            dst_ip=arp.target_ip if arp else None,
            arp=arp,
        )

    if ethertype == ETHERTYPE_IPV4:
        return _decode_ipv4(
            index=index,
            timestamp=timestamp,
            wire_len=wire_len,
            src_mac=src_mac,
            dst_mac=dst_mac,
            ethertype=ethertype,
            payload=payload,
        )

    return ParsedPacket(
        index=index,
        timestamp=timestamp,
        wire_len=wire_len,
        src_mac=src_mac,
        dst_mac=dst_mac,
        ethertype=ethertype,
    )


def _decode_arp(payload: bytes) -> ArpPacket | None:
    if len(payload) < 28:
        return None
    htype, ptype, hlen, plen, opcode = struct.unpack("!HHBBH", payload[:8])
    if htype != 1 or ptype != ETHERTYPE_IPV4 or hlen != 6 or plen != 4:
        return None
    sender_mac = _format_mac(payload[8:14])
    sender_ip = socket.inet_ntoa(payload[14:18])
    target_mac = _format_mac(payload[18:24])
    target_ip = socket.inet_ntoa(payload[24:28])
    return ArpPacket(
        opcode=opcode,
        sender_mac=sender_mac,
        sender_ip=sender_ip,
        target_mac=target_mac,
        target_ip=target_ip,
    )


def _decode_ipv4(
    index: int,
    timestamp: float,
    wire_len: int,
    src_mac: str,
    dst_mac: str,
    ethertype: int,
    payload: bytes,
) -> ParsedPacket | None:
    if len(payload) < 20:
        return None
    ver_ihl = payload[0]
    version = ver_ihl >> 4
    ihl = (ver_ihl & 0x0F) * 4
    if version != 4 or ihl < 20 or len(payload) < ihl:
        return None

    total_len, _ident, flags_frag, _ttl, proto = struct.unpack("!HHHBB", payload[2:10])
    src_ip = socket.inet_ntoa(payload[12:16])
    dst_ip = socket.inet_ntoa(payload[16:20])

    effective_end = min(len(payload), total_len) if total_len >= ihl else len(payload)
    l4 = payload[ihl:effective_end]
    frag_offset = flags_frag & 0x1FFF

    transport: TransportSegment | None = None
    if frag_offset == 0:
        if proto == IPPROTO_TCP and len(l4) >= 20:
            src_port, dst_port, _seq, _ack, offset_Byte, flags = struct.unpack(
                "!HHIIBB", l4[:14]
            )
            data_offset = (offset_Byte >> 4) * 4
            if 20 <= data_offset <= len(l4):
                transport = TransportSegment(
                    protocol="TCP",
                    src_port=src_port,
                    dst_port=dst_port,
                    tcp_flags=flags,
                    payload_len=len(l4) - data_offset,
                )
        elif proto == IPPROTO_UDP and len(l4) >= 8:
            src_port, dst_port, udp_len, _csum = struct.unpack("!HHHH", l4[:8])
            app_len = max(0, min(len(l4), udp_len) - 8) if udp_len >= 8 else len(l4) - 8
            transport = TransportSegment(
                protocol="UDP",
                src_port=src_port,
                dst_port=dst_port,
                payload_len=app_len,
            )

    return ParsedPacket(
        index=index,
        timestamp=timestamp,
        wire_len=wire_len,
        src_mac=src_mac,
        dst_mac=dst_mac,
        ethertype=ethertype,
        src_ip=src_ip,
        dst_ip=dst_ip,
        transport=transport,
    )
