# pcap-beacon-hunter

[![CI](https://github.com/SonataOfSin/pcap-beacon-hunter/actions/workflows/ci.yml/badge.svg)](https://github.com/SonataOfSin/pcap-beacon-hunter/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.10%2B%20stdlib-393332?style=flat-square&logo=python)
![License: MIT](https://img.shields.io/badge/License-MIT-454145?style=flat-square)

Offline binary `.pcap` reader and traffic anomaly detector written in Python using only the standard library. I built this to understand wire-level packet headers without relying on `scapy` or `libpcap` bindings, and to test statistical heuristics for low-and-slow command-and-control (C2) callbacks.

```mermaid
flowchart LR
  P["Binary .pcap (usec / nsec)"] --> D["Ethernet II / 802.1Q Decoder"]
  D --> A["ARP MAC-to-IP Table"]
  D --> T["IPv4 TCP / UDP Flows"]
  A --> R1["ARP Spoofing Alert"]
  T --> R2["Sliding-Window SYN & Xmas Scan"]
  T --> R3["Inter-Arrival CV Beacon Detector"]
```

## Sample output (`python -m pcap_hunter --demo`)

```text
Capture: synthetic-lab.pcap (demo)
Packets: 46 (2835 bytes) over 241.20s
Protocols: ARP=4, TCP=36, UDP=6

Alerts (4):
  [1] [HIGH] port_scan: 10.0.10.77 -> 10.0.10.50
      TCP SYN sweep hit 12 distinct ports within 10.0s
  [2] [HIGH] stealth_tcp_flags: 10.0.10.77 -> 10.0.10.50
      Observed 3 TCP_XMAS probe(s) across 3 port(s)
  [3] [HIGH] arp_spoofing: de:ad:be:ef:00:99 -> 10.0.10.1
      IPv4 10.0.10.1 claimed by 2 distinct MAC addresses
  [4] [HIGH] c2_beaconing: 10.0.10.25 -> 198.51.100.44:8443
      Periodic callback every 29.80s (jitter CV=0.037, 9 callbacks via TCP-DATA)
```

## Quick start

Requires Python 3.10 or newer. No external packages or root privileges needed.

```sh
# Run all detectors against an ephemeral synthetic lab capture
python -m pcap_hunter --demo

# Save the mixed lab capture to disk and output JSON alerts
python -m pcap_hunter --generate-sample samples/lab_capture.pcap --format json

# Analyze any Ethernet libpcap file (e.g. from tcpdump -w capture.pcap)
python -m pcap_hunter path/to/capture.pcap
```

Run the test suite:

```sh
python -m unittest discover -s tests -v
```

## Detection rules

1. **TCP SYN port sweeps (`port_scan`)**: Maintains a per-pair `(src_ip, dst_ip)` sliding time window (`--scan-window`, default `10.0s`) of half-open `SYN` probes (`SYN=1, ACK=0`). Alerts once distinct destination ports cross `--scan-ports` (default `12`).
2. **Malformed / stealth flag probes (`stealth_tcp_flags`)**: Flags `NULL` (`0x00`), `FIN`-only (`0x01`), and `Xmas` (`FIN|PSH|URG` without `ACK`) segments often used to probe stateless firewall rules.
3. **ARP cache poisoning (`arp_spoofing`)**: Tracks IPv4-to-MAC bindings across ARP frames and alerts when multiple hardware addresses claim the same IPv4 address, counting gratuitous ARP broadcasts attached to the conflict.
4. **Jittered C2 beaconing (`c2_beaconing`)**: Groups recurring outbound flows `(src_ip, dst_ip, dst_port)` and computes inter-arrival deltas $\Delta t_i = t_i - t_{i-1}$. Real implants add random sleep jitter, so fixed-interval matching misses them. Instead, the detector checks both the timing coefficient of variation ($\text{CV}_t = \sigma_t / \mu_t \le 0.18$) and payload size consistency ($\text{CV}_s \le 0.25$) across at least six callbacks.

## Wire format scope and limits

- Reads classic `libpcap` capture files (little-endian and big-endian, microsecond and nanosecond timestamp magic headers) on Ethernet (`LINKTYPE_ETHERNET = 1`), including single `802.1Q` VLAN tags.
- Does not parse `pcapng` block headers, IPv6 extension chains, or reassemble fragmented IPv4 payloads.
- Long-lived polling services (NTP, telemetry agents, health checks) also produce low timing variance; treat `c2_beaconing` findings as triage leads to cross-check against process and DNS logs.
