#!/usr/bin/env python3
"""Generate a small, deterministic, entirely synthetic Ethernet PCAP demo."""

import argparse
import ipaddress
import struct
import sys
from pathlib import Path


ALLOWLIST = "# Documentation ranges only\n192.0.2.0/24\n2001:db8:1::/48\n"


def example_pcap():
    """Return three synthetic Ethernet records in classic little-endian PCAP."""
    # Locally administered synthetic MACs, not copied from a real capture.
    ethernet = bytes.fromhex("020000000002020000000001")

    # IPv4 header only (protocol 59: no next header). Compute its checksum.
    ipv4 = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20, 0, 0, 64, 59, 0,
        ipaddress.IPv4Address("192.0.2.1").packed,
        ipaddress.IPv4Address("203.0.113.9").packed,
    )
    total = sum(struct.unpack("!10H", ipv4))
    total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    ipv4 = ipv4[:10] + struct.pack("!H", ~total & 0xFFFF) + ipv4[12:]

    # IPv6 base header, no payload, two standard stacked VLAN tags.
    ipv6 = struct.pack("!IHBB", 0x60000000, 0, 59, 64)
    ipv6 += ipaddress.IPv6Address("2001:db8:1::1").packed
    ipv6 += ipaddress.IPv6Address("2001:db8:2::1").packed
    frames = (
        ethernet + b"\x08\x00" + ipv4,
        ethernet + struct.pack("!HHHHH", 0x88A8, 100, 0x8100, 200, 0x86DD) + ipv6,
        b"\x00" * 10,  # Deliberately incomplete Ethernet header: skipped.
    )

    data = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for index, frame in enumerate(frames):
        data += struct.pack("<IIII", index, 0, len(frame), len(frame)) + frame
    return data


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output_dir", type=Path, help="new directory (must not already exist)")
    args = parser.parse_args(argv)
    try:
        # Refuse to overwrite any existing folder, capture, or allowlist.
        args.output_dir.mkdir()
        (args.output_dir / "sample.pcap").write_bytes(example_pcap())
        (args.output_dir / "allowlist.txt").write_text(ALLOWLIST, encoding="utf-8")
    except OSError as exc:
        print(f"Could not create demo: {exc}", file=sys.stderr)
        return 1
    print(f"Created synthetic PCAP and allowlist in {args.output_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
