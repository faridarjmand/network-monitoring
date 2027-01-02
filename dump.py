#!/usr/bin/env python3
"""Capture authorized traffic or inspect a classic Ethernet/Linux cooked PCAP offline."""
from __future__ import annotations

import argparse
from bisect import bisect_right
import configparser
import ipaddress
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from time import strftime

PCAP_MAGIC = {
    b'\xd4\xc3\xb2\xa1': '<', b'\xa1\xb2\xc3\xd4': '>',
    b'\x4d\x3c\xb2\xa1': '<', b'\xa1\xb2\x3c\x4d': '>',
}
MAX_PACKET = 16 * 1024 * 1024
LINK_ETHERNET, LINK_LINUX_SLL, LINK_LINUX_SLL2 = 1, 113, 276
SUPPORTED_LINKTYPES = (LINK_ETHERNET, LINK_LINUX_SLL, LINK_LINUX_SLL2)
VLAN_ETHERTYPES = frozenset((0x8100, 0x88A8))
MAX_VLAN_TAGS = 8


class CaptureError(ValueError):
    """Invalid or unsupported capture data."""


def _pcap_records(stream, limit=0):
    """Yield (link type, captured packet); limit=0 means read to EOF."""
    header = stream.read(24)
    if len(header) != 24 or header[:4] not in PCAP_MAGIC:
        raise CaptureError('Expected a classic PCAP global header (not PCAPNG).')
    endian = PCAP_MAGIC[header[:4]]
    major, minor, _, _, snaplen, linktype = struct.unpack(endian + 'HHiIII', header[4:])
    if (major, minor) != (2, 4):
        raise CaptureError(f'Unsupported PCAP version: {major}.{minor}')
    linktype &= 0xFFFF
    if linktype not in SUPPORTED_LINKTYPES:
        raise CaptureError(f'Unsupported PCAP link type: {linktype}; expected Ethernet, Linux SLL or SLL2.')
    if not 0 < snaplen <= MAX_PACKET:
        raise CaptureError('Invalid or excessively large capture snapshot length.')
    count = 0
    while not limit or count < limit:
        record = stream.read(16)
        if not record:
            return
        if len(record) != 16:
            raise CaptureError('Truncated PCAP record header.')
        _, _, captured, original = struct.unpack(endian + 'IIII', record)
        if captured > snaplen or captured > original or captured > MAX_PACKET:
            raise CaptureError('Invalid PCAP record length.')
        packet = stream.read(captured)
        if len(packet) != captured:
            raise CaptureError('Truncated PCAP packet.')
        count += 1
        yield linktype, packet


def pcap_packets(stream, limit=0):
    """Yield captured packet bytes for supported classic PCAP link types."""
    for _, packet in _pcap_records(stream, limit):
        yield packet


def _link_payload(frame, linktype):
    """Return EtherType, IP header offset and tag count, or None if malformed."""
    if linktype == LINK_ETHERNET:
        offset, protocol_offset = 14, 12
    elif linktype == LINK_LINUX_SLL:
        offset, protocol_offset = 16, 14
    elif linktype == LINK_LINUX_SLL2:
        offset, protocol_offset = 20, 0
    else:
        return None
    if len(frame) < offset:
        return None
    ether_type = int.from_bytes(frame[protocol_offset:protocol_offset + 2], 'big')
    tags = 0
    while ether_type in VLAN_ETHERTYPES:
        # A VLAN header carries a 2-byte TCI followed by the next EtherType.
        if len(frame) < offset + 4 or tags == MAX_VLAN_TAGS:
            return None
        ether_type = int.from_bytes(frame[offset + 2:offset + 4], 'big')
        offset += 4
        tags += 1
    return ether_type, offset, tags


def _decode_endpoints(frame, linktype=LINK_ETHERNET):
    """Return address objects and tag count from a valid IPv4/IPv6 base header."""
    payload = _link_payload(frame, linktype)
    if payload is None:
        return (), 0
    ether_type, offset, tags = payload
    if ether_type == 0x0800:
        if len(frame) < offset + 20:
            return (), tags
        ip = frame[offset:offset + 20]
        ihl = (ip[0] & 15) * 4
        total_length = int.from_bytes(ip[2:4], 'big')
        if ip[0] >> 4 != 4 or ihl < 20 or total_length < ihl or len(frame) < offset + ihl:
            return (), tags
        return (ipaddress.IPv4Address(ip[12:16]), ipaddress.IPv4Address(ip[16:20])), tags
    if ether_type == 0x86DD:
        if len(frame) < offset + 40 or frame[offset] >> 4 != 6:
            return (), tags
        # The fixed IPv6 header contains both endpoints even when extension
        # headers or payload bytes are absent because of the capture snaplen.
        return (ipaddress.IPv6Address(frame[offset + 8:offset + 24]),
                ipaddress.IPv6Address(frame[offset + 24:offset + 40])), tags
    return (), tags


def ip_endpoints(frame):
    """Return source/destination IP strings from an Ethernet (optionally VLAN) frame."""
    return tuple(map(str, _decode_endpoints(frame)[0]))


def ipv4_endpoints(frame):
    """Compatibility helper returning IPv4 source/destination strings only."""
    endpoints, _ = _decode_endpoints(frame)
    return tuple(map(str, endpoints)) if endpoints and endpoints[0].version == 4 else ()


def read_allowlist(path):
    """Parse IPv4/IPv6 hosts and CIDRs; comments and whitespace are allowed."""
    networks = {4: set(), 6: set()}
    for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
        value = line.split('#', 1)[0].strip()
        if not value:
            continue
        try:
            # Scoped IPv6 literals are interface-dependent, unlike packet addresses.
            if '%' in value:
                raise ValueError('Scoped addresses are unsupported.')
            network = ipaddress.ip_network(value, strict=True)
            networks[network.version].add(network)
        except ValueError as exc:
            raise ValueError(
                f'{path}:{number}: expected a valid IPv4/IPv6 address or aligned CIDR network'
            ) from exc
    # collapse_addresses rejects mixed address families.
    return tuple(network for version in (4, 6)
                 for network in ipaddress.collapse_addresses(networks[version]))


class AllowlistIndex:
    """Index merged numeric intervals per family for logarithmic membership."""

    def __init__(self, allowlist):
        ranges = {4: [], 6: []}
        for entry in allowlist:
            network = ipaddress.ip_network(entry, strict=True)
            ranges[network.version].append(
                (int(network.network_address), int(network.broadcast_address)))
        self._ranges = {}
        for version, intervals in ranges.items():
            merged = []
            for start, end in sorted(intervals):
                if merged and start <= merged[-1][1] + 1:
                    merged[-1] = (merged[-1][0], max(merged[-1][1], end))
                else:
                    merged.append((start, end))
            self._ranges[version] = (
                tuple(start for start, _ in merged),
                tuple(end for _, end in merged))

    def __contains__(self, address):
        starts, ends = self._ranges[address.version]
        value = int(address)
        index = bisect_right(starts, value) - 1
        return index >= 0 and value <= ends[index]


def analyze_run(path, allowlist, limit=0):
    """Return exact counts for processed records and unique IPv4/IPv6 endpoints."""
    if limit < 0:
        raise ValueError('Packet limit cannot be negative.')
    # Keep one classification per address. Repeated packets never increment
    # unique endpoint counts; an address appearing in both directions is one.
    seen = set()
    unlisted = set()
    packets = ipv4_packets = ipv6_packets = vlan_tagged_packets = observations = 0
    index = AllowlistIndex(allowlist)
    with path.open('rb') as stream:
        for linktype, frame in _pcap_records(stream, limit):
            packets += 1
            endpoints, tags = _decode_endpoints(frame, linktype)
            if not endpoints:
                continue
            if endpoints[0].version == 4:
                ipv4_packets += 1
            else:
                ipv6_packets += 1
            if tags:
                vlan_tagged_packets += 1
            observations += len(endpoints)
            for address in endpoints:
                if address not in seen:
                    seen.add(address)
                    if address not in index:
                        unlisted.add(address)
    addresses = [str(address) for address in sorted(unlisted, key=lambda a: (a.version, int(a)))]
    return {
        'schema_version': 2,
        'packets_processed': packets,
        'ipv4_packets': ipv4_packets,
        'ipv6_packets': ipv6_packets,
        'vlan_tagged_packets': vlan_tagged_packets,
        'skipped_packets': packets - ipv4_packets - ipv6_packets,
        'endpoint_observations': observations,
        'unique_endpoints': len(seen),
        'unique_allowlisted_endpoints': len(seen) - len(unlisted),
        'unique_unlisted_endpoints': len(unlisted),
        'unlisted_endpoints': addresses,
    }


def analyze(path, allowlist, limit=0):
    """Compatibility wrapper returning only sorted unlisted addresses."""
    return analyze_run(path, allowlist, limit)['unlisted_endpoints']


def write_report(path, addresses, *, report_format='text'):
    """Atomically replace a per-run text list or structured JSON report."""
    if report_format not in ('text', 'json'):
        raise ValueError('Report format must be text or json.')
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix='.network-report-', dir=path.parent, text=True)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as output:
            if report_format == 'json':
                json.dump(addresses, output, indent=2)
                output.write('\n')
            else:
                output.writelines(f'{address}\n' for address in addresses)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def capture(interface, output, limit, snaplen, promiscuous):
    """Explicit live capture using local tcpdump; never invokes a firewall command."""
    tcpdump = shutil.which('tcpdump')
    if tcpdump is None:
        raise ValueError('Live capture requires tcpdump in PATH.')
    if not interface or interface.startswith('-'):
        raise ValueError('Choose a valid interface using -i.')
    if not 1 <= limit or not 1 <= snaplen <= 65535:
        raise ValueError('Live capture requires a positive limit and snaplen 1–65535.')
    args = [tcpdump, '-i', interface, '-s', str(snaplen), '-c', str(limit), '-w', '-']
    if not promiscuous:
        args.append('-p')
    # Exclusive creation and restrictive permissions protect captured traffic.
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        subprocess.run(args, stdout=stream, check=True)


def load_config(path):
    config = configparser.ConfigParser(interpolation=None)
    with path.open(encoding='utf-8') as stream:
        config.read_file(stream)
    if 'Variable' not in config:
        raise ValueError('Missing [Variable] section in configuration.')
    return config['Variable']


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--capture', action='store_true', help='Explicitly capture authorized local traffic.')
    modes.add_argument('-r', '--read', type=Path, help='Analyze an existing Ethernet or Linux cooked PCAP (default mode).')
    parser.add_argument('-i', '--interface', help='Interface for --capture.')
    parser.add_argument('-w', '--write', type=Path, help='New PCAP output for --capture.')
    parser.add_argument('--config', type=Path, default=Path('dump.cfg'))
    parser.add_argument('--allowlist', type=Path)
    parser.add_argument('--report', type=Path)
    parser.add_argument('--format', dest='report_format', choices=('text', 'json'),
                        default='text', help='Offline report format (default: text).')
    parser.add_argument('--limit', type=int, help='Maximum packets; 0 means all packets in offline mode.')
    parser.add_argument('--fail-on-unlisted', action='store_true',
                        help='Write the offline report, then exit 3 if unlisted endpoints were found.')
    args = parser.parse_args(argv)
    try:
        cfg = load_config(args.config)
        limit = args.limit if args.limit is not None else cfg.getint('packet_limit', fallback=10000)
        if limit < 0:
            raise ValueError('Packet limit cannot be negative.')
        if args.capture:
            if args.report_format != 'text' or args.report or args.allowlist or args.fail_on_unlisted:
                raise ValueError('Report format, allowlist, report and fail-on-unlisted options are for offline analysis.')
            interface = args.interface or cfg.get('dev', '')
            dest = args.write or Path(strftime('%Y-%m-%d-%H%M%S.pcap'))
            capture(interface, dest, limit, cfg.getint('max_bytes', fallback=1024),
                    cfg.getboolean('promiscuous', fallback=False))
            print(f'Capture saved to {dest}')
            return 0
        if args.interface or args.write:
            raise ValueError('Use --capture to enable live capture.')
        configured_input = cfg.get('input_file', 'None')
        source = args.read or (Path(configured_input) if configured_input.lower() != 'none' else None)
        if source is None:
            raise ValueError('Supply -r <capture.pcap> or explicitly select --capture.')
        allowlist_path = args.allowlist or Path(cfg.get('white_file', 'white_list.txt'))
        default_report = Path(cfg.get('black_file', 'unlisted-report.txt'))
        if args.report_format == 'json':
            default_report = default_report.with_suffix('.json')
        report = args.report or default_report
        if report.resolve() in (source.resolve(), allowlist_path.resolve(), args.config.resolve()):
            raise ValueError('Report must not overwrite an input, allowlist or configuration file.')
        result = analyze_run(source, read_allowlist(allowlist_path), limit)
        contents = result if args.report_format == 'json' else result['unlisted_endpoints']
        write_report(report, contents, report_format=args.report_format)
        print(f"{result['packets_processed']} packet(s) processed; "
              f"{result['unique_unlisted_endpoints']} unique unlisted IP endpoint(s); "
              f"report: {report}")
        if args.fail_on_unlisted and result['unique_unlisted_endpoints']:
            return 3
        return 0
    except (OSError, ValueError, configparser.Error, subprocess.CalledProcessError) as exc:
        print(f'Error: {exc}', file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print('Interrupted.', file=sys.stderr)
        return 130


if __name__ == '__main__':
    sys.exit(main())
