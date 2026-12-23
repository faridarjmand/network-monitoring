#!/usr/bin/env python3
"""Capture authorized Ethernet traffic or inspect a classic PCAP offline."""
from __future__ import annotations

import argparse
import configparser
import ipaddress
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


class CaptureError(ValueError):
    """Invalid or unsupported capture data."""


def pcap_packets(stream, limit=0):
    """Yield Ethernet frames one at a time; limit=0 means read to EOF."""
    header = stream.read(24)
    if len(header) != 24 or header[:4] not in PCAP_MAGIC:
        raise CaptureError('Expected a classic PCAP global header (not PCAPNG).')
    endian = PCAP_MAGIC[header[:4]]
    major, minor, _, _, snaplen, linktype = struct.unpack(endian + 'HHiIII', header[4:])
    if (major, minor) != (2, 4):
        raise CaptureError(f'Unsupported PCAP version: {major}.{minor}')
    if linktype & 0xFFFF != 1:
        raise CaptureError('Only Ethernet (DLT_EN10MB) captures are supported.')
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
        yield packet


def ipv4_endpoints(frame):
    """Return source/destination IPv4 strings from an Ethernet frame, if present."""
    if len(frame) < 34 or frame[12:14] != b'\x08\x00':
        return ()
    ip = frame[14:34]
    ihl = (ip[0] & 15) * 4
    if ip[0] >> 4 != 4 or ihl < 20 or len(frame) - 14 < ihl:
        return ()
    return (str(ipaddress.IPv4Address(ip[12:16])), str(ipaddress.IPv4Address(ip[16:20])))


def read_allowlist(path):
    """Parse one IPv4 address per line; comments and whitespace are allowed."""
    addresses = set()
    for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
        value = line.split('#', 1)[0].strip()
        if not value:
            continue
        try:
            addresses.add(str(ipaddress.IPv4Address(value)))
        except ipaddress.AddressValueError as exc:
            raise ValueError(f'{path}:{number}: expected a valid IPv4 address') from exc
    return addresses


def analyze(path, allowlist, limit=0):
    """Stream a capture; retain only a set of unique unlisted IPv4 endpoints."""
    unlisted = set()
    with path.open('rb') as stream:
        for frame in pcap_packets(stream, limit):
            for endpoint in ipv4_endpoints(frame):
                if endpoint not in allowlist:
                    unlisted.add(endpoint)
    return sorted(unlisted, key=ipaddress.IPv4Address)


def write_report(path, addresses):
    """Atomically replace a per-run report, rather than appending stale results."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix='.network-report-', dir=path.parent, text=True)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as output:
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
    modes.add_argument('-r', '--read', type=Path, help='Analyze an existing Ethernet PCAP (default mode).')
    parser.add_argument('-i', '--interface', help='Interface for --capture.')
    parser.add_argument('-w', '--write', type=Path, help='New PCAP output for --capture.')
    parser.add_argument('--config', type=Path, default=Path('dump.cfg'))
    parser.add_argument('--allowlist', type=Path)
    parser.add_argument('--report', type=Path)
    parser.add_argument('--limit', type=int, help='Maximum packets; 0 means all packets in offline mode.')
    args = parser.parse_args(argv)
    try:
        cfg = load_config(args.config)
        limit = args.limit if args.limit is not None else cfg.getint('packet_limit', fallback=10000)
        if limit < 0:
            raise ValueError('Packet limit cannot be negative.')
        if args.capture:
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
        report = args.report or Path(cfg.get('black_file', 'unlisted-report.txt'))
        if report.resolve() in (source.resolve(), allowlist_path.resolve(), args.config.resolve()):
            raise ValueError('Report must not overwrite an input, allowlist or configuration file.')
        unlisted = analyze(source, read_allowlist(allowlist_path), limit)
        write_report(report, unlisted)
        print(f'{len(unlisted)} unique unlisted IPv4 endpoint(s); report: {report}')
        return 0
    except (OSError, ValueError, configparser.Error, subprocess.CalledProcessError) as exc:
        print(f'Error: {exc}', file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print('Interrupted.', file=sys.stderr)
        return 130


if __name__ == '__main__':
    sys.exit(main())
