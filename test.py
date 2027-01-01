"""Synthetic offline tests. No real network traffic or capture privileges needed."""
import io
import ipaddress
import json
import struct
import tempfile
import unittest
from pathlib import Path
from dump import AllowlistIndex, CaptureError, analyze, analyze_run, ip_endpoints, ipv4_endpoints, main, pcap_packets, read_allowlist, write_report


def ethernet_ipv4(src, dst):
    ip = b'\x45\x00\x00\x14' + b'\x00' * 8 + ipaddress.IPv4Address(src).packed + ipaddress.IPv4Address(dst).packed
    return b'\x00' * 12 + b'\x08\x00' + ip


def ethernet_ipv6(src, dst, payload=b'', next_header=59):
    ip = struct.pack('!IHBB', 0x60000000, len(payload), next_header, 64)
    ip += ipaddress.IPv6Address(src).packed + ipaddress.IPv6Address(dst).packed
    return b'\x00' * 12 + b'\x86\xdd' + ip + payload


def tagged(frame, *types):
    """Wrap synthetic Ethernet frames in single or stacked VLAN tags."""
    tags = b''.join(struct.pack('!HH', ether_type, 100 + i)
                    for i, ether_type in enumerate(types))
    return frame[:12] + tags + frame[12:]


def cooked(frame, linktype):
    """Convert a synthetic Ethernet frame to a Linux cooked header."""
    protocol = int.from_bytes(frame[12:14], 'big')
    if linktype == 113:
        header = struct.pack('!HHH8sH', 0, 1, 6, b'\x00' * 8, protocol)
    elif linktype == 276:
        header = struct.pack('!HHIHBB8s', protocol, 0, 2, 1, 0, 6, b'\x00' * 8)
    else:
        raise ValueError('Unsupported synthetic cooked header')
    return header + frame[14:]


def sample_pcap(frames, endian='<', linktype=1):
    data = struct.pack(endian + 'IHHIIII', 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
    for frame in frames:
        data += struct.pack(endian + 'IIII', 0, 0, len(frame), len(frame)) + frame
    return data


class NetworkTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.pcap = self.root / 'sample.pcap'
        self.allow = self.root / 'allow.txt'
        self.report = self.root / 'report.txt'
        self.src, self.dst = '192.0.2.1', '198.51.100.2'
        self.frame = ethernet_ipv4(self.src, self.dst)
        self.pcap.write_bytes(sample_pcap([self.frame, self.frame, b'\x00'*60]))
        self.allow.write_text(self.src + '\n# comment\n')

    def tearDown(self): self.tmp.cleanup()

    def test_extract(self):
        self.assertEqual(ipv4_endpoints(self.frame),(self.src,self.dst))
        self.assertEqual(ipv4_endpoints(b'\x00'*60),())
        self.assertEqual(ipv4_endpoints(b'\x00'*10),())

    def test_deduplicate_and_allowlist(self):
        self.assertEqual(analyze(self.pcap,read_allowlist(self.allow)),[self.dst])

    def test_endianness_and_limit(self):
        self.assertEqual(list(pcap_packets(io.BytesIO(sample_pcap([self.frame]*3,'>')),2)),[self.frame]*2)

    def test_truncated_records(self):
        with self.assertRaises(CaptureError): list(pcap_packets(io.BytesIO(sample_pcap([self.frame])[:-1])))

    def test_non_ethernet(self):
        with self.assertRaises(CaptureError): list(pcap_packets(io.BytesIO(sample_pcap([],linktype=101))))

    def test_linux_cooked_mixed_frames_and_vlan_match_ethernet(self):
        v6 = ethernet_ipv6('2001:db8::1', '2001:db8::2')
        arp = b'\x00' * 12 + b'\x08\x06' + b'\x00' * 40
        frames = [self.frame, tagged(v6, 0x88A8, 0x8100),
                  tagged(self.frame, 0x8100), arp]
        self.allow.write_text('192.0.2.0/24\n2001:db8::1\n')
        allowlist = read_allowlist(self.allow)
        self.pcap.write_bytes(sample_pcap(frames))
        expected = analyze_run(self.pcap, allowlist)
        self.assertEqual(expected['vlan_tagged_packets'], 2)
        self.assertEqual(expected['unlisted_endpoints'], [self.dst, '2001:db8::2'])
        for linktype in (113, 276):
            for endian in ('<', '>'):
                with self.subTest(linktype=linktype, endian=endian):
                    packets = [cooked(frame, linktype) for frame in frames]
                    self.pcap.write_bytes(sample_pcap(packets, endian, linktype))
                    self.assertEqual(analyze_run(self.pcap, allowlist), expected)
                    self.assertEqual(list(pcap_packets(io.BytesIO(self.pcap.read_bytes()), 2)), packets[:2])
                    self.assertEqual(analyze_run(self.pcap, allowlist, 2)['packets_processed'], 2)

    def test_linux_cooked_truncated_headers_and_vlan_skipped(self):
        for linktype, header_length in ((113, 16), (276, 20)):
            with self.subTest(linktype=linktype):
                packet = cooked(self.frame, linktype)
                vlan = cooked(tagged(self.frame, 0x8100), linktype)
                bad = [b'', packet[:header_length - 1], packet[:-1], vlan[:header_length + 3]]
                self.pcap.write_bytes(sample_pcap(bad + [packet], linktype=linktype))
                result = analyze_run(self.pcap, ())
                self.assertEqual(result['skipped_packets'], len(bad))
                self.assertEqual(result['ipv4_packets'], 1)
                self.assertEqual(result['vlan_tagged_packets'], 0)
                self.assertEqual(result['unlisted_endpoints'], [self.src, self.dst])

    def test_linux_cooked_cli_json_and_unsupported_linktype_preserves_report(self):
        config = self.root / 'dump.cfg'
        config.write_text('[Variable]\npacket_limit=0\n')
        args = ['--config', str(config), '-r', str(self.pcap), '--allowlist', str(self.allow),
                '--report', str(self.report), '--format', 'json']
        for linktype in (113, 276):
            with self.subTest(linktype=linktype):
                self.pcap.write_bytes(sample_pcap([cooked(self.frame, linktype)], linktype=linktype))
                self.assertEqual(main(args), 0)
                self.assertEqual(json.loads(self.report.read_text())['unlisted_endpoints'], [self.dst])
        previous = self.report.read_bytes()
        self.pcap.write_bytes(sample_pcap([], linktype=101))
        self.assertEqual(main(args), 1)
        self.assertEqual(self.report.read_bytes(), previous)

    def test_invalid_allowlist(self):
        self.allow.write_text('192.0.2.1\nnot-an-ip\n')
        with self.assertRaises(ValueError): read_allowlist(self.allow)

    def test_atomic_report_replaces_old_data(self):
        self.report.write_text('old\n')
        write_report(self.report,[self.dst])
        self.assertEqual(self.report.read_text(),self.dst+'\n')
        write_report(self.report,[])
        self.assertEqual(self.report.read_text(),'')

    def test_cli_offline(self):
        config=self.root/'dump.cfg'; config.write_text('[Variable]\npacket_limit=0\n')
        self.assertEqual(main(['--config',str(config),'-r',str(self.pcap),'--allowlist',str(self.allow),'--report',str(self.report)]),0)
        self.assertEqual(self.report.read_text(),self.dst+'\n')

    def test_cidr_membership_includes_boundaries(self):
        self.allow.write_text('192.0.2.0/24 # range\n198.51.100.2\n192.0.2.1/32\n')
        self.pcap.write_bytes(sample_pcap([
            ethernet_ipv4('192.0.2.0', '192.0.2.255'),
            ethernet_ipv4('198.51.100.2', '198.51.100.3'),
        ]))
        result = analyze_run(self.pcap, read_allowlist(self.allow))
        self.assertEqual(result['unique_allowlisted_endpoints'], 3)
        self.assertEqual(result['unlisted_endpoints'], ['198.51.100.3'])

    def test_index_matches_naive_membership_for_mixed_overlapping_ranges(self):
        entries = ('2001:db8:2::/48', '192.0.2.128/25', '192.0.2.0/25',
                   '192.0.2.16/28', '198.51.100.1', '2001:db8::/48',
                   '2001:db8:1::/48', '255.255.255.255', '::')
        networks = tuple(map(ipaddress.ip_network, entries))
        index = AllowlistIndex(iter(entries))
        addresses = [ipaddress.IPv4Address(int(ipaddress.IPv4Address('192.0.1.254')) + i)
                     for i in range(260)]
        addresses.extend(map(ipaddress.ip_address, (
            '198.51.100.0', '198.51.100.1', '198.51.100.2', '255.255.255.255',
            '::', '::1', '::ffff:192.0.2.1', '2001:db8::',
            '2001:db8:1:ffff:ffff:ffff:ffff:ffff', '2001:db8:2::',
            '2001:db8:3::', 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')))
        for address in addresses:
            with self.subTest(address=address):
                self.assertEqual(address in index, any(address in n for n in networks))

    def test_index_empty_and_full_address_families(self):
        for entries in ((), ('0.0.0.0/0',), ('::/0',), ('0.0.0.0/0', '::/0')):
            index = AllowlistIndex(entries)
            for literal in ('0.0.0.0', '255.255.255.255', '::',
                            'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'):
                address = ipaddress.ip_address(literal)
                self.assertEqual(address in index,
                                 any(address in ipaddress.ip_network(n) for n in entries))

    def test_analyze_accepts_unsorted_overlapping_allowlist_iterator(self):
        self.pcap.write_bytes(sample_pcap([
            ethernet_ipv4('192.0.2.5', '192.0.3.1'),
            ethernet_ipv6('2001:db8::1', '2001:db9::1'),
        ]))
        self.assertEqual(analyze(self.pcap, iter((
            '2001:db8::/32', '192.0.2.0/26', '192.0.2.0/24',
        ))), ['192.0.3.1', '2001:db9::1'])

    def test_invalid_cidr_has_line_number(self):
        for bad in ('192.0.2.1/24', '192.0.2.0/33', '2001:db8::1/32', '2001:db8::/129', 'fe80::1%eth0',
                    'not-an-ip'):
            with self.subTest(bad=bad):
                self.allow.write_text('# example\n' + bad + '\n')
                with self.assertRaisesRegex(ValueError, r'allow.txt:2:'):
                    read_allowlist(self.allow)

    def test_run_counts_all_records_and_deduplicates_both_directions(self):
        self.pcap.write_bytes(sample_pcap([
            self.frame, self.frame, ethernet_ipv4(self.dst, self.src),
            ethernet_ipv4(self.src, self.src), b'\x00' * 60,
        ]))
        self.assertEqual(analyze_run(self.pcap, read_allowlist(self.allow)), {
            'schema_version': 2,
            'packets_processed': 5,
            'ipv4_packets': 4,
            'ipv6_packets': 0,
            'vlan_tagged_packets': 0,
            'skipped_packets': 1,
            'endpoint_observations': 8,
            'unique_endpoints': 2,
            'unique_allowlisted_endpoints': 1,
            'unique_unlisted_endpoints': 1,
            'unlisted_endpoints': [self.dst],
        })

    def test_empty_capture_and_empty_allowlist(self):
        self.pcap.write_bytes(sample_pcap([]))
        self.allow.write_text('')
        result = analyze_run(self.pcap, read_allowlist(self.allow))
        self.assertEqual(result['packets_processed'], 0)
        self.assertEqual(result['unique_endpoints'], 0)
        self.assertEqual(result['unlisted_endpoints'], [])
        self.pcap.write_bytes(sample_pcap([self.frame]))
        self.assertEqual(analyze_run(self.pcap, read_allowlist(self.allow))[
            'unlisted_endpoints'], [self.src, self.dst])

    def test_limit_counts_only_processed_records(self):
        result = analyze_run(self.pcap, read_allowlist(self.allow), limit=1)
        self.assertEqual(result['packets_processed'], 1)
        self.assertEqual(result['ipv4_packets'], 1)
        self.assertEqual(result['skipped_packets'], 0)
        self.assertEqual(result['endpoint_observations'], 2)
        with self.assertRaises(ValueError):
            analyze_run(self.pcap, read_allowlist(self.allow), limit=-1)

    def test_json_cli_and_replacement(self):
        config = self.root / 'dump.cfg'
        config.write_text('[Variable]\npacket_limit=0\n')
        args = ['--config', str(config), '-r', str(self.pcap),
                '--allowlist', str(self.allow), '--report', str(self.report),
                '--format', 'json']
        self.report.write_text('stale report')
        self.assertEqual(main(args), 0)
        result = json.loads(self.report.read_text())
        self.assertEqual(result['packets_processed'], 3)
        self.assertEqual(result['ipv4_packets'], 2)
        self.assertEqual(result['skipped_packets'], 1)
        self.assertEqual(result['unlisted_endpoints'], [self.dst])
        self.allow.write_text('0.0.0.0/0\n')
        self.assertEqual(main(args), 0)
        result = json.loads(self.report.read_text())
        self.assertEqual(result['unique_allowlisted_endpoints'], 2)
        self.assertEqual(result['unique_unlisted_endpoints'], 0)
        self.assertEqual(result['unlisted_endpoints'], [])

    def test_failed_analysis_preserves_existing_report(self):
        config = self.root / 'dump.cfg'
        config.write_text('[Variable]\npacket_limit=0\n')
        self.report.write_text('old report')
        self.pcap.write_bytes(sample_pcap([self.frame])[:-1])
        self.assertEqual(main(['--config', str(config), '-r', str(self.pcap),
                               '--allowlist', str(self.allow), '--report', str(self.report),
                               '--format', 'json']), 1)
        self.assertEqual(self.report.read_text(), 'old report')
        self.assertFalse(list(self.root.glob('.network-report-*')))

    def test_json_default_filename_and_input_protection(self):
        config = self.root / 'dump.cfg'
        config.write_text('[Variable]\npacket_limit=0\nblack_file=' +
                          str(self.report) + '\n')
        args = ['--config', str(config), '-r', str(self.pcap),
                '--allowlist', str(self.allow), '--format', 'json']
        self.assertEqual(main(args), 0)
        self.assertTrue(self.report.with_suffix('.json').is_file())
        self.assertFalse(self.report.exists())
        original = self.pcap.read_bytes()
        self.assertEqual(main(args + ['--report', str(self.pcap)]), 1)
        self.assertEqual(self.pcap.read_bytes(), original)

    def test_ipv6_and_vlan_extract(self):
        v6 = ethernet_ipv6('2001:db8::1', '2001:db8:1::2')
        self.assertEqual(ip_endpoints(v6), ('2001:db8::1', '2001:db8:1::2'))
        self.assertEqual(ipv4_endpoints(v6), ())
        self.assertEqual(ip_endpoints(tagged(v6, 0x8100)), ip_endpoints(v6))
        self.assertEqual(ip_endpoints(tagged(v6, 0x88A8, 0x8100)), ip_endpoints(v6))
        self.assertEqual(ip_endpoints(tagged(v6, *([0x8100] * 8))), ip_endpoints(v6))
        self.assertEqual(ipv4_endpoints(tagged(self.frame, 0x8100)), (self.src, self.dst))
        self.assertEqual(ipv4_endpoints(tagged(self.frame, 0x88A8, 0x8100)), (self.src, self.dst))

    def test_mixed_allowlist_family_collapse_and_boundaries(self):
        self.allow.write_text('192.0.2.0/25\n192.0.2.128/25\n'
                              '2001:db8::/65\n2001:db8:0:0:8000::/65\n'
                              '2001:DB8::1\n')
        networks = read_allowlist(self.allow)
        self.assertEqual(tuple(map(str, networks)), ('192.0.2.0/24', '2001:db8::/64'))
        self.pcap.write_bytes(sample_pcap([
            ethernet_ipv4('192.0.2.0', '192.0.2.255'),
            ethernet_ipv6('2001:db8::', '2001:db8::ffff:ffff:ffff:ffff'),
            ethernet_ipv6('2001:db8:0:1::1', '::ffff:192.0.2.1'),
            ethernet_ipv4('198.51.100.2', '198.51.100.10'),
        ]))
        result = analyze_run(self.pcap, networks)
        self.assertEqual(result['unique_allowlisted_endpoints'], 4)
        self.assertEqual(result['unlisted_endpoints'], [
            '198.51.100.2', '198.51.100.10', str(ipaddress.IPv6Address('::ffff:192.0.2.1')), '2001:db8:0:1::1'])

    def test_mixed_report_counters_deduplicate_across_tags(self):
        v6 = ethernet_ipv6('2001:db8::1', '2001:db8::2')
        arp = b'\x00' * 12 + b'\x08\x06' + b'\x00' * 40
        self.allow.write_text('192.0.2.0/24\n2001:db8::1\n')
        self.pcap.write_bytes(sample_pcap([
            self.frame, tagged(self.frame, 0x8100), v6,
            tagged(v6, 0x88A8, 0x8100),
            ethernet_ipv6('2001:db8::2', '2001:db8::1'),
            tagged(arp, 0x8100), b'\x00' * 10,
        ], endian='>'))
        self.assertEqual(analyze_run(self.pcap, read_allowlist(self.allow)), {
            'schema_version': 2, 'packets_processed': 7, 'ipv4_packets': 2,
            'ipv6_packets': 3, 'vlan_tagged_packets': 2, 'skipped_packets': 2,
            'endpoint_observations': 10, 'unique_endpoints': 4,
            'unique_allowlisted_endpoints': 2, 'unique_unlisted_endpoints': 2,
            'unlisted_endpoints': [self.dst, '2001:db8::2'],
        })
        limited = analyze_run(self.pcap, read_allowlist(self.allow), limit=3)
        self.assertEqual((limited['packets_processed'], limited['ipv4_packets'],
                          limited['ipv6_packets'], limited['vlan_tagged_packets']), (3, 2, 1, 1))

    def test_truncated_or_malformed_ip_and_vlan(self):
        v6 = ethernet_ipv6('2001:db8::1', '2001:db8::2')
        malformed = [
            v6[:-1], v6[:14] + b'\x40' + v6[15:],
            tagged(v6, 0x8100)[:16],
            tagged(v6, 0x88A8, 0x8100)[:20],
            tagged(self.frame, *([0x8100] * 9)),
            self.frame[:16] + b'\x00\x10' + self.frame[18:],
            self.frame[:14] + b'\x46' + self.frame[15:],
        ]
        for frame in malformed:
            with self.subTest(frame=frame):
                self.assertEqual(ip_endpoints(frame), ())
        self.pcap.write_bytes(sample_pcap(malformed))
        result = analyze_run(self.pcap, ())
        self.assertEqual(result['skipped_packets'], len(malformed))
        self.assertEqual(result['unique_endpoints'], 0)
        self.assertEqual(result['vlan_tagged_packets'], 0)

    def test_ipv6_fixed_header_usable_when_payload_truncated(self):
        # A capture may contain the full base header but omit extension/payload bytes.
        frame = ethernet_ipv6('2001:db8::a', '2001:db8::b', b'\x00' * 8, next_header=0)
        self.assertEqual(ip_endpoints(frame[:54]), ('2001:db8::a', '2001:db8::b'))

    def test_cli_mixed_text_json_and_v6_only_allowlist(self):
        self.pcap.write_bytes(sample_pcap([
            tagged(ethernet_ipv6('2001:db8::10', '2001:db8::2'), 0x8100),
            self.frame,
        ]))
        self.allow.write_text('::/0\n')
        config = self.root / 'dump.cfg'
        config.write_text('[Variable]\npacket_limit=0\n')
        args = ['--config', str(config), '-r', str(self.pcap),
                '--allowlist', str(self.allow), '--report', str(self.report)]
        self.assertEqual(main(args), 0)
        self.assertEqual(self.report.read_text(), self.src + '\n' + self.dst + '\n')
        self.allow.write_text('0.0.0.0/0\n')
        self.assertEqual(main(args + ['--format', 'json']), 0)
        result = json.loads(self.report.read_text())
        self.assertEqual(result['schema_version'], 2)
        self.assertEqual(result['unlisted_endpoints'], ['2001:db8::2', '2001:db8::10'])
        self.assertEqual(result['ipv6_packets'], 1)
        self.assertEqual(result['vlan_tagged_packets'], 1)
        self.assertEqual(result['skipped_packets'], 0)

    def test_no_default_live_capture(self):
        config=self.root/'dump.cfg'; config.write_text('[Variable]\npacket_limit=100\n')
        self.assertEqual(main(['--config',str(config)]),1)

if __name__=='__main__': unittest.main()
