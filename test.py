"""Synthetic offline tests. No real network traffic or capture privileges needed."""
import io
import ipaddress
import json
import struct
import tempfile
import unittest
from pathlib import Path
from dump import CaptureError, analyze, analyze_run, ipv4_endpoints, main, pcap_packets, read_allowlist, write_report


def ethernet_ipv4(src, dst):
    ip = b'\x45\x00\x00\x14' + b'\x00' * 8 + ipaddress.IPv4Address(src).packed + ipaddress.IPv4Address(dst).packed
    return b'\x00' * 12 + b'\x08\x00' + ip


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

    def test_invalid_cidr_has_line_number(self):
        for bad in ('192.0.2.1/24', '192.0.2.0/33', '2001:db8::/32',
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
            'schema_version': 1,
            'packets_processed': 5,
            'ipv4_packets': 4,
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

    def test_no_default_live_capture(self):
        config=self.root/'dump.cfg'; config.write_text('[Variable]\npacket_limit=100\n')
        self.assertEqual(main(['--config',str(config)]),1)

if __name__=='__main__': unittest.main()
