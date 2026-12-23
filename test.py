"""Synthetic offline tests. No real network traffic or capture privileges needed."""
import io
import ipaddress
import struct
import tempfile
import unittest
from pathlib import Path
from dump import CaptureError, analyze, ipv4_endpoints, main, pcap_packets, read_allowlist, write_report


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

    def test_no_default_live_capture(self):
        config=self.root/'dump.cfg'; config.write_text('[Variable]\npacket_limit=100\n')
        self.assertEqual(main(['--config',str(config)]),1)

if __name__=='__main__': unittest.main()
