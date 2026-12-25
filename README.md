<div align="center">

# 🌐 Network Monitoring

**Inspect network traffic. Identify unexpected network endpoints.**

A lightweight Python packet-capture and IPv4 endpoint analysis prototype using standard-library Python for offline PCAP inspection and optional tcpdump for authorized live capture.

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Traffic analysis](https://img.shields.io/badge/Network-PCAP-16834b)
![Status](https://img.shields.io/badge/status-modernized-16834b)

</div>

## Overview

Network Monitoring was built to collect network packets, extract source and destination IPv4 addresses from recorded traffic, and compare the observed endpoints against a configurable allowlist. It can help an administrator investigate unexpected connections in an authorized environment.

The original prototype has been modernized to Python 3 and now supports structured per-run reports and IPv4 CIDR allowlists. It remains a firewall-review aid rather than a production intrusion detection system. An IP address absent from the allowlist is a candidate for investigation, **not proof of malicious activity**.

## Why I built it

I originally developed this tool for a large-scale, high-traffic production environment with approximately 500 servers and millions of requests per second across the wider infrastructure.

The challenge was to make firewall administration evidence-driven: manually adding rules without understanding existing traffic could introduce mistakes or disrupt legitimate connectivity. Network Monitoring helped collect observed network endpoints, compare them against the approved allowlist, and surface previously unlisted IP addresses for review before firewall rules were updated.

The goal was to reduce manual guesswork and the operational risk of firewall changes. The tool reports observed IP addresses; decisions about firewall policies remain with the operator. Infrastructure scale describes the original environment, not a measured throughput benchmark for this prototype.

## How it works

```mermaid
flowchart LR
    A[Authorized network traffic] --> B[Packet capture]
    B --> C[PCAP file]
    D[Existing PCAP] --> C
    C --> E[Decode Ethernet and IPv4 headers]
    E --> F[Collect unique source and destination addresses]
    F --> G[Compare with allowlist]
    G --> H[Report unlisted endpoints]
```

The main script has two distinct modes:

- **Capture mode:** records packets from a configured interface into a PCAP file.
- **Offline analysis mode:** reads a recorded PCAP, decodes Ethernet/IPv4 headers, deduplicates source and destination addresses, and writes a fresh, deduplicated report of addresses absent from the allowlist.

## Repository structure

| File | Purpose |
| --- | --- |
| `dump.py` | Main capture and offline-analysis script |
| `dump.cfg` | Capture interface, paths, packet limits and timeout configuration |
| `white_list.txt` | Allowlisted IPv4 addresses or CIDR networks, one per line |
| `black_list.txt` | Legacy report file retained for historical context |
| `unlisted-report.txt` | Default generated text report (ignored by Git) |
| `unlisted-report.json` | Default generated JSON report (ignored by Git) |
| `test.py` | Automated tests using synthetic offline PCAPs |

## Quick start

Requires **Python 3.10+**. Offline analysis has no third-party dependencies and does not require network privileges.

```bash
git clone https://github.com/faridarjmand/network-monitoring.git
cd network-monitoring
python3 dump.py --help
```

To analyze an existing authorized Ethernet PCAP (replace the filename with your own trusted capture):

```bash
python3 dump.py -r sample.pcap --allowlist white_list.txt --report unlisted-report.txt --limit 0
```

The report contains one unique unlisted IPv4 address per line, sorted by address. It replaces the previous report atomically only after successful analysis. Set `--limit 0` to process the entire offline file. No traffic is collected unless you deliberately select `--capture`.

### CIDR allowlists

Allowlist entries accept individual IPv4 addresses or aligned IPv4 networks in CIDR notation. Blank lines and comments are ignored. Overlapping ranges are collapsed internally; a single address is equivalent to a /32. An invalid entry, IPv6 address, or CIDR with host bits set (such as `192.0.2.7/24`) is rejected with a line number instead of silently widened.

```text
# Documentation-only examples
192.0.2.1
198.51.100.0/24
203.0.113.8/32
```

### Structured JSON reports

```bash
python3 dump.py -r sample.pcap --allowlist white_list.txt --format json --report unlisted-report.json --limit 0
```

Text remains the default. With `--format json`, omitting `--report` changes the configured report's extension to `.json`. A successful run atomically replaces its report, including an empty result. Invalid/truncated input leaves the previous report untouched.

Example for three synthetic records (two valid IPv4 packets, one skipped):

```json
{
  "schema_version": 1,
  "packets_processed": 3,
  "ipv4_packets": 2,
  "skipped_packets": 1,
  "endpoint_observations": 4,
  "unique_endpoints": 2,
  "unique_allowlisted_endpoints": 1,
  "unique_unlisted_endpoints": 1,
  "unlisted_endpoints": ["203.0.113.9"]
}
```

- `packets_processed` counts all PCAP records read, including unsupported or incomplete Ethernet/IPv4 frames. It respects `--limit`; it is not the total number of packets in a file if a limit is used.
- `ipv4_packets` counts frames from which a valid IPv4 header yields endpoints; `skipped_packets` counts the others.
- `endpoint_observations` counts both source and destination of each decoded IPv4 packet, including repeats or an address used in both directions.
- `unique_endpoints` counts distinct observed IPv4 addresses in either direction. The allowlisted and unlisted unique counts sum to this value. Endpoints in the JSON list are only unlisted addresses, sorted numerically.

### Live capture (optional)

The explicit capture mode requires `tcpdump` and appropriate local privileges, and creates a new file rather than overwriting an existing capture. Use only in an authorized environment. The `-i` interface and `-w` destination options are available with `--capture`. Captures may contain sensitive traffic, so protect them and never commit them to a public repository.

## Configuration

Settings are read from `dump.cfg` in the working directory. Use `--config` to select another file.

| Setting | Meaning |
| --- | --- |
| `dev` | Interface used only when `--capture` is selected |
| `input_file` | Optional existing PCAP path for offline analysis; `None` requires `-r` |
| `white_file` / `black_file` | Allowlist and per-run report paths |
| `packet_limit` | Maximum packets processed; `0` means all in offline mode |
| `max_bytes` | Maximum bytes captured per packet in optional capture mode |
| `promiscuous` | Whether promiscuous mode is requested; disabled by default |

Legacy `tmp_file`, `dump_file`, and `read_timeout` settings are no longer used. The modern offline path reads each frame once and retains sets of unique observed and unlisted endpoints, without creating an intermediate traffic-address file.

## Testing

```bash
python3 -m unittest -v
```

The tests generate synthetic PCAP frames using documentation IP ranges. They cover endpoint extraction, deduplication, allowlist validation, byte order, limits, truncated files, unsupported link types, report replacement, CIDR boundaries, invalid CIDRs, exact counters, empty runs, input protection, JSON reports and the offline CLI. No real network traffic is captured during tests.

## Current limitations and roadmap

- Classic PCAP with Ethernet and IPv4 is supported in this increment. PCAPNG, IPv6, VLAN and other link types are not yet supported.
- Unlisted addresses are reported, never automatically blocked.
- The optional live capture wrapper has not been exercised against a real network in the test suite.
- Next: expanded offline protocol support for IPv6 and VLAN, with synthetic fixtures.

## Creator

**Farid Arjmand Manesh** · DevOps, SRE & Platform Engineering

[Website](https://farid.wtf/) · [Interactive portfolio](https://faridarjmand.github.io/) · [LinkedIn](https://www.linkedin.com/in/faridarjmand/) · [GitHub](https://github.com/faridarjmand)
