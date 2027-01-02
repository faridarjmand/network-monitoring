<div align="center">

# 🌐 Network Monitoring

**Inspect network traffic. Identify unexpected network endpoints.**

A lightweight Python packet-capture and IPv4/IPv6 endpoint analysis prototype using standard-library Python for offline PCAP inspection and optional tcpdump for authorized live capture.

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
[![Offline tests](https://github.com/faridarjmand/network-monitoring/actions/workflows/offline-tests.yml/badge.svg)](https://github.com/faridarjmand/network-monitoring/actions/workflows/offline-tests.yml)
![Traffic analysis](https://img.shields.io/badge/Network-PCAP-16834b)
![Status](https://img.shields.io/badge/status-modernized-16834b)

</div>

## Overview

Network Monitoring was built to collect network packets, extract source and destination IPv4/IPv6 addresses from recorded traffic, and compare the observed endpoints against a configurable allowlist. It can help an administrator investigate unexpected connections in an authorized environment.

The original prototype has been modernized to Python 3 and now supports structured per-run reports and IPv4/IPv6 CIDR allowlists. It remains a firewall-review aid rather than a production intrusion detection system. An IP address absent from the allowlist is a candidate for investigation, **not proof of malicious activity**.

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
    C --> E[Decode Ethernet or Linux cooked, VLAN and IP headers]
    E --> F[Collect unique source and destination addresses]
    F --> G[Compare with allowlist]
    G --> H[Report unlisted endpoints]
```

The main script has two distinct modes:

- **Capture mode:** records packets from a configured interface into a PCAP file.
- **Offline analysis mode:** reads a recorded PCAP, decodes Ethernet or Linux cooked/VLAN/IPv4/IPv6 headers, deduplicates source and destination addresses, and writes a fresh, deduplicated report of addresses absent from the allowlist.

## Repository structure

| File | Purpose |
| --- | --- |
| `dump.py` | Main capture and offline-analysis script |
| `demo.py` | Generate a deterministic synthetic offline PCAP and allowlist |
| `dump.cfg` | Capture interface, paths, packet limits and timeout configuration |
| `white_list.txt` | Allowlisted IPv4/IPv6 addresses or CIDR networks, one per line |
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

### Try it with synthetic traffic

No existing capture, third-party library, network access, or administrator privileges are needed. Create the demo files in a **new** directory and analyze them:

```bash
python3 demo.py demo-output
python3 dump.py -r demo-output/sample.pcap --allowlist demo-output/allowlist.txt --format json --report demo-output/report.json --limit 0
cat demo-output/report.json
```

The generated PCAP has three records: an IPv4 packet, a stacked-VLAN IPv6 packet, and an intentionally incomplete Ethernet frame. Only documentation addresses are used. You should see `packets_processed: 3`, `ipv4_packets: 1`, `ipv6_packets: 1`, `vlan_tagged_packets: 1`, and `skipped_packets: 1`. The two unlisted endpoints are `203.0.113.9` and `2001:db8:2::1`; see the full JSON example below. For a rerun, choose a different output directory; the generator refuses to replace existing directories or files.

### Analyze your own capture

To analyze an existing authorized Ethernet or Linux cooked PCAP (replace the filename with your own trusted capture):

```bash
python3 dump.py -r sample.pcap --allowlist white_list.txt --report unlisted-report.txt --limit 0
```

The report contains one unique unlisted IP address per line, sorted numerically within each family, IPv4 before IPv6. It replaces the previous report atomically only after successful analysis. Set `--limit 0` to process the entire offline file. No traffic is collected unless you deliberately select `--capture`.

### Optional allowlist check for automation

For a scheduled offline check or CI job that should flag unlisted endpoints:

```bash
python3 dump.py -r sample.pcap --allowlist white_list.txt --format json --report unlisted-report.json --limit 0 --fail-on-unlisted
```

The report is written atomically before the process returns. Exit codes:

- `0`: analysis completed; with the flag, no unlisted endpoints were found.
- `3`: analysis completed and found at least one unlisted endpoint; the report is available in either output format.
- `1`: input, configuration, or report error; an earlier report is preserved if analysis fails.
- `2`: invalid command-line arguments; `130`: interrupted.

Without the flag, a successful analysis still returns `0` even when it finds unlisted endpoints. The check covers only decoded endpoints in processed records; skipped packets, capture limits, and an empty capture can hide observations. It is not proof that a network is safe or complete, and never changes firewall rules. The flag is rejected in live capture mode.

### CIDR allowlists

Allowlist entries accept individual IPv4 or IPv6 addresses and aligned CIDR networks. Blank lines and comments are ignored. Overlapping ranges are collapsed separately by address family; a single host is equivalent to a /32 (IPv4) or /128 (IPv6). IPv4-mapped IPv6 addresses remain IPv6 addresses for matching. Invalid entries, scoped IPv6 literals (such as `fe80::1%eth0`), and CIDRs with host bits set (such as `192.0.2.7/24`) are rejected with a line number rather than silently widened.

```text
# Documentation-only examples
192.0.2.1
198.51.100.0/24
203.0.113.8/32
2001:db8::/32
2001:db8:1::1/128
```

### Structured JSON reports

```bash
python3 dump.py -r sample.pcap --allowlist white_list.txt --format json --report unlisted-report.json --limit 0
```

Text remains the default. With `--format json`, omitting `--report` changes the configured report's extension to `.json`. A successful run atomically replaces its report, including an empty result. Invalid/truncated input leaves the previous report untouched.

Example for three synthetic records (one IPv4 packet, one VLAN-tagged IPv6 packet, one skipped):

```json
{
  "schema_version": 2,
  "packets_processed": 3,
  "ipv4_packets": 1,
  "ipv6_packets": 1,
  "vlan_tagged_packets": 1,
  "skipped_packets": 1,
  "endpoint_observations": 4,
  "unique_endpoints": 4,
  "unique_allowlisted_endpoints": 2,
  "unique_unlisted_endpoints": 2,
  "unlisted_endpoints": ["203.0.113.9", "2001:db8:2::1"]
}
```

- `packets_processed` counts all PCAP records read, including unsupported or incomplete Ethernet/VLAN/IP frames. It respects `--limit`; it is not the total number of packets in a file if a limit is used.
- `ipv4_packets` and `ipv6_packets` count frames whose corresponding IP header yields endpoints; `skipped_packets` counts the remaining records. Their sum equals `packets_processed`.
- `vlan_tagged_packets` counts decoded IPv4 or IPv6 records containing one or more supported VLAN tags; it is a subset of decoded IP packets, not an additional packet category. A stacked-tag packet counts once.
- `endpoint_observations` counts both source and destination of each decoded IP packet, including repeats or an address used in both directions.
- `unique_endpoints` counts distinct observed IPv4 or IPv6 addresses in either direction. The allowlisted and unlisted unique counts sum to this value. Endpoints in the JSON list are only unlisted addresses, sorted numerically within each family, IPv4 before IPv6.

JSON consumers written for schema version 1 should account for the added IPv6 and VLAN counters and the expanded definition of endpoint totals. The text format is unchanged except that it can include IPv6 addresses.

### Linux cooked captures (SLL and SLL2)

Classic PCAP files using Linux cooked capture v1 (`LINKTYPE_LINUX_SLL`, 113) or v2 (`LINKTYPE_LINUX_SLL2`, 276), commonly produced by Linux `tcpdump -i any`, can be analyzed with the same offline command and report schema. The analyzer reads the protocol field from the appropriate fixed header and decodes optional VLAN tags and IPv4/IPv6 addresses. Incomplete link/IP headers are skipped; other link types are rejected without replacing an existing report. Interface indices and link-layer addresses are not included in the report.

### VLAN and IPv6 decoding

Classic Ethernet captures can contain untagged traffic or VLAN-tagged traffic (IEEE 802.1Q EtherType 0x8100 and 802.1ad EtherType 0x88a8, including stacked tags up to eight). Endpoints are read from the IPv4 header or the fixed 40-byte IPv6 header. The tool does not parse IPv6 extension headers or transport payloads and does not infer a VLAN-specific security policy. If a capture is snapped after a complete IP header, its endpoint addresses remain usable; truncated Ethernet/Linux cooked, VLAN or IP headers are skipped.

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

The tests generate synthetic PCAP frames using documentation IP ranges. They cover endpoint extraction, deduplication, allowlist validation, byte order, limits, truncated files, unsupported link types, report replacement, CIDR boundaries, invalid CIDRs, exact counters, empty runs, input protection, JSON reports, mixed IPv4/IPv6 captures, single and stacked VLAN tags, truncated and malformed headers, capture snaplen, Linux cooked v1/v2, offline CLI output, and explicit allowlist-check exit codes. The tests also exercise the demo generator and the actual CLI, assert deterministic bytes, and ensure existing demo directories are not overwritten. No real network traffic is captured during tests.

GitHub Actions runs the synthetic test suite and the documented offline demo on Python 3.10, 3.12 and 3.14 for pushes and pull requests. The demo check verifies the complete JSON report, not just the command exit code. The workflow needs only read access to the repository.

## Current limitations and roadmap

- Classic PCAP with Ethernet or Linux cooked SLL/SLL2 IPv4/IPv6 and standard 802.1Q/802.1ad VLAN tags is supported. PCAPNG, other link types, proprietary VLAN EtherTypes, and more than eight stacked tags are unsupported.
- Address extraction is based on captured headers; it does not validate transport payloads, reassemble fragments, decapsulate tunnels, verify checksums, parse IPv6 extension headers, or distinguish ingress interfaces and VLAN IDs in the report. The allowlist is global across VLANs.
- Unlisted addresses are reported, never automatically blocked.
- The optional live capture wrapper has not been exercised against a real network in the test suite.
- Next: richer offline format support and optional per-VLAN reporting.

## Creator

**Farid Arjmand Manesh** · DevOps, SRE & Platform Engineering

[Website](https://farid.wtf/) · [Interactive portfolio](https://faridarjmand.github.io/) · [LinkedIn](https://www.linkedin.com/in/faridarjmand/) · [GitHub](https://github.com/faridarjmand)

### Allowlist lookup performance

The analyzer merges numeric CIDR intervals separately for IPv4 and IPv6 once per run, then uses binary search for each unique endpoint. Lookup scales logarithmically with the number of disjoint intervals rather than scanning all allowlisted networks per address. Report schema and classification remain unchanged.
