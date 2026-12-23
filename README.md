<div align="center">

# 🌐 Network Monitoring

**Inspect network traffic. Identify unexpected network endpoints.**

A lightweight Python packet-capture and IPv4 endpoint analysis prototype built around libpcap, Pcapy and Impacket.

![Python](https://img.shields.io/badge/Python-2.x_legacy-3776AB?logo=python&logoColor=white)
![Traffic analysis](https://img.shields.io/badge/Network-PCAP-16834b)
![Status](https://img.shields.io/badge/status-legacy_prototype-d97706)

</div>

## Overview

Network Monitoring was built to collect network packets, extract source and destination IPv4 addresses from recorded traffic, and compare the observed endpoints against a configurable allowlist. It can help an administrator investigate unexpected connections in an authorized environment.

This is an early prototype rather than a production intrusion detection system. An IP address absent from the allowlist is a candidate for investigation, **not proof of malicious activity**.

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
- **Offline analysis mode:** reads a recorded PCAP, decodes Ethernet/IPv4 headers, deduplicates source and destination addresses, and appends addresses absent from the allowlist to the configured report file.

## Repository structure

| File | Purpose |
| --- | --- |
| `dump.py` | Main capture and offline-analysis script |
| `dump.cfg` | Capture interface, paths, packet limits and timeout configuration |
| `white_list.txt` | Allowlisted IPv4 addresses, one per line |
| `black_list.txt` | Append-only output of observed addresses not found in the allowlist |
| `test.py` | Early experimental script; not an automated unit-test suite |

## Configuration

Settings are read from `dump.cfg` in the working directory. Review and adapt the interface and file paths for your own lab.

| Setting | Meaning |
| --- | --- |
| `dev` | Network interface for capture mode |
| `dump_file` | Output PCAP filename; `None` uses a timestamped filename |
| `input_file` | Existing PCAP to analyze; `None` selects capture mode |
| `white_file` / `black_file` | Allowlist and unlisted-endpoint report paths |
| `tmp_file` | Intermediate text file for observed IP addresses (despite its default `.pcap` suffix) |
| `packet_limit` | Maximum packets processed by each loop |
| `max_bytes` | Maximum number of bytes captured per packet |
| `promiscuous` | Whether promiscuous mode is requested for capture |
| `read_timeout` | Capture read timeout passed to Pcapy |

The CLI also defines the following options: `-i <interface>`, `-r <input-pcap>`, and `-w <output-pcap>`.

## Requirements and status

The original implementation uses **Python 2**, `ConfigParser`, `pcapy` (libpcap bindings) and `impacket`. Python 2 is end-of-life; the code has not been validated against modern Python or current library versions. A maintained Python 3 port and automated tests are recommended before deployment.

Use a disposable lab or authorized packet captures for experiments. Live capture requires suitable privileges; PCAP files can contain sensitive traffic, so store them securely and do not commit them to a public repository.

### Known limitations

- Ethernet/IPv4 endpoint extraction only; no IPv6 or higher-layer analysis.
- Unlisted addresses are reported, not automatically blocked.
- Temporary and report files are appended to; use a clean workspace for independent analysis runs.
- The experimental script and compression helper need maintenance. Compatibility, error handling and permissions should be improved and tested before production use.

## Roadmap

- Port to maintained Python 3 and supported packet-capture libraries.
- Add offline PCAP fixtures and repeatable unit tests.
- Improve configuration validation, error handling and output formats.
- Add IPv6 support and per-run reporting.

## Creator

**Farid Arjmand Manesh** · DevOps, SRE & Platform Engineering

[Website](https://farid.wtf/) · [Interactive portfolio](https://faridarjmand.github.io/) · [LinkedIn](https://www.linkedin.com/in/faridarjmand/) · [GitHub](https://github.com/faridarjmand)
