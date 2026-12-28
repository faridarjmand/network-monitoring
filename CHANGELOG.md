# Changelog

## Dual-stack endpoint and VLAN support

- Decode IPv4 and IPv6 base headers from untagged Ethernet and standard 802.1Q/802.1ad VLAN frames, including bounded stacked tags. Skip malformed headers without treating them as endpoints.
- Accept mixed IPv4/IPv6 host and CIDR allowlists, collapse overlapping networks separately by family, and order unlisted addresses IPv4-first then IPv6 numerically.
- Introduce JSON schema version 2 with IPv6 and VLAN-tagged decoded packet counts; maintain the line-oriented text format and IPv4 extraction helper.
- Add synthetic offline tests for dual-stack packets, VLAN tags, malformed/truncated headers, counts, mixed allowlists and text/JSON output.

## Structured reports and CIDR allowlists

- Accept IPv4 hosts and aligned CIDR networks, collapse overlaps, and report invalid entries with line numbers.
- Add optional versioned JSON reports with exact processed-packet, decoded/skipped-packet, endpoint-observation, and unique-endpoint counts.
- Keep the existing text format and numeric address order; atomically replace reports after successful analysis.
- Extend the synthetic offline test suite with CIDR boundaries, repeat/empty/limited runs, JSON output and preservation of earlier reports on invalid inputs.

## Python 3 modernization

- Stream classic Ethernet PCAP records with bounded record lengths, using the Python standard library.
- Extract and deduplicate unlisted IPv4 endpoints in memory; remove the append-only intermediate file.
- Validate allowlist and configuration inputs; atomically replace reports after successful analysis.
- Require explicit selection for optional live capture; use local tcpdump instead of legacy Python 2 bindings.
- Add synthetic offline tests and updated documentation.
