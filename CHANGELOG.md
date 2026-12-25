# Changelog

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
