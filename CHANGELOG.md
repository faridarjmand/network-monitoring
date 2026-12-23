# Changelog

## Python 3 modernization

- Stream classic Ethernet PCAP records with bounded record lengths, using the Python standard library.
- Extract and deduplicate unlisted IPv4 endpoints in memory; remove the append-only intermediate file.
- Validate allowlist and configuration inputs; atomically replace reports after successful analysis.
- Require explicit selection for optional live capture; use local tcpdump instead of legacy Python 2 bindings.
- Add synthetic offline tests and updated documentation.
