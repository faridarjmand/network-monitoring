# Changelog

## Optional offline allowlist check

- Add `--fail-on-unlisted` for automated offline checks. Return status 3 after successfully writing the report when unlisted endpoints are found.
- Preserve default exit behavior and report schema; distinguish findings from input errors and reject the flag in live capture mode.
- Verify text and JSON output, clean results, capture limits, and report preservation on corrupt input through the actual CLI.

## Linux cooked capture support

- Analyze classic PCAP files with Linux cooked v1 (SLL) or v2 (SLL2) headers, including IPv4/IPv6 and stacked VLAN tags.
- Preserve the Ethernet helpers and existing text/JSON schema; skip incomplete link/IP headers and reject unsupported link types without overwriting reports.
- Add offline synthetic coverage of both link types, both PCAP byte orders, VLAN decoding, limits, truncation, and CLI/report behavior.

## Efficient allowlist lookup

- Pre-index and merge IPv4/IPv6 allowlist intervals by address family; use binary search for each unique endpoint instead of scanning every CIDR.
- Preserve exact text and JSON report schema and classification, including IPv4-mapped IPv6 semantics.
- Add synthetic regression tests covering unsorted and overlapping CIDRs, boundaries, empty lists, and full-family ranges.

## Continuous offline verification

- Add a read-only GitHub Actions workflow testing Python 3.10, 3.12 and 3.14 on pushes and pull requests.
- Run all synthetic regression tests and the real offline CLI demo, asserting the full JSON schema and exact expected counters.
- Document the matrix and add a workflow status badge. No live capture is performed.

## Reproducible offline demonstration

- Add a standard-library demo generator for synthetic IPv4, stacked VLAN IPv6, and an incomplete Ethernet frame using only documentation IP addresses.
- Document a no-privilege quick start with exact expected counters and unlisted endpoints; refuse to overwrite existing output directories.
- Exercise the generator and real reporting CLI end to end in regression tests.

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
