# Security notes

## Intended use

PacketGuard IDS 2 is a passive, rule-based network monitor for Linux. It is not an IPS, firewall, endpoint protection product, or replacement for a mature NIDS/SOC stack. Only capture traffic on networks you are authorised to monitor.

## Trust boundaries

- Packet bytes are untrusted. The IPv4/IPv6/ARP decoder validates minimum header sizes and declared lengths before reading transport fields. IPv6 extension traversal is capped at eight headers. IP fragments are not reassembled; non-initial fragments are treated as transport-opaque telemetry. IPv6 addresses are interned to unique, never-reused ids in a bounded table (no hash collisions; an evicted address just gets a fresh id). Blacklist/CIDR entries cover both IPv4 and IPv6. IPv4 fragments are not reassembled, but tiny, overlapping and oversized fragments raise a `Fragment Anomaly` alert (IPv6 fragment anomalies are not yet checked).
- Dashboard requests are untrusted. The embedded server has bounded request buffers, socket deadlines, a 32-client limit, and a fixed in-memory asset allowlist. API mutations use a bearer token when configured.
- Configuration and evidence files are local trusted inputs/outputs. Restrict write access to `config/` and read access to `logs/`; evidence PCAPs may contain sensitive payloads.

## Deployment recommendations

- Prefer the systemd unit or container profile: non-root execution, `CAP_NET_RAW` only, no-new-privileges, and restricted filesystem access.
- Promiscuous capture is disabled by default. Enabling `-P` may require `CAP_NET_ADMIN`; grant it only where necessary.
- Keep the dashboard on localhost unless there is a concrete need for remote access. For remote access, use TLS termination, authentication, firewall restrictions, and a high-entropy `PACKETGUARD_TOKEN`.
- Never commit `.env`, bearer tokens, PCAP evidence, or production logs.
- Apply OS updates and rebuild from source in a trusted environment.

## Known security and detection limitations

- TCP stream reconstruction is bounded (512 directional streams, 4 KiB rolling data per stream, four queued out-of-order segments of up to 1500 bytes, 30-second idle expiry). Ambiguous overlaps/retransmissions and larger gaps are dropped conservatively; this is not full RFC-compliant normalization. IP fragment reassembly, TLS decryption, protocol state machines, and a comprehensive Snort/Suricata-compatible signature language are not implemented.
- A malicious packet stream can still stress CPU and detection state; thresholds and fixed-size tables are bounded but not a formal denial-of-service guarantee.
- No independent penetration test, formal verification, or production certification has been performed.
- A successful CI run and validation against the actual target kernel/libpcap version are required before production use.

## Reporting

For a suspected vulnerability, do not publish exploit details or sensitive packet captures in a public issue. Prepare a minimal, non-sensitive reproducer and contact the project maintainer privately.
