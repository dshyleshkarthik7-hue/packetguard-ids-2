# PacketGuard IDS 2

**PacketGuard IDS 2** is the next iteration of [PacketGuard IDS](https://github.com/dshyleshkarthik7-hue/packetguard-ids), a systems-oriented network intrusion detection project by **Dinavahi Shylesh Karthik**.

The original PacketGuard was a compact C/libpcap sensor focused on IPv4 TCP inspection, SYN-flood detection, source-based port-scan detection, and auditing FTP, Telnet, and SMB traffic. Version 2 keeps that low-level, resource-conscious foundation and expands it into a dual-stack, detection-only network sensor with configurable rules, bounded flow and host state, TCP stream reconstruction, payload signatures, metadata extraction, JSONL logging, and a built-in dashboard.

The design priorities remain practical systems engineering: iterative packet processing, bounded buffers and tracking tables, explicit packet-length checks, predictable memory use, and a clear separation between capture, decoding, detection, telemetry, and presentation.

> **Detection only:** PacketGuard IDS 2 observes and reports traffic. It does not block, modify, or prevent network connections. Only monitor networks and systems you are authorised to monitor.

## What it does

- Captures live traffic with **libpcap** or replays offline PCAP files.
- Decodes Ethernet, VLAN, Linux cooked, raw, IPv4, IPv6 extension headers, TCP, UDP, ICMP/ICMPv6, and ARP where supported by the capture link type.
- Applies configurable, threshold-based detection rules.
- Tracks bounded host, flow, ARP, distributed-SYN, and fragment state.
- Reassembles a bounded portion of TCP streams for byte-signature inspection.
- Extracts visible DNS query names, HTTP request metadata, and TLS ClientHello SNI without decrypting TLS.
- Writes human-readable logs, JSONL alerts, and bounded evidence PCAP output.
- Serves a local web dashboard and JSON API from the same C application.

## Detection rules

The current rule set contains 17 rules:

| Rule | Detection |
|---|---|
| SYN Flood | High SYN count from one source within the configured window |
| Distributed SYN Flood | High SYN count directed at one destination across sources |
| Port Scan | SYN traffic to many distinct destination ports from one source |
| TCP NULL Scan | Repeated TCP packets with no flags |
| XMAS Scan | Repeated FIN+PSH+URG flag combinations |
| TCP FIN Scan | Repeated bare FIN packets |
| Invalid TCP Flags | Selected invalid TCP flag combinations |
| ICMP Flood | High ICMP/ICMPv6 packet count from one source |
| UDP Flood | High UDP packet count from one source |
| Blacklisted IP | Traffic to or from configured IPv4/IPv6 CIDRs |
| Suspicious Payload | Configured byte patterns found in inspected payloads |
| Brute Force | Repeated connection attempts to selected remote-access services; heuristic |
| Cleartext Service | New FTP, Telnet, or SMB connection |
| ARP Spoofing | A changed sender MAC for an observed IPv4 address |
| DNS Tunnelling | Long DNS query-name heuristic |
| LAND Attack | Matching source and destination address |
| Fragment Anomaly | Tiny, overlapping, or oversized IPv4 fragment patterns |

Rules and thresholds are configurable in `config/packetguard.conf`. Payload patterns are in `config/patterns.txt`; address ranges are in `config/blacklist.txt`. Send SIGHUP to the process to reload configuration.

## Requirements

- Linux
- C compiler (GCC or Clang)
- GNU Make
- libpcap development headers/library
- Python 3 for the test suite

Optional: Docker / Docker Compose.

## Quick start

From a downloaded source archive, first enter the extracted project directory (quote the directory name if it contains spaces):

```bash
cd packetguard-ids-2
./packetguard.sh setup
```

Run the synthetic demonstration (no capture privileges required):

```bash
./packetguard.sh demo
```

Open [http://127.0.0.1:8080](http://127.0.0.1:8080). Demo traffic is synthetic and is clearly labelled; it is not live network monitoring.

For live capture, select the interface attached to the network you are authorised to monitor:

```bash
./packetguard.sh interfaces
./packetguard.sh live eth0
```

The launcher requests elevated privileges for live capture when needed. Promiscuous mode is opt-in:

```bash
./packetguard.sh live eth0 -P
```

Replay a capture without starting the dashboard:

```bash
./packetguard.sh replay sample.pcap
```

Other launcher commands:

```bash
./packetguard.sh status
./packetguard.sh logs
./packetguard.sh eval
./packetguard.sh install [INTERFACE]
./packetguard.sh uninstall
```

## Build and test manually

```bash
make clean all
make test
make test-sanitize
make eval
```

- `make test` runs rule regression, security/API, malformed-packet, IPv6, and advanced algorithm tests.
- `make test-sanitize` builds separate AddressSanitizer/UndefinedBehaviorSanitizer binaries and runs the applicable suites.
- `make eval` runs a small **synthetic smoke evaluation**. It is not a real-world accuracy benchmark.

## Dashboard and API

The dashboard defaults to `127.0.0.1:8080`. The API includes health, summary, time-series, alerts, hosts, ports, flows, rules, logs, reports, and CSV export endpoints. Rule and blacklist changes are exposed through POST endpoints.

Set a strong token (at least 16 characters) when exposing the dashboard beyond loopback:

```bash
export PACKETGUARD_TOKEN="$(openssl rand -hex 32)"
./packetguard2 -i eth0 -b 0.0.0.0
```

The embedded server uses plain HTTP. For remote access, use an SSH tunnel or place it behind a TLS-terminating reverse proxy. Do not expose the unauthenticated dashboard directly to an untrusted network.

## Deployment

A systemd unit and Docker configuration are provided. Review the interface, bind address, token, mounted configuration, and privileges before deploying. The service is intended to run with a dedicated unprivileged account and the minimum capture capability needed by the host.

```bash
cp .env.example .env
# Set PACKETGUARD_TOKEN in .env to a strong random value.
mkdir -p logs
docker compose up -d --build
```

## Architecture and source layout

| Path | Responsibility |
|---|---|
| `src/packetguard.c` | Entry point, CLI, shared declarations and module inclusion |
| `src/decode.inc` | Link-layer and network/transport packet decoding |
| `src/detect.inc` | Stateful detection rules and flow tracking |
| `src/state.inc` | Shared runtime state |
| `src/telemetry.inc` | Metrics and time-series sampling |
| `src/logging_config.inc` | Logging and configuration |
| `src/api.inc`, `src/http.inc` | JSON API and embedded HTTP server |
| `src/advanced.c`, `src/advanced.h` | CIDR matching, IPv6 helpers, Aho-Corasick, TCP reconstruction, application metadata |
| `web/` | Dashboard assets embedded at build time |
| `tests/` | Regression, parser, security, algorithm, evaluation and benchmark support |

The `.inc` files are included into the main translation unit so internal shared state can remain file-static. The advanced algorithms are compiled separately.

## Test and evaluation status

The repository includes synthetic PCAP regression tests, malformed-packet tests, API/security checks, IPv6 tests, TCP reconstruction/signature tests, and sanitizer targets. GitHub Actions runs the build and test suites on supported Ubuntu x86-64 and ARM64 runners.

The built-in labelled evaluation uses a tiny project-generated benign/malicious capture set. Its result only checks that selected rules fire and the generated benign traffic stays quiet. It does **not** establish detection accuracy on real networks.

For independent evaluation, use appropriately licensed, labelled datasets such as CIC-IDS2017, CSE-CIC-IDS2018, or UNSW-NB15. Follow the protocol in [tests/BENCHMARKS.md](tests/BENCHMARKS.md), preserve dataset provenance, and report the evaluator's capture-level limitations. Do not describe synthetic smoke-test results as real-world accuracy.

## Known limitations

- This is an experimental, lightweight IDS, not a replacement for mature platforms such as Suricata or Zeek.
- IPv4 fragment anomalies are heuristically tracked; full IP fragment reassembly is not implemented. IPv6 fragment anomaly detection is not implemented.
- TCP reconstruction is bounded (4 KiB stream window and a small out-of-order queue); it is not full TCP normalization.
- TLS is not decrypted. SNI is only available when visible in the ClientHello; encrypted ClientHello can conceal it.
- Payload matching is byte-pattern based, not semantic protocol inspection.
- Brute-force and DNS-tunnelling rules are heuristics and need tuning for each network.
- Host, flow, and other tracking tables are bounded; saturation/eviction can affect visibility.
- Evidence PCAPs and logs can contain sensitive network data. Restrict access to the `logs/` directory and define a retention policy.

## Project lineage

PacketGuard began as a small, single-file C/libpcap sensor. Its first version concentrated on understanding packet movement, validating IPv4/TCP headers, tracking source activity, and identifying basic network threats. Version 2 builds on those foundations rather than replacing the original project's purpose: keep packet processing iterative, memory use bounded, and detection behavior inspectable.

The project roadmap is intentionally separate from implemented functionality. SQLite-backed history, prevention/IPS, distributed agents, and eBPF/XDP acceleration are future possibilities, not current capabilities.

## License

MIT. See [LICENSE](LICENSE).
