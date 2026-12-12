# Changelog

## 2.0.0 - Renamed to PacketGuard IDS 2
- Project continues the ARIDS-C 5.x line under the PacketGuard IDS 2 name (binary `packetguard2`, launcher `packetguard.sh`, service `packetguard2`). Internal C function prefix `arids_` is unchanged.
- MIT license added (same as PacketGuard IDS v1).

## 5.2.0 - Release hardening
- New rule `frag_evasion` (Fragment Anomaly): tiny first fragments, overlapping fragments and fragments that reassemble past 65535 bytes (IPv4).
- IPv6 host/flow identity is now collision-free (interned unique ids, per-process hash seed) instead of 32-bit hashes.
- Replaced remaining `strcpy` calls; whole code base auto-formatted (`.clang-format`) and split into modules (`src/*.inc`).
- `packetguard.sh` launcher (setup/demo/live/replay/install/uninstall/eval) for Debian/Kali/Ubuntu/Raspberry Pi OS/Fedora/Arch/openSUSE/Alpine; installer auto-detects the interface and starts the service; added uninstall script.
- Synthetic labelled evaluation (`make eval`), realistic benign traffic generator, IPv6 collision test, fragment tests.
- Docs corrected (IPv6 blacklist support, verification status).

## 5.0.0 — Advanced detection engine
- IPv6 base/extension header and transport decoding; ICMPv6 telemetry.
- Bounded TCP stream reconstruction with limited out-of-order buffering.
- Aho-Corasick multi-pattern signature matching.
- Added advanced engine regression tests and labelled-PCAP evaluation utility.
- Documented remaining protocol/reassembly boundaries and IPv6 blacklist limitation.


## 4.2.0 — 2026-12-11
- Hardened IPv4 length, TCP data-offset, UDP-length, fragment, VLAN, and ARP validation.
- Added bounded HTTP connection thread stacks and stricter request/CLI validation.
- Reduced systemd and container privileges; added health check and non-root deployment.
- Added CI, sanitizer build target, and parser regression tests.
- Added opt-in promiscuous capture (`-P`); default capture is non-promiscuous to avoid requiring broad network-admin capability.
- Documented IPv4-only scope and deployment validation requirements.

## 4.1.0
- Persist dashboard rule edits.
- Detect FTP server 530 rejection replies.
- Add malformed-packet security tests and offline replay benchmark.

## 4.0.0
- Add distributed SYN threshold rule, evidence capture, JSONL alert output, and dashboard security controls.


## 5.1.0
- Native dual-stack IPv4/IPv6 CIDR blacklist matching.
- Bounded DNS query-name, HTTP request/Host, and TLS ClientHello SNI metadata extraction.
- Ubuntu x86-64 and ARM64 native CI workflow; expanded benchmark protocol and JSON evaluation reports.
- IP fragment reassembly and full TCP overlap normalization remain unsupported; see README limitations.
