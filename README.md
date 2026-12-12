# PacketGuard IDS 2

*The successor to [PacketGuard IDS](https://github.com/dshyleshkarthik7-hue/packetguard-ids) by Dinavahi Shylesh Karthik (MIT licensed).*
Version 1 was a single-file C sensor (SYN flood, port scan, risky-service auditing). Version 2 delivers most of that
project's Phase 2 and 3 roadmap: configurable rules, JSON logging, bounded stateful tracking, TCP stream reconstruction,
a web dashboard, plus IPv6, signatures and more detections. Still on the roadmap: SQLite storage, IPS/blocking,
distributed agents, eBPF/XDP.

A compact, **detection-only** Linux network sensor: libpcap capture -> bounded detection state -> text/JSONL logs ->
embedded web dashboard. One small binary. No database, no Node.js, no cloud, no accounts, no API keys, no telemetry.

> Only monitor networks and systems you are authorised to monitor. PacketGuard IDS 2 never blocks or modifies traffic.

## Free by design

Everything is free and open source: gcc, make, libpcap, python3 (tests only). The tool runs entirely on your own
machine (laptop, Kali VM, old PC, Raspberry Pi). Optional extras that also have free tiers: Docker, and GitHub Actions
for public repositories. A sensor can only see traffic that reaches its own interface, so a free-tier cloud VM would only
monitor itself; run it on a machine attached to the network you want to watch.

## 60-second start (Kali, Debian, Ubuntu, Raspberry Pi OS, Fedora, Arch, openSUSE, Alpine)

```bash
unzip packetguard-ids-2.zip && cd PacketGuard IDS 2
./packetguard.sh setup        # installs gcc/make/libpcap/python3 if missing, builds, runs the test-suite
./packetguard.sh demo         # synthetic traffic, no root needed -> http://127.0.0.1:8080
./packetguard.sh live         # real capture on the auto-detected interface (asks for sudo)
```

Other commands: `./packetguard.sh live eth0 -P` (promiscuous), `./packetguard.sh replay file.pcap`, `./packetguard.sh interfaces`,
`./packetguard.sh eval`, `./packetguard.sh logs`.

### Run as a service (starts on boot)

```bash
./packetguard.sh install            # or: ./packetguard.sh install wlan0
./packetguard.sh status ; ./packetguard.sh logs
./packetguard.sh uninstall
```

The unit runs as a dedicated non-root user with `CAP_NET_RAW` only and heavy systemd sandboxing. Logs are in
`/opt/packetguard2/logs`. The dashboard listens on `127.0.0.1:8080` only.

### Docker (optional)

```bash
cp .env.example .env            # put a real token: openssl rand -hex 32
mkdir -p logs && sudo chown -R 10001:10001 logs config
docker compose up -d --build
```

## What it detects

SYN floods, distributed SYN floods, port scans, NULL/XMAS/FIN scans, invalid TCP flags, ICMP/UDP floods, IPv4+IPv6
CIDR blacklist hits, payload signatures (Aho-Corasick over bounded TCP stream reconstruction), brute-force connection
bursts, FTP 530 rejections, cleartext services, ARP MAC changes, long DNS names (tunnelling heuristic), LAND packets,
and **fragment anomalies** (tiny, overlapping or oversized IPv4 fragments). It also logs DNS names, HTTP request lines
and TLS SNI when visible. Thresholds: `config/packetguard.conf`; signatures: `config/patterns.txt`; blacklist:
`config/blacklist.txt`. `kill -HUP <pid>` (or `systemctl reload packetguard2`) reloads them.

## Options

`-i IFACE`, `-r FILE`, `-x` exit after replay, `--demo`, `-P` promiscuous, `-p PORT`, `-b IPv4`, `-t TOKEN`, `-n` no
dashboard, `-d DIR`, `-f BPF`, `-q` quiet, `-L` list interfaces.

## Dashboard API

GET `/healthz`, `/api/summary`, `/api/series`, `/api/alerts`, `/api/hosts`, `/api/ports`, `/api/flows`, `/api/rules`,
`/api/logs`, `/api/report`, `/api/export.csv`. POST `/api/rule`, `/api/blacklist`. With a token configured, send
`Authorization: Bearer <token>`. Non-loopback binding requires a token of 16+ characters. The server is plain HTTP:
use localhost, an SSH tunnel, or a TLS reverse proxy.

## Code layout

`src/packetguard.c` (entry point + CLI), `src/*.inc` (state, logging/config, telemetry, detection, decoding, API, HTTP, demo;
one translation unit so shared state stays file-static), `src/advanced.c` (Aho-Corasick, CIDR, IPv6, TCP reassembly,
metadata), `web/` (dashboard, embedded at build time), `tests/` (unit, regression, security, fuzz, evaluation).

## Verification status (v2.0.0)

Built with `-Wall -Wextra -Wpedantic -Werror` against real libpcap 1.10 on Ubuntu x86-64. Passing: regression suite
(16 rules), security tests (token, Host check, slow clients, 20,000 malformed packets), IPv6/stream/parser tests,
collision-free IPv6 test, ASan+UBSan suite, live-mode and dashboard smoke test. `make eval`: TP=1 TN=1 FP=0 FN=0 on
**synthetic** traffic only. Not yet done: a systemd run on real hardware (the unit was fixed after a user report), ARM64/Raspberry Pi hardware run (CI is configured), throughput/packet-loss
benchmarks, evaluation on real labelled datasets (see `tests/BENCHMARKS.md`), independent penetration test.

## Known limits (honest)

Not a replacement for Suricata/Zeek: no IP fragment reassembly, no full TCP normalisation (4 KiB window, 4-segment
reorder queue), no TLS decryption, byte-string signatures only, IPv6 fragment anomalies not checked. Brute-force and DNS
tunnelling alerts are heuristics. Evidence PCAPs may contain sensitive data: protect `logs/`.

## Upgrading from the ARIDS-C test build

The service, binary, folder and user were renamed (`packetguard2`, `/opt/packetguard2`, user `packetguard`). Remove the old one first:
```bash
sudo systemctl disable --now arids-c; sudo rm -f /etc/systemd/system/arids-c.service
sudo systemctl daemon-reload; sudo rm -rf /opt/arids-c; sudo userdel arids
./packetguard.sh install
```
