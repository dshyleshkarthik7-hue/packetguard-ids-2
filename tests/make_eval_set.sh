#!/bin/sh
# Builds a SYNTHETIC labelled corpus and evaluates it. This is a regression smoke test, NOT a real-world accuracy claim.
set -e
BIN=${PACKETGUARD_BIN:-./packetguard2}
D=${1:-build/eval}
mkdir -p "$D"
${CC:-cc} -O1 -o tests/gen_pcap tests/gen_pcap.c
./tests/gen_pcap "$D/benign.pcap" benign
./tests/gen_pcap "$D/malicious.pcap" malicious
printf 'pcap,label\nbenign.pcap,benign\nmalicious.pcap,malicious\n' > "$D/manifest.csv"
python3 tests/evaluate.py --manifest "$D/manifest.csv" --bin "$BIN" --json-out "$D/report.json"
