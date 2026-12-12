#!/bin/sh
# End-to-end test: synthesise a pcap with known attacks, replay it, assert every rule fires.
set -e
BIN=${PACKETGUARD_BIN:-./packetguard2}
${CC:-cc} -O1 -o tests/gen_pcap tests/gen_pcap.c
T=$(mktemp -d); mkdir -p "$T/config"; cp config/* "$T/config/"
./tests/gen_pcap "$T/t.pcap"
"$BIN" -r "$T/t.pcap" -x -n -q -d "$T" > "$T/out.txt"
fail=0
for r in "SYN Flood" "Port Scan" "TCP NULL Scan" "XMAS Scan" "TCP FIN Scan" "Invalid TCP Flags" "ICMP Flood" "UDP Flood" \
         "Blacklisted IP" "Suspicious Payload" "Brute Force" "Cleartext Service" "ARP Spoofing" "DNS Tunnelling" "LAND Attack" "Fragment Anomaly"; do
  if grep -q "\] $r |" "$T/logs/ids.log"; then echo "PASS  $r"; else echo "FAIL  $r"; fail=1; fi
done
# benign hosts must not raise anything
if grep -q "192.168.1.3[0-9] ->" "$T/logs/ids.log"; then echo "FAIL  false positive on benign traffic"; fail=1; else echo "PASS  no false positives"; fi
rm -rf "$T"; [ $fail = 0 ] && echo "ALL TESTS PASSED" || { echo "TESTS FAILED"; exit 1; }
