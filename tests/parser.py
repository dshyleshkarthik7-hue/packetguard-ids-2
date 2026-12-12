#!/usr/bin/env python3
"""Regression checks: malformed IPv4 lengths and non-first fragments are inert."""
import os, struct, subprocess, tempfile, json
BIN = os.environ.get('PACKETGUARD_BIN', './packetguard2')

def packet(total_len, frag, tcp_doff=5):
    eth = b'\x02'*12 + b'\x08\x00'
    ip = struct.pack('>BBHHHBBH4s4s', 0x45, 0, total_len, 1, frag, 64, 6, 0,
                     bytes([10,1,1,1]), bytes([10,1,1,2]))
    tcp = struct.pack('>HHIIBBHHH', 1234, 80, 0, 0, tcp_doff << 4, 2, 100, 0, 0)
    return eth + ip + tcp

with tempfile.TemporaryDirectory() as d:
    os.makedirs(os.path.join(d, 'config'))
    for f in ('packetguard.conf', 'patterns.txt', 'blacklist.txt'):
        src = os.path.join('config', f)
        if os.path.exists(src):
            open(os.path.join(d, 'config', f), 'wb').write(open(src, 'rb').read())
    pcap = os.path.join(d, 'malformed.pcap')
    rows = [packet(10, 0), packet(40, 1), packet(40, 0, 4)]
    with open(pcap, 'wb') as f:
        f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for p in rows:
            f.write(struct.pack('<IIII', 1000, 0, len(p), len(p)) + p)
    subprocess.run([BIN, '-r', pcap, '-x', '-n', '-q', '-d', d], check=True, capture_output=True)
    alerts = []
    ap = os.path.join(d, 'logs', 'alerts.jsonl')
    if os.path.exists(ap):
        alerts = [json.loads(x) for x in open(ap) if x.strip()]
    assert not alerts, f'malformed / fragmented TCP unexpectedly alerted: {alerts}'
print('PASS  malformed IPv4 length, non-first fragment, invalid TCP data offset')
