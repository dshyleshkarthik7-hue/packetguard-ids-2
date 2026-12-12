#!/usr/bin/env python3
"""IPv6 end-to-end regression: extension header + TCP signature across segments."""
import json, os, socket, struct, subprocess, tempfile
BIN=os.environ.get('PACKETGUARD_BIN','./packetguard2')
def tcp(seq,flags,payload=b''):
    return struct.pack('!HHIIHHHH',12345,80,seq,0,(5<<12),flags,65535,0,0)+payload
# The struct above uses 9 fields; build the TCP header explicitly to keep offsets obvious.
def seg(seq,flags,payload=b''):
    return struct.pack('!HHIIBBHHH',12345,80,seq,0,0x50,flags,65535,0,0)+payload
def ipv6(payload,next_header=0):
    # One 8-byte Hop-by-Hop header points to TCP.
    ext=bytes([6,0,0,0,0,0,0,0]) if next_header==0 else b''
    body=ext+payload
    ip=struct.pack('!IHBB16s16s',6<<28,len(body),next_header,64,
                   socket.inet_pton(socket.AF_INET6,'2001:db8::10'),
                   socket.inet_pton(socket.AF_INET6,'2001:db8::20'))
    return b'\x02'*12+b'\x86\xdd'+ip+body
with tempfile.TemporaryDirectory() as d:
    os.makedirs(os.path.join(d,'config')); os.makedirs(os.path.join(d,'logs'))
    for f in ('packetguard.conf','patterns.txt','blacklist.txt'):
        open(os.path.join(d,'config',f),'wb').write(open(os.path.join('config',f),'rb').read())
    with open(os.path.join(d,'config','blacklist.txt'),'a') as bl: bl.write('\n2001:db8::/32\n')
    packets=[ipv6(seg(1000,0x02),0),ipv6(seg(1001,0x18,b'union '),0),ipv6(seg(1007,0x18,b'select'),0)]
    path=os.path.join(d,'v6.pcap')
    with open(path,'wb') as f:
        f.write(struct.pack('<IHHiIII',0xa1b2c3d4,2,4,0,0,65535,1))
        for packet in packets:f.write(struct.pack('<IIII',1000,0,len(packet),len(packet))+packet)
    subprocess.run([BIN,'-r',path,'-x','-n','-q','-d',d],check=True,capture_output=True)
    alerts=[json.loads(x) for x in open(os.path.join(d,'logs','alerts.jsonl')) if x.strip()]
    hits=[x for x in alerts if x['rule']=='payload']
    assert hits, f'IPv6 split TCP signature not detected: {alerts}'
    assert hits[0]['src']=='2001:db8::10' and hits[0]['dst']=='2001:db8::20', hits[0]
    assert any(x['rule']=='blacklist' for x in alerts), f'IPv6 CIDR blacklist did not match: {alerts}'
print('PASS IPv6 Hop-by-Hop + split TCP signature + IPv6 CIDR blacklist + address rendering')
