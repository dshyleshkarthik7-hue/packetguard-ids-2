import json,os,socket,struct,subprocess,tempfile,time
d=tempfile.mkdtemp(); B=os.environ.get('PACKETGUARD_BIN','./packetguard2')
def syn(i,vlan):
    ip=struct.pack('>BBHHHBBH4B4B',0x45,0,40,1,0,64,6,0,10,1,i//250,i%250+1,10,0,0,9)
    tcp=struct.pack('>HHIIBBHHH',1234,80,0,0,0x50,2,100,0,0)
    return b'\2'*12+(b'\x81\0\0\x0a' if vlan else b'')+b'\x08\0'+ip+tcp
with open(d+'/t.pcap','wb') as f:
    f.write(struct.pack('<IHHiIII',0xa1b2c3d4,2,4,0,0,65535,1))
    for i in range(600):
        p=syn(i,True); f.write(struct.pack('<IIII',1000,0,len(p),len(p))+p)
subprocess.run([B,'-r',d+'/t.pcap','-x','-n','-q','-d',d],check=True,capture_output=True)
a=[json.loads(l) for l in open(d+'/logs/alerts.jsonl')]
assert any(x['rule']=='dist_syn' for x in a); print('PASS  VLAN + distributed SYN + JSONL')
assert any(n.startswith('evidence') and os.path.getsize(d+'/logs/'+n)>24 for n in os.listdir(d+'/logs')); print('PASS  evidence pcap')
for t in ('short','replace-with-a-long-random-secret'):
    assert subprocess.run([B,'--demo','-d',d,'-t',t],capture_output=True,timeout=5).returncode==1
print('PASS  weak tokens rejected')
p=subprocess.Popen([B,'--demo','-q','-p','8137','-d',d],stdout=subprocess.DEVNULL,env={**os.environ,'PACKETGUARD_TOKEN':''})
def get(host,path='/healthz',method='GET'):
    s=socket.create_connection(('127.0.0.1',8137),timeout=2)
    s.sendall(f'{method} {path} HTTP/1.1\r\nHost: {host}\r\nX-Requested-With: t\r\n\r\n'.encode()); r=s.recv(64); s.close(); return r.split()[1]
try:
    time.sleep(1)
    assert get('evil.example')==b'403' and get('localhost:8137')==b'200'; print('PASS  host check')
    slow=socket.create_connection(('127.0.0.1',8137)); slow.send(b'G')
    assert get('127.0.0.1')==b'200'; print('PASS  slow client does not block')
    for _ in range(6):
        time.sleep(1)
        try: slow.send(b'a')
        except OSError: break
    slow.settimeout(1); assert slow.recv(1)==b''; print('PASS  slow client dropped')
    assert get('localhost','/api/rule?id=0&threshold=-1','POST')==b'400'
    assert get('localhost','/api/rule?id=0x&threshold=12','POST')==b'400'
    assert get('localhost','/api/rule?id=0&enabled=2','POST')==b'400'
    print('PASS  strict rule parameter validation')
    assert get('localhost','/api/rule?id=0&threshold=123','POST')==b'200'
    assert 'syn_flood=123' in open(d+'/config/packetguard.conf').read(); print('PASS  rule settings saved')
finally: p.terminate(); p.wait()
import random
random.seed(1)
def pcap(path,pkts):
    with open(path,'wb') as f:
        f.write(struct.pack('<IHHiIII',0xa1b2c3d4,2,4,0,0,65535,1))
        for x in pkts: f.write(struct.pack('<IIII',1000,0,len(x),len(x))+x)
bad=[]
for i in range(20000):
    b=bytearray(syn(i%600,i%2))
    for _ in range(random.randint(1,8)): b[random.randrange(12,len(b))]=random.randrange(256)
    bad.append(bytes(b[:random.randint(1,len(b))]) if i%3 else bytes(b)+os.urandom(random.randint(0,80)))
pcap(d+'/bad.pcap',bad)
subprocess.run([B,'-r',d+'/bad.pcap','-x','-n','-q','-d',d],check=True,capture_output=True); print('PASS  20000 malformed packets')
ip=struct.pack('>BBHHHBBH4B4B',0x45,0,60,1,0,64,6,0,10,0,0,9,10,0,0,7)
ftp=b'\2'*12+b'\x08\0'+ip+struct.pack('>HHIIBBHHH',21,4000,0,0,0x50,0x18,100,0,0)+b'530 Login bad.\r\n    '
pcap(d+'/ftp.pcap',[ftp]*5)
subprocess.run([B,'-r',d+'/ftp.pcap','-x','-n','-q','-d',d],check=True,capture_output=True)
assert 'rejected FTP logins' in open(d+'/logs/alerts.jsonl').read(); print('PASS  FTP failed logins')
