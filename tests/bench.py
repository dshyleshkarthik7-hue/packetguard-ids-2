import struct,subprocess,tempfile,time
d=tempfile.mkdtemp(); N=1000000
with open(d+'/b.pcap','wb') as f:
    f.write(struct.pack('<IHHiIII',0xa1b2c3d4,2,4,0,0,65535,1))
    for i in range(N):
        ip=struct.pack('>BBHHHBBH4B4B',0x45,0,40,1,0,64,6,0,10,0,i%4,i%250+1,10,0,9,9)
        p=b'\2'*12+b'\x08\0'+ip+struct.pack('>HHIIBBHHH',1024+i%5000,443,0,0,0x50,0x10,100,0,0)
        f.write(struct.pack('<IIII',1000+i//10000,0,len(p),len(p))+p)
t=time.time(); out=subprocess.run(['./packetguard2','-r',d+'/b.pcap','-x','-n','-q','-d',d],check=True,capture_output=True,text=True).stdout
assert f'Packets {N} ' in out, out
print(f'{N/(time.time()-t):,.0f} packets/s (offline replay, small TCP packets)')
