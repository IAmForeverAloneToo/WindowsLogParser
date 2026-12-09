import sys,struct
mft=open(sys.argv[1],'rb').read()
for n in map(int,sys.argv[2:]):
    r=bytearray(mft[n*1024:(n+1)*1024])
    uo,uc=struct.unpack_from('<HH',r,4)
    for i in range(1,uc): r[i*512-2:i*512]=r[uo+2*i:uo+2*i+2]
    off=struct.unpack_from('<H',r,0x14)[0]
    while True:
        t,l=struct.unpack_from('<II',r,off)
        if t==0xffffffff: break
        if t==0x10:
            co=struct.unpack_from('<H',r,off+0x14)[0]
            print(n,[hex(x) for x in struct.unpack_from('<4Q',r,off+co)])
        off+=l
