# BYPASS CTF 2026-27 Quals - [Forensics] WLF Courier Intercept

| Category | Points | Solved |
|---|---|---|
| Forensics | 100 | 2026-12-26 15:07 KST |

### Description

> A field unit near a Seattle roadblock recorded fragments of a WLF courier's last communication. Several copies of the transmissions survived, including messages from earlier sessions and material that arrived out of sequence. Follow the genuine exchange until the courier's concealed dispatch can be reconstructed.

<br>

### Analysis

There are 712 packets, all UDP, but tshark shows 491 of them only as `data`. They are cut-up IP fragments.

![Protocol statistics](img/01.png)

Grouping them by source and IP ID and joining them in offset order gave a manual starting with `WLCCTRL` and 58 `NOTE` pieces.

According to the manual, `WLC4` packets carry the data of 9 streams, 2 bytes at a time. The senders are `192.0.2.2` through `192.0.2.10`.

Each stream has 18 packets, but only 14 have a valid CRC. 4 of those have a different epoch, so they belong to an earlier session, and 10 remain.

The starting number is a value like `65528`, so it wraps to 0 partway through. I ordered them by the number difference modulo 65536.

The 4-byte XOR mask can be computed directly from the plaintext and ciphertext pairs in the manual.

Decrypting the 9 streams and joining them gives the token, and note 1 opened with this token.

![Packet counts per stream and the token](img/02.png)

<br>

### Exploit

This code collects the packets, builds the token and opens the notes.

```python
def pkts(p):
    b=open(p,'rb').read();i=24;n=0
    while i<len(b):
        ts,us,cl,ol=struct.unpack('<IIII',b[i:i+16]);f=b[i+16:i+16+cl];i+=16+cl;ip=f[14:];h=(ip[0]&15)*4;L,ID,fr=struct.unpack('>HHH',ip[2:8])
        yield dict(n=n,us=us,id=ID,mf=fr>>13&1,off=(fr&0x1fff)*8,ttl=ip[8],proto=ip[9],src='.'.join(map(str,ip[12:16])),dst='.'.join(map(str,ip[16:20])),data=ip[h:L],bad=len(ip)<L);n+=1
# ...
G=collections.defaultdict(dict);U=[]
for p in pkts('files/WLF-Courier-Intercept.pcap'):
    if p['mf'] or p['off']:G[p['src'],p['id']][p['off']]=p['data']
    else:U.append(p['data'][8:])
U+=[b''.join(d for _,d in sorted(v.items()))[8:] for v in G.values()]
C=json.loads(next(u for u in U if u.startswith(b'WLCCTRL\0'))[8:])
N={}
for u in U:
    if u[:4]==b'NOTE' and zlib.crc32(u[:-4])==int.from_bytes(u[-4:],'big'):N[int.from_bytes(u[4:8],'big')]=u[8:-4]
raw=b''.join(N[i] for i in sorted(N));assert hashlib.sha256(raw).hexdigest()==C['notebook_sha256'];d=json.loads(raw)
F=[struct.unpack('>4sBHB2sI',u) for u in U if u[:4]==b'WLC4'];ok=[f for f,u in((struct.unpack('>4sBHB2sI',u),u) for u in U if u[:4]==b'WLC4') if zlib.crc32(u[:-4])==f[5]];tok=b'';st=[]
for S in C['streams']:
    mask=collections.Counter(bytes(a^b for a,b in zip(*map(bytes.fromhex,c))) for c in S['calibration']).most_common(1)[0][0];mine=[f for f in ok if f[1]==S['id']];P=collections.defaultdict(set)
    for f in mine:
        i=(f[2]-S['start_sequence'])%65536
        if f[3]==S['epoch'] and 2*i<S['bytes']:P[i].add(bytes(x^mask[(2*i+k)%4] for k,x in enumerate(f[4])))
    hit={b''.join(q) for q in itertools.product(*(P[i] for i in range(S['bytes']//2))) if hashlib.sha256(b''.join(q)).hexdigest()==S['sha256']};assert len(hit)==1,(S['id'],{k:len(v) for k,v in P.items()})
    x=hit.pop();tok+=x;st.append((S['id'],sum(f[1]==S['id'] for f in F),len(mine),sum(f[3]==S['epoch'] for f in mine),x.hex()))
token=tok.hex()
def openpage(p,prev):   # key=SHA256(previous answer+salt), HMAC-SHA256(key, number uint16 | counter uint32) stream
    n=int(p['number']);b=base64.b64decode(p['body']);k=hashlib.sha256(prev.encode()+bytes.fromhex(d['salt'])).digest()
    s=b''.join(hmac.new(k,struct.pack('>HI',n,i),hashlib.sha256).digest() for i in range(len(b)//32+1));t=zlib.decompress(bytes(x^y for x,y in zip(b,s)));assert hashlib.sha256(t).hexdigest()==p['sha256'];return t.decode()
```

Joining the `NOTE` pieces gives 17 locked notes. The answer to each note is the key to the next one.

Every note was a different puzzle, so I wrote a separate function for each and checked the answers by whether the next note's SHA256 matched. All 16 would be too long, so only note 6 (convolutional code) is shown here. It picks the masks by majority vote from the training data and corrects the errors with Viterbi.

```python
def m6(t):
    import zlib
    E={e['name']:e['json'] for e in json.loads(t)['evidence']};c=E['capture.json'];S=[]
    for r in E['known-experiments.json']['training']:
        h=0
        for i,b in enumerate(r['input']):x=(h<<1|int(b))&31;S.append((x,r['output'][3*i:3*i+3]));h=x&15
    par=[bin(i).count('1')&1 for i in range(32)];M=[max((sum(par[x&m]^q==int(o[k]) for x,o in S),m,q) for m in range(1,32) for q in(0,1)) for k in range(3)]
    out=[[par[x&m]^q for _,m,q in M] for x in range(32)];e=c['encoded'];n=len(e)//3;C=[0]+[10**9]*15;B=[]
    for i in range(n):   # Viterbi: the state is the previous 4 bits
        r=[int(v) for v in e[3*i:3*i+3]];D=[10**9]*16;P=[0]*16
        for h in range(16):
            for b in(0,1):
                x=h<<1|b;w=C[h]+sum(a!=v for a,v in zip(out[x],r))
                if w<D[x&15]:D[x&15]=w;P[x&15]=h
        C=D;B.append(P)
    h=0;o=[]
    for P in reversed(B):o.append(h&1);h=P[h]
    o=''.join(map(str,o[::-1]))[:c['payload_bytes']*8];d=int(o,2).to_bytes(len(o)//8,'big');assert zlib.crc32(d[:-4])==int.from_bytes(d[-4:],'big')
    return d[:-4].decode()+'|'+','.join(str(m[1]) for m in M)+'|'+''.join(str(m[2]) for m in M)
# ...
if __name__=='__main__':
    prev=s.token;last=None;print('token',prev[:40]+'...')
    for p in s.d['pages']:
        n=int(p['number']);t=s.openpage(p,prev)
        if n==len(s.d['pages']):print(n,'terminal:',t);break
        if n not in F:last=t;print('== new note',n);break
        with contextlib.redirect_stdout(io.StringIO()):prev=F[n](t)
        print(f"{n:2} hash match, answer: {prev[:70]}{'...' if len(prev)>70 else ''}",flush=True)
```

The last note, number 17, has the flag written in it.

![The run that printed the flag](img/03.png)

flag is

***BYPASS_CTF{7h3_3mp7y_ch4nn3l_r3m41n5}***
