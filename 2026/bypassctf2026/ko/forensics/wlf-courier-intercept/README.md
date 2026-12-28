# BYPASS CTF 2026-27 Quals - [Forensics] WLF Courier Intercept

| 분야 | 점수 | 풀이 |
|---|---|---|
| Forensics | 100 | 2026-12-26 15:07 KST |

### Description

> A field unit near a Seattle roadblock recorded fragments of a WLF courier's last communication. Several copies of the transmissions survived, including messages from earlier sessions and material that arrived out of sequence. Follow the genuine exchange until the courier's concealed dispatch can be reconstructed.

<br>

### Analysis

패킷은 712개이고 전부 UDP인데, 491개는 tshark가 `data`로만 보여준다. 잘린 IP 단편이다.

![프로토콜 통계](img/01.png)

출발지와 IP ID로 묶어 오프셋 순서대로 이어 붙이니 `WLCCTRL`로 시작하는 설명서와 `NOTE` 조각 58개가 나왔다.

설명서를 보면 `WLC4` 패킷이 스트림 9개의 데이터를 2바이트씩 나른다. 보낸 곳은 `192.0.2.2`부터 `192.0.2.10`까지다.

스트림마다 패킷이 18개씩인데 CRC가 맞는 것은 14개다. 그중 4개는 epoch가 달라서 예전 세션 것이고, 10개가 남는다.

시작 번호가 `65528` 같은 값이라 중간에 0으로 넘어가버린다. 번호 차이를 65536으로 나눈 나머지로 순서를 잡았다.

4바이트 XOR 마스크는 설명서에 든 평문과 암호문 쌍에서 바로 구할수 있다.

스트림 9개를 풀어 이어 붙인 값이 토큰이고, 이 토큰으로 노트 1이 열렸다.

![스트림별 패킷 수와 토큰](img/02.png)

<br>

### Exploit

패킷을 모아 토큰을 만들고 노트를 여는 코드다.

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
def openpage(p,prev):   # 키=SHA256(앞 답+salt), HMAC-SHA256(키, 번호 uint16 | 카운터 uint32) 스트림
    n=int(p['number']);b=base64.b64decode(p['body']);k=hashlib.sha256(prev.encode()+bytes.fromhex(d['salt'])).digest()
    s=b''.join(hmac.new(k,struct.pack('>HI',n,i),hashlib.sha256).digest() for i in range(len(b)//32+1));t=zlib.decompress(bytes(x^y for x,y in zip(b,s)));assert hashlib.sha256(t).hexdigest()==p['sha256'];return t.decode()
```

`NOTE` 조각을 합치면 잠긴 노트 17장이 나온다. 앞노트의 답이 다음 노트의 키다.

노트마다 문제가 달라서 함수를 따로 만들었고, 다음 노트의 SHA256이 맞는지로 답을 확인했다. 16개를 다 옮기면 길어서 노트 6(길쌈 부호)만 넣는다. 학습 데이터에서 마스크를 다수결로 정하고 비터비로 오류를 고친다.

```python
def m6(t):
    import zlib
    E={e['name']:e['json'] for e in json.loads(t)['evidence']};c=E['capture.json'];S=[]
    for r in E['known-experiments.json']['training']:
        h=0
        for i,b in enumerate(r['input']):x=(h<<1|int(b))&31;S.append((x,r['output'][3*i:3*i+3]));h=x&15
    par=[bin(i).count('1')&1 for i in range(32)];M=[max((sum(par[x&m]^q==int(o[k]) for x,o in S),m,q) for m in range(1,32) for q in(0,1)) for k in range(3)]
    out=[[par[x&m]^q for _,m,q in M] for x in range(32)];e=c['encoded'];n=len(e)//3;C=[0]+[10**9]*15;B=[]
    for i in range(n):   # 비터비: 상태는 앞의 4비트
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
    prev=s.token;last=None;print('토큰',prev[:40]+'...')
    for p in s.d['pages']:
        n=int(p['number']);t=s.openpage(p,prev)
        if n==len(s.d['pages']):print(n,'terminal:',t);break
        if n not in F:last=t;print('== 새 노트',n);break
        with contextlib.redirect_stdout(io.StringIO()):prev=F[n](t)
        print(f"{n:2} 해시 일치, 답: {prev[:70]}{'...' if len(prev)>70 else ''}",flush=True)
```

마지막 17번 노트에 플래그가 적혀있다.

![플래그가 나온 실행](img/03.png)

flag is

***BYPASS_CTF{7h3_3mp7y_ch4nn3l_r3m41n5}***
