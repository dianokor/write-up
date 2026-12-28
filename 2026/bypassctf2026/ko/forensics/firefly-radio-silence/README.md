# BYPASS CTF 2026-27 Quals - [Forensics] Firefly Radio Silence

| 분야 | 점수 | 풀이 |
|---|---|---|
| Forensics | 150 | 2026-12-26 15:18 KST |

### Description

> A radio recovered from an abandoned Firefly shelter still repeats a series of unfamiliar bursts. At first, the recording sounds like nothing more than interference and static, but someone carefully arranged the transmissions before leaving. Several brief signals recur throughout the recording, suggesting that the damaged audio preserves more of the original message than its appearance would suggest.

<br>

### Analysis

WAV 파일이 5MB인데 `data` 청크는 127360바이트, 2초 분량뿐이다. 음?

청크를 전부 나열해보니 `bCFG`와 `bDAT`가 맨뒤에 붙어있다.

![WAV 청크 목록](img/01.png)

`bCFG`는 설명서였다. 두 채널은 2x2 정수 행렬로 섞여있고, FSK, QAM 같은 변조 8종으로 burst 16개를 보낸다.

섞기 전 샘플 96개가 같이 들어있어서 최소제곱으로 행렬을 구할수 있었다.

원본 신호를 견본 파형과 비교해 토큰을 뽑고 그 토큰으로 `bDAT`를 열어보니 또 WAV가 나왔다.

안쪽 WAV는 DTMF 소리다.

왼쪽에서 오른쪽을 뺀 신호를 보니 다른 DTMF가 깔려있고, 맨앞 16음이 전부 달랐다. `0`부터 `F`까지의 대응표다.

이 표로 읽으면 `DABCA1`로 시작하는 패킷 8개가 나온다.

<br>

### 삽질

패킷을 번호대로 이어 붙였더니 전체 CRC가 틀리고 zlib도 풀리지 않았다.

![덮어써서 이어 붙인 결과](img/06.png)

1번과 4번 조각은 각자 CRC까지 맞는 것이 두 벌씩 있었다. 나중 것으로 덮어쓰지 않고 조합마다 전체 CRC를 확인하니 `DISPATCH-...`로 시작하는 글이 나왔다.

이 글은 플래그가 아니라 `nARC`청크를 여는 첫 키였다. 레코드 16개에 문제가 두개씩 들어있고, 답을 맞혀야 다음 레코드가 열린다.

15번 Chirp Alphabet에서 녹음을 pilot 파형과 그대로 비교했더니 해시가 틀렸다.

녹음은 기호마다 시작위상이 달라서 위상은 버리고 주파수 기울기만 비교하니 맞았다.

![chirp 비교 방식 두 가지](img/07.png)

<br>

### Exploit

먼저 토큰을 구해 안쪽 WAV를 꺼낸다.

```python
b=open(sys.argv[1],'rb').read()
pcm=np.frombuffer(b[44:44+127360],'<i2').reshape(-1,2).astype(float)
n=struct.unpack('<I',b[127408:127412])[0];cfg=json.loads(b[127412:127412+n]);sig=cfg['signal']
P=np.array(sig['calibration'],float)
M=np.rint(np.linalg.lstsq(P,pcm[:96],rcond=None)[0].T);print('mix',M.tolist())
src=(np.linalg.inv(M)@pcm.T)[0]
def tpl(mode,k,N):
    t=np.arange(N)/N;c=np.floor(16*t).astype(int);s,co,pi=np.sin,np.cos,np.pi
    if mode=='FSK':return s(2*pi*(k+2)*t)
    if mode=='QAM':return ((2*(k//4)-3)*s(10*pi*t)+(2*(k%4)-3)*co(10*pi*t))/6
    if mode=='WALSH':return np.array([1-2*(bin(k&x).count('1')&1) for x in c],float)
    if mode=='PPM':return (c==k)*1.
    if mode=='MULTI':return sum((1 if k>>j&1 else -1)*s(2*pi*(j+3)*t) for j in range(4))/4
    if mode=='PWM':return np.where(c<=k,1.,-1.)
    if mode=='PSK':return s(12*pi*t+2*pi*k/16)
    if mode=='CHIRP':return s(2*pi*(3*t+(k+1)*t*t/2))
tok=b''
for B in sig['bursts']:
    N=B['symbol_frames'];x=src[slice(*B['frames'])].reshape(-1,N)
    T=np.array([1600*tpl(B['mode'],k,N) for k in range(16)])
    S=((x[:,None]-T)**2).mean(2).argmin(1).tolist();res=((x-T[S])**2).mean()**.5
    ab=[(a,c) for a in range(1,16,2) for c in range(16) if all((a*t+c)%16==y for t,y in zip(B['training'],S))]
    assert len(ab)==1,(B,S,ab);a,c=ab[0];inv=pow(a,-1,16);d=[(y-c)*inv%16 for y in S[4:]]
    h=bytes(16*u+v for u,v in zip(d[::2],d[1::2]));tok+=h
    print(f"{B['number']:2} {B['mode']:6} a={a:2} b={c:2} rms={res:6.1f} {h.hex()}")
tok=tok.hex();print('token',tok)
A=cfg['archive'];ct=b[131332:131332+4924151];k=hashlib.sha256(tok.encode()).digest();nn=bytes.fromhex(A['nonce'])
st=b''.join(hmac.new(k,nn+struct.pack('>I',i),hashlib.sha256).digest() for i in range(len(ct)//32+1))[:len(ct)]
pt=zlib.decompress((int.from_bytes(ct,'big')^int.from_bytes(st,'big')).to_bytes(len(ct),'big'))
print('sha256',hashlib.sha256(pt).hexdigest()==A['sha256'],len(pt),pt[:16]);open('work/inner.wav','wb').write(pt)
```

차이 신호에서 패킷을 읽는다.

```python
b=open(sys.argv[1],'rb').read();a=np.frombuffer(b[308:308+1685720],'<i2').reshape(-1,2).astype(float);d=a[:,0]-a[:,1]
F=[697,770,852,941,1209,1336,1477,1633];K="123A456B789C*0#D"
W=160;E=np.exp(-2j*np.pi*np.outer(F,np.arange(W)/8000))*np.hanning(W)
quiet=np.sqrt((d[:len(d)//40*40].reshape(-1,40)**2).mean(1))<150
segs=[];on=None
for i,q in enumerate([*quiet,True]):
    if not q and on is None:on=i
    if q and on is not None:
        if i-on>50:segs.append((on*40,i*40))
        on=None
def runs(s,e):
    pos=np.arange(s,e-W,10);P=np.abs(np.stack([d[p:p+W] for p in pos])@E.T);o=[]
    for r,c in zip(P[:,:4].argmax(1),P[:,4:].argmax(1)):
        k=K[4*r+c]
        if o and o[-1][0]==k:o[-1][1]+=10
        else:o.append([k,10])
    return [(k,n) for k,n in o if n>=60]
pilot=[k for k,n in runs(*segs[0])];assert len(set(pilot))==16;H={k:'%X'%i for i,k in enumerate(pilot)};print('pilot',''.join(pilot))
def digits(R,p):
    o=''
    for i,(k,n) in enumerate(R):
        if i==0:n+=60
        m=min(range(1,9),key=lambda m:abs(sum((480,600)[(p+j)%2] for j in range(m))-n));o+=H[k]*m;p+=m
    return o
def fix(c):
    p=0
    for i in range(7):
        if c[i]:p^=i+1
    if p:c=c[:];c[p-1]^=1
    return c[2]<<3|c[4]<<2|c[5]<<1|c[6]
parts={};allruns=[runs(*s) for s in segs[1:]]
for R in allruns:
    ok=None
    for p in(0,1):
        s=digits(R,p)
        if not s.startswith('DABCA1'):continue
        for L in{int(s[6:9],16)}:
            nb=L*14;bits=[int(x) for h in s[9:9+-(-nb//4)] for x in f'{int(h,16):04b}'][:nb]
            if len(bits)<nb:continue
            n=2*L;cw=[bits[i::n] for i in range(n)];by=[fix(c) for c in cw];by=bytes(16*x+y for x,y in zip(by[::2],by[1::2]))
            if zlib.crc32(by[:-4])==struct.unpack('>I',by[-4:])[0]:ok=by
    print(len(R),s[:9],len(s),ok and ok.hex())
    if ok:parts.setdefault(ok[2],[]).append(ok[9:9+ok[8]]);tot,sc=ok[3],struct.unpack('>I',ok[4:8])[0]
print('조각별 후보 수',{i:len(parts[i]) for i in sorted(parts)},'/',tot)
# ...
hit=[b''.join(c) for c in itertools.product(*(parts[i] for i in range(tot))) if zlib.crc32(b''.join(c))==sc]
assert len(hit)==1;msg=zlib.decompress(hit[0]).decode();print('stream crc 일치, 글:',repr(msg));open('work/dispatch.txt','w',encoding='utf8',newline='').write(msg)
```

레코드는 앞 답을 키로 하는 SHAKE256 XOR이다. 문제마다 푸는 함수를 등록해두고 순서대로 돌렸다. 길어서 32개 중 두 개만 옮긴다. 기울기만 비교하는 chirp와, 짝이 섞인 다항식을 분리하는 문제다. `J`는 관측값 JSON을 꺼내고 `ck`는 답의 SHA256을 확인한다. `gaussp`는 mod p 연립방정식을 푼다.

```python
def load(p='work/inner.wav'):
    b=open(p,'rb').read();c=b[1686542:1686542+3310784]
    n=bytes((x&15)<<4|y&15 for x,y in zip(c[0::4],c[2::4]));recs=[];i=0
    while i+4<=len(n):
        l=struct.unpack('<I',n[i:i+4])[0]
        if not l or i+4+l>len(n):break
        recs.append(n[i+4:i+4+l]);i+=4+l
    return recs
def opn(recs,k,prev):
    ct=recs[k-1];s=hashlib.shake_256(b'QB'+struct.pack('>I',k)+prev.encode()).digest(len(ct))
    p=zlib.decompress(bytes(x^y for x,y in zip(ct,s)));assert p[:4]==b'NRC4';i=4;o=[]
    while i<len(p):
        l=struct.unpack('<I',p[i:i+4])[0];o.append(json.loads(p[i+4:i+4+l]));i+=4+l
    return o
# ...
@sol('Chirp Alphabet')
def _(r):
    import numpy as np
    j=J(r)['observations.json'];A=j['alphabet'];P,X=(np.array(j[k],float) for k in('pilot','recording'));N=len(P)//len(A);assert N*len(A)==len(P) and len(X)%N==0;print('  기호 길이',N)
    t=np.arange(N)/N;W=np.array([np.exp(-2j*np.pi*(14*t+a*t*t/2)) for a in range(-16,17)])   # 기록은 기호마다 시작 위상이 달라 크기만 본다
    f=lambda x:np.abs(x.reshape(-1,N)@W.T).argmax(1).tolist();p=f(P);assert len(set(p))==len(A)
    return ck(''.join(A[p.index(q)] for q in f(X)),j)
@sol('Parity Cathedral: Twin Choirs')
def _(r):
    import random
    j=J(r)['paired-shares.json'];p=j['modulus'];n=j['degree_each']+1;R=[(q['x'],*q['unordered_pair']) for q in j['rows'] if q.get('unordered_pair')];rnd=random.Random(1);ev=lambda c,x:sum(v*pow(x,k,p) for k,v in enumerate(c))%p
    fit=lambda P,m:gaussp([[pow(x,k,p) for k in range(m)] for x,_ in P],[y for _,y in P],p)
    while 1:   # 합은 순서와 상관없는 7차식이다
        s=fit([(x,a+b) for x,a,b in rnd.sample(R,n)],n);bad=[x for x,a,b in R if ev(s,x)!=(a+b)%p]
        if len(bad)<=j['bad_pairs']:break
    G=[q for q in R if q[0] not in bad];m=fit([(x,a*b) for x,a,b in G],2*n-1);assert m
    D=[(sum(s[i]*s[k-i] for i in range(n) if 0<=k-i<n)-4*m[k])%p for k in range(2*n-1)]   # (f-g)^2
    r0=next(v for v in range(p) if v*v%p==D[-1]);d=[0]*n;d[-1]=r0
    for k in range(n-2,-1,-1):d[k]=(D[k+n-1]-sum(d[i]*d[k+n-1-i] for i in range(k+1,n-1)))*pow(2*r0,-1,p)%p
    h=pow(2,-1,p);f=[(a+b)*h%p for a,b in zip(s,d)];g=[(a-b)*h%p for a,b in zip(s,d)];assert all({ev(f,x),ev(g,x)}=={a,b} for x,a,b in G)
    return '|'.join(','.join(map(str,v)) for v in (*sorted((f,g)),sorted(bad)))
# ...
if __name__=='__main__':
    R=load();prev=open('work/dispatch.txt',encoding='utf8',newline='').read()
    for k in range(1,len(R)):
        a=[]
        for x in opn(R,k,prev):
            a.append(S[x['record']](x));print(f"{k:2} {x['record']}: {a[-1][:50]}{'...' if len(a[-1])>50 else ''}",flush=True)
        prev='\n'.join(a)
    k=len(R);ks=hashlib.shake_256(b'QB'+k.to_bytes(4,'big')+prev.encode()).digest(len(R[-1]))
    print(k,'terminal:',zlib.decompress(bytes(x^y for x,y in zip(R[-1],ks))).decode())
```

마지막 17번 레코드를 풀면 문자열 하나가 나온다.

![플래그가 나온 실행](img/08.png)

flag is

***BYPASS_CTF{7h3_57471c_l34rn3d_70_51n9}***
