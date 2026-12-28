# BYPASS CTF 2026-27 Quals - [Forensics] Firefly Radio Silence

| Category | Points | Solved |
|---|---|---|
| Forensics | 150 | 2026-12-26 15:18 KST |

### Description

> A radio recovered from an abandoned Firefly shelter still repeats a series of unfamiliar bursts. At first, the recording sounds like nothing more than interference and static, but someone carefully arranged the transmissions before leaving. Several brief signals recur throughout the recording, suggesting that the damaged audio preserves more of the original message than its appearance would suggest.

<br>

### Analysis

The WAV file is 5MB, but its `data` chunk is 127360 bytes, just 2 seconds of audio. Huh?

Listing every chunk showed `bCFG` and `bDAT` attached at the very end.

![List of WAV chunks](img/01.png)

`bCFG` was the manual. The two channels are mixed with a 2x2 integer matrix, and 16 bursts are sent with 8 kinds of modulation such as FSK and QAM.

96 samples from before the mixing were included, so I could get the matrix with least squares.

I compared the source signal with template waveforms to extract a token, opened `bDAT` with that token, and got another WAV.

The inner WAV is DTMF tones.

Subtracting the right channel from the left showed a different DTMF signal underneath, and its first 16 tones were all different. It is the mapping table from `0` to `F`.

Reading with this table gives 8 packets that start with `DABCA1`.

<br>

### Rabbit Hole

I joined the packets by number, but the overall CRC was wrong and zlib would not decompress either.

![Result of joining with overwriting](img/06.png)

Pieces 1 and 4 each had two copies, and every copy passed its own CRC. Instead of overwriting with the later one, I checked the overall CRC for each combination, and got a text starting with `DISPATCH-...`.

This text was not the flag but the first key for opening the `nARC` chunk. There are 16 records with two puzzles each, and the answers have to be right for the next record to open.

In number 15, Chirp Alphabet, I compared the recording directly with the pilot waveforms and the hash was wrong.

The starting phase of the recording differs for each symbol, so I dropped the phase and compared only the frequency slope, and it matched.

![Two ways of comparing the chirps](img/07.png)

<br>

### Exploit

First, get the token and extract the inner WAV.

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

Read the packets from the difference signal.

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
print('candidates per piece',{i:len(parts[i]) for i in sorted(parts)},'/',tot)
# ...
hit=[b''.join(c) for c in itertools.product(*(parts[i] for i in range(tot))) if zlib.crc32(b''.join(c))==sc]
assert len(hit)==1;msg=zlib.decompress(hit[0]).decode();print('stream crc match, text:',repr(msg));open('work/dispatch.txt','w',encoding='utf8',newline='').write(msg)
```

Each record is a SHAKE256 XOR keyed with the previous answers. I registered a solver function for each puzzle and ran them in order. They are long, so only two of the 32 are shown: the chirp one that compares only the slope, and one that separates polynomials whose pairs are mixed. `J` pulls out the observation JSON and `ck` checks the SHA256 of the answer. `gaussp` solves simultaneous equations mod p.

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
    j=J(r)['observations.json'];A=j['alphabet'];P,X=(np.array(j[k],float) for k in('pilot','recording'));N=len(P)//len(A);assert N*len(A)==len(P) and len(X)%N==0;print('  symbol length',N)
    t=np.arange(N)/N;W=np.array([np.exp(-2j*np.pi*(14*t+a*t*t/2)) for a in range(-16,17)])   # the starting phase differs per symbol in the recording, so only look at the magnitude
    f=lambda x:np.abs(x.reshape(-1,N)@W.T).argmax(1).tolist();p=f(P);assert len(set(p))==len(A)
    return ck(''.join(A[p.index(q)] for q in f(X)),j)
@sol('Parity Cathedral: Twin Choirs')
def _(r):
    import random
    j=J(r)['paired-shares.json'];p=j['modulus'];n=j['degree_each']+1;R=[(q['x'],*q['unordered_pair']) for q in j['rows'] if q.get('unordered_pair')];rnd=random.Random(1);ev=lambda c,x:sum(v*pow(x,k,p) for k,v in enumerate(c))%p
    fit=lambda P,m:gaussp([[pow(x,k,p) for k in range(m)] for x,_ in P],[y for _,y in P],p)
    while 1:   # the sum is a degree 7 polynomial that does not depend on the order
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

Solving the last record, number 17, gives a single string.

![The run that printed the flag](img/08.png)

flag is

***BYPASS_CTF{7h3_57471c_l34rn3d_70_51n9}***
