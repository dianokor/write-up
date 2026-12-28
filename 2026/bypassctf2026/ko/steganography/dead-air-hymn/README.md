# BYPASS CTF 2026-27 Quals - [Steganography] Dead Air Hymn

| 분야 | 점수 | 풀이 |
|---|---|---|
| Steganography | 200 | 2026-12-26 18:34 KST |

### Description

> A damaged radio in an abandoned safehouse plays a final transmission from the night the evacuation failed.

<br>

### Analysis

WAV 하나를 준다. 청크부터 나눠보니 표준에 없는 `nrly`, `nIDX`, `nARC`가 보인다.

![WAV 청크 목록](img/01.png)

`nrly`에는 DTMF 복조 규격이, `nIDX`에는 `nARC`에 든 암호문 55개를 푸는 규격이 적혀있다.

`nARC`는 샘플마다 하위 4비트만 이으면 된다.

```python
def load(path):
    d=open(path,'rb').read()
    s=d[1686218:1686218+4704852]
    n=[b&15 for b in s[::2]]
    st=bytes(n[i]<<4|n[i+1] for i in range(0,len(n)-1,2))
    p=0;out=[]
    while p+4<=len(st):
        l=struct.unpack('<I',st[p:p+4])[0]
        if p+4+l>len(st): print('bad',p,l);break
        out.append(st[p+4:p+4+l]);p+=4+l
    return out,p,len(st)
```

좌우 채널을 더하고 빼보니 서로 다른 DTMF 두 줄로 갈라졌다.

```python
def fftconvolve(x,w,mode='same'):
    m=len(x)+len(w)-1;N=1<<m.bit_length();y=np.fft.ifft(np.fft.fft(x,N)*np.fft.fft(w,N))[:m];k=(len(w)-1)//2;return y[k:k+len(x)]
# ...
a=np.frombuffer(d[308:308+1685396],'<i2').reshape(-1,2).astype(float)
S={'M':(a[:,0]+a[:,1])/2,'S':(a[:,0]-a[:,1])/2}
F=[697,770,852,941,1209,1336,1477,1633.]
n=np.arange(len(a)); w=np.hanning(202)[1:-1]; w/=w.sum()/2
def env(x): return np.array([abs(fftconvolve(x*np.exp(-2j*np.pi*f*n/8000),w,'same')) for f in F])
```

`sym`은 한 구간에서 가장 센 낮은 음과 높은 음을 골라 번호로 바꾼다.

```python
E={k:env(x) for k,x in S.items()}
# ...
def sym(k,p,q):
    e=E[k][:,int(p+110):int(q-110)].mean(1)
    lo,hi=np.sort(e[:4]),np.sort(e[4:])
    return int(e[:4].argmax()*4+e[4:].argmax()), min(lo[-1]/lo[-2],hi[-1]/hi[-2])
```

![합과 차의 복조 결과](img/02.png)

`L-R` 쪽만 파일럿 16개가 전부 다르고 sync `DABCA1`이 나온다.

이 파일럿으로 톤과 16진수의 대응표를 만들었다.

`demod()`는 심볼의 경계를 맞춰 파일럿 구간과 패킷 구간을 돌려준다.

```python
def hexs():
    pil,b=demod();ps=[sym('S',*z)[0] for z in pil];m={s:'%X'%i for i,s in enumerate(ps)}
    return ''.join(m[sym('S',*z)[0]] for z in b[3])
```

Hamming(7,4)를 고치고 패킷을 이어 zlib을 푸니 첫 열쇠가 나왔다.

```python
def ham(c):
    c=list(c);s=(c[0]^c[2]^c[4]^c[6])|(c[1]^c[2]^c[5]^c[6])<<1|(c[3]^c[4]^c[5]^c[6])<<2
    if s:c[s-1]^=1
    return c[2]<<3|c[4]<<2|c[5]<<1|c[6],bool(s)
# ...
def packets(h,log=print):
    got={}
    for x in re.finditer('DABCA1',h):
        n=int(h[x.end():x.end()+3],16);cw=2*n;nh=-(-cw*7//4)
        body=h[x.end()+3:x.end()+3+nh]
        bits=[int(c) for c in ''.join(f'{int(y,16):04b}' for y in body)]
        if len(bits)<cw*7: log('short',n);bits+=[0]*(cw*7-len(bits))
        nib=[ham([bits[j*cw+i] for j in range(7)]) for i in range(cw)]
        r=bytes(nib[i][0]<<4|nib[i+1][0] for i in range(0,cw,2))
        ok=zlib.crc32(r[:-4])==struct.unpack('>I',r[-4:])[0]
        log(x.start(),n,r.hex(),'fixed',sum(z[1] for z in nib),'CRC',ok)
        if ok: got[r[2]]=(r[3],r[4:8],r[9:9+r[8]])
    return got
def dispatch(log=print):
    g=packets(hexs(),log);t=next(iter(g.values()))[0]
    log('have',sorted(g),'of',t)
    s=b''.join(g[i][2] for i in sorted(g));crc=next(iter(g.values()))[1]
    log('stream crc',zlib.crc32(s)==struct.unpack('>I',crc)[0]);return zlib.decompress(s)
```

![dispatch 복원](img/05.png)

<br>

### 삽질

4번 패킷이 두 개인데 둘 다 CRC가 맞았다.

전체 `stream_crc`까지 맞는 패킷은 뒤의 것뿐이었다.

24단계에서는 런을 문자 반복으로 읽어 조각 16개 중 6개만 풀렸다.

MTF 인덱스의 반복으로 읽어야한다.

```python
b=base64.b64decode(z['base64']);crc=int.from_bytes(b[:4],'big');n=int.from_bytes(b[4:6],'big');par=b[6];t=T[:];s=[]
try:
    for i in range(7,len(b),2):
        k,x=b[i],b[i+1];assert k
        for _ in range(k): ch=t.pop(x);t.insert(0,ch);s.append(ch)
    assert len(s)==n
# ...
```

35단계 처프는 파일럿 파형과 바로 비교했더니 해시가 틀렸다.

기울기별로 dechirp 해서 크기를 비교하니 맞았다.

`shapick`은 후보 중에 해시가 맞는 것을 고른다.

```python
o=obs(r);A=o['alphabet'];n=len(o['pilot'])//len(A);P=np.array(o['pilot'],float).reshape(-1,n);T=np.array(o['recording'],float).reshape(-1,n);t=np.arange(n);out=[]
for N in (n,o['nominal_samples']):
    for den in (2,1):
        K=np.arange(-16,17);R=np.exp(-2j*np.pi*(14*t/N+K[:,None]*t*t/(den*N*N)))
        f=lambda X:abs(X@R.T)/np.linalg.norm(X,axis=1)[:,None]/np.sqrt(n/2)
        a=f(P);b=f(T);p=a.argmax(1);q=b.argmax(1);print(N,den,'distinct',len(set(p)),'score',a.max(1).mean().round(3),b.max(1).mean().round(3),b.max(1).min().round(3))
        M={int(k):A[i] for i,k in enumerate(p)};out.append(''.join(M.get(int(k),'?') for k in q))
print(out);return shapick(o,out)
```

<br>

### Exploit

암호문을 풀면 매번 퍼즐 두개가 나온다.

답 두 개를 줄바꿈으로 이은 값이 다음 암호문의 열쇠다.

```python
def dec(seq,prev):
    c=C[seq-1];k=hashlib.shake_256(b'DH'+struct.pack('>I',seq)+prev).digest(len(c))
    return zlib.decompress(bytes(a^b for a,b in zip(c,k)))
```

답이 틀리면 다음 zlib이 풀리지 않으므로 단계마다 검증할수 있다.

54단계를 퍼즐별 함수로 풀었다. 1단계의 조각 맞추기는 exact cover이다.

```python
S={}
def rec(n):
    def f(g): S[n]=g; return g
    return f
def obs(r,i=0):
    o=r['observations'][i]; return o.get('json',o)
# ...
def exact_cover(cols_needed,rows):
    # rows: {rid:set(cols)}; returns up to 2 solutions
    X={c:set() for c in cols_needed}
    for r,cs in rows.items():
        for c in cs: X[c].add(r)
    sols=[]
    def sel(r):
        out=[]
        for j in rows[r]:
            for i in X[j]:
                for k in rows[i]:
                    if k!=j: X[k].remove(i)
            out.append(X.pop(j))
        return out
    def des(r,out):
        for j in reversed(rows[r]):
            X[j]=out.pop()
            for i in X[j]:
                for k in rows[i]:
                    if k!=j: X[k].add(i)
    def go(s):
        if not X: sols.append(list(s)); return
        c=min(X,key=lambda c:len(X[c]))
        for r in list(X[c]):
            s.append(r);o=sel(r);go(s);des(r,o);s.pop()
            if len(sols)>1:return
    go([]);return sols

@rec('Polyform Foundry')
def _(r):
    o=obs(r);W,H=o['width'],o['height'];holes={tuple(h) for h in o['holes']}
    cells={(x,y) for x in range(W) for y in range(H)}-holes
    rows={}
    for p,sh in o['pieces'].items():
        seen=set()
        for t in range(8):
            q=[tuple(c) for c in sh]
            if t&4:q=[(-x,y) for x,y in q]
            for _ in range(t&3): q=[(-y,x) for x,y in q]
            ax,ay=o['anchors'][p]
            for cx,cy in q:
                pl=frozenset((x-cx+ax,y-cy+ay) for x,y in q)
                if pl<=cells: seen.add(pl)
        for pl in seen: rows[(p,pl)]=[('P',p)]+list(pl)
    s=exact_cover([('P',p) for p in o['pieces']]+list(cells),rows)
    assert len(s)==1,len(s)
    d=dict(s[0])
    return ['|'.join(p+':'+','.join('%d.%d'%c for c in sorted(d[p],key=k)) for p in sorted(d)) for k in (lambda c:(c[1],c[0]),lambda c:c)]
```

같은 1단계의 다른 퍼즐은 틀린 행이 섞인 식이다. 무작위로 뽑아 풀고 맞는 행이 충분한지 세었다.

```python
def ransac(X,y,k,need,bound=None,iters=20000,seed=1):
    rng=np.random.default_rng(seed);n=len(y)
    for _ in range(iters):
        i=rng.choice(n,k,replace=False)
        try:c=np.linalg.solve(X[i],y[i])
        except np.linalg.LinAlgError: continue
        c=np.round(c)
        if bound and abs(c).max()>bound: continue
        good=X@c==y
        if good.sum()>=need: return c.astype(int),good
@rec('Interaction Ghost')
def _(r):
    o=obs(r);F=np.array([z['features'] for z in o['rows']],float);y=np.array([z['output'] for z in o['rows']],float)
    out=[]
    for i,j in itertools.combinations(range(o['features']),2):
        X=np.c_[np.ones(len(y)),F,F[:,i]*F[:,j]]
        z=ransac(X,y,X.shape[1],len(y)-o['corrupt_rows'],o['bound'],3000)
        if z: out.append('%d,%d|%s|%s'%(i,j,','.join(map(str,z[0])),','.join(sorted(o['rows'][t]['id'] for t in range(len(y)) if not z[1][t]))))
    assert len(out)==1,out
    return out[0]
```

전체는 아래처럼 이어 돌렸다. `parse`는 퍼즐을 나누고, `one`은 퍼즐 하나를 시간 제한을 두고 푼다.

```python
prev=D
for seq in range(1,56):
    p=dec(seq,prev);open('s%02d.bin'%seq,'wb').write(p)
    if seq==55: print('TERMINAL',p);return
    R=parse(p)
    if str(seq) in cache: prev=cache[str(seq)].encode();continue
    key=lambda r:hashlib.sha256((r['record']+json.dumps(r['observations'])).encode()).hexdigest()
    miss=[r['record'] for r in R if r['record'] not in solvers.S]
    todo=[r for r in R if r['record'] in solvers.S and key(r) not in part]
    with Pool(min(8,max(1,len(todo)))) as P:
        for r,(a,t,log) in zip(todo,P.imap(one,todo)):
            print(seq,r['record'],t,a and [x[:200] for x in a],flush=True)
            if a is None: print(log)
            else: part[key(r)]=a
    # ...
    for c in itertools.product(*[part[key(r)] for r in R]):
        q='\n'.join(c).encode()
        try: dec(seq+1,q);break
        except Exception: pass
    else: print('stage',seq,'NO KEY');return
    cache[str(seq)]=q.decode();json.dump(cache,open('answers.json','w'));prev=q;print('stage',seq,'solved',flush=True)
```

![플래그가 나온 실행](img/06.png)

flag is

***BYPASS_CTF{dead_air_hymn_1d946854842a069aa56e4dec90da72fb}***
