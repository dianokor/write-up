# BYPASS CTF 2026-27 Quals - [Steganography] Dead Air Hymn

| Category | Points | Solved |
|---|---|---|
| Steganography | 200 | 2026-12-26 18:34 KST |

### Description

> A damaged radio in an abandoned safehouse plays a final transmission from the night the evacuation failed.

<br>

### Analysis

We get a single WAV. I split it into chunks first, and there are three non-standard ones: `nrly`, `nIDX` and `nARC`.

![WAV chunk list](img/01.png)

`nrly` holds the DTMF demodulation spec, and `nIDX` holds the spec for decrypting the 55 ciphertexts inside `nARC`.

For `nARC`, joining the low 4 bits of each sample is enough.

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

Adding and subtracting the left and right channels gave two different DTMF lines.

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

`sym` picks the strongest low tone and the strongest high tone in a segment and turns them into a number.

```python
E={k:env(x) for k,x in S.items()}
# ...
def sym(k,p,q):
    e=E[k][:,int(p+110):int(q-110)].mean(1)
    lo,hi=np.sort(e[:4]),np.sort(e[4:])
    return int(e[:4].argmax()*4+e[4:].argmax()), min(lo[-1]/lo[-2],hi[-1]/hi[-2])
```

![Demodulation of the sum and the difference](img/02.png)

Only on the `L-R` side are all 16 pilots different, and the sync `DABCA1` shows up there.

From these pilots I built the table that maps tones to hex digits.

`demod()` aligns the symbol boundaries and returns the pilot segments and the packet segments.

```python
def hexs():
    pil,b=demod();ps=[sym('S',*z)[0] for z in pil];m={s:'%X'%i for i,s in enumerate(ps)}
    return ''.join(m[sym('S',*z)[0]] for z in b[3])
```

I corrected the Hamming(7,4) code, joined the packets and inflated the zlib, and the first key came out.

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

![Recovering the dispatch](img/05.png)

<br>

### Rabbit Hole

There are two copies of packet 4, and both had a valid CRC.

Only the later one also matched the overall `stream_crc`.

At stage 24 I read the runs as repeated characters, and only 6 of the 16 fragments decoded.

They have to be read as repeats of the MTF index.

```python
b=base64.b64decode(z['base64']);crc=int.from_bytes(b[:4],'big');n=int.from_bytes(b[4:6],'big');par=b[6];t=T[:];s=[]
try:
    for i in range(7,len(b),2):
        k,x=b[i],b[i+1];assert k
        for _ in range(k): ch=t.pop(x);t.insert(0,ch);s.append(ch)
    assert len(s)==n
# ...
```

For the chirps at stage 35 I compared directly against the pilot waveforms, and the hash was wrong.

Dechirping at each slope and comparing magnitudes gave the right one.

`shapick` picks the candidate whose hash matches.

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

Each decrypted ciphertext gives two puzzles.

The two answers joined with a newline are the key to the next ciphertext.

```python
def dec(seq,prev):
    c=C[seq-1];k=hashlib.shake_256(b'DH'+struct.pack('>I',seq)+prev).digest(len(c))
    return zlib.decompress(bytes(a^b for a,b in zip(c,k)))
```

If an answer is wrong the next zlib does not inflate, so every stage can be verified.

I solved the 54 stages with one function per puzzle. The piece-fitting puzzle in stage 1 is an exact cover.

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

The other puzzle in the same stage 1 is a set of equations with wrong rows mixed in. I solved random samples and counted whether enough rows agreed.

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

The whole thing was chained and run as below. `parse` splits the puzzles, and `one` solves a single puzzle under a time limit.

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

![The run that printed the flag](img/06.png)

flag is

***BYPASS_CTF{dead_air_hymn_1d946854842a069aa56e4dec90da72fb}***
