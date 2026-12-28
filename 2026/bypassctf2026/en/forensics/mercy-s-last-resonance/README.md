# BYPASS CTF 2026-27 Quals - [Forensics] Mercy's Last Resonance

| Category | Points | Solved |
|---|---|---|
| Forensics | 150 | 2026-12-26 22:28 KST |

### Description

> In the ruined corridors of Saint Mary's Hospital, a Firefly recorder preserves a sequence of damaged diagnostic sweeps. Its technicians recorded an experiment in the relationships between their original signals before sealing a final message. The surviving recording is all that remains. Recover what the waves remember.

<br>

### Analysis

A single 2-channel 24000Hz WAV was given.

Listing the chunks showed an unfamiliar chunk called `MRCY` between `fmt ` and `data`, with the demodulation spec written inside as JSON.

```text
    "symbol_frames": 96,
    "symbols_per_page": 35,
    "page_count": 980,
...
    "waveform": "z[n]=A exp(i*phi[n]); phi[n+1]-phi[n]=2*pi*(700+320*a+250*b*n/96)/24000. Symbol=17*a+b, a in 0..15, b in 0..16, symbol <= 256. Unknown initial phase; quadrature wiring may invert orientation for a whole page.",
...
    "repair": "Observations are evaluations of a degree-at-most-23 polynomial over F_257. No more than four evaluations in each page were altered. x runs from 1 to 32, coefficients in ascending powers.",
...
    "capture_offset_frames": 3292800
```

Treating the left and right channels as the real and imaginary parts and correlating with the waveforms of the 257 symbols gives the symbols.

Up to 4 of the 32 values on each page are wrong, so I corrected them with Berlekamp-Welch.

`solve` is a function that solves a linear system over F_257.

```python
P=257
# ...
def bw(y,k=24,e=4):
    X=range(1,33)
    A=[[pow(v,j,P) for j in range(k+e)]+[-yy*pow(v,j,P)%P for j in range(e)] for v,yy in zip(X,map(int,y))]
    s=solve(A,[yy*pow(v,e,P)%P for v,yy in zip(X,map(int,y))])
    if s is None: return None
    Q=s[:k+e];E=s[k+e:]+[1];q=[0]*k
    for i in range(k-1,-1,-1):
        q[i]=Q[i+e]
        for j in range(e+1): Q[i+j]=(Q[i+j]-q[i]*E[j])%P
    if any(Q): return None
    return q,sum(sum(c*pow(v,j,P) for j,c in enumerate(q))%P!=yy for v,yy in zip(X,map(int,y)))
```

![Demodulation and error correction](img/01.png)

Decompressing the zlib gave the next spec, not the flag.

There are three layers of envelopes in total.

<br>

### Rabbit Hole

In the second stage, carrying every possible path along never finished.

There are about 720 million paths.

Splitting them into halves of 12 banks and meeting in the middle cut this to 34560 and 41472.

<br>

### Exploit

After frame 3292800 there are 240 receiver recordings (24 banks x 10 receivers), with 8 signals mixed by a 3-tap convolution.

I aligned the lag and the wiring with the sync signal, and got the mixing matrix by majority vote over 3 copies of the impulse response.

Even without the erased receivers `M0` always had rank 8, so the originals could be solved directly as integers frame by frame.

![Rank of the mixing matrix](img/05.png)

`A` is the mixing matrix and `lv` marks the live receivers.

```python
for i in range(N):
    k=lv[i].tobytes(); q=lv[i]
    if k not in inv: inv[k]=np.linalg.pinv(A[q][:,:,0])
    rhs=(y[i]-A[:,:,1]@S[i+1]-A[:,:,2]@S[i])[q]
    s=inv[k]@rhs; t=s.round(); worst=max(worst,abs(s-t).max()); S[i+2]=t
    assert (A[q][:,:,0]@t==rhs).all(),(b,i)
```

Fitting the phase of the recovered signals by least squares gives the integer coefficients of the frequency polynomials.

Each bank had exactly 4 pairs whose difference has the form `g*(16u-r1)*(16u-r2)..`, and only one path passed both checksums.

Below, `e[5]` and `e[6]` are the start node and end node of a pair.

```python
def wt(e): return e[9],(e[0]+1)*(e[9]+19*e[7]+7*e[8]+11*e[5]+13*e[6])
def half(bs,st):  # (end node, sum 1, sum 2) -> list of paths
    cur={(st0,st0,0,0):[()] for st0 in st}
    for b in bs:
        nx={}
        for (s0,at,a,c),ps in cur.items():
            for i,e in enumerate(edges[b]):
                if e[5]==at: 
                    w=wt(e); nx.setdefault((s0,e[6],(a+w[0])%m1,(c+w[1])%m2),[]).extend(p+(i,) for p in ps)
        cur=nx
    return cur
H1=half(range(12),[rt['start']]);H2=half(range(12,24),range(4))
```

Writing the passing path as JSON and taking its SHA-256 gives the key to the envelope.

Once opened, it asked this time to pick one equation per bank so that the weighted disagreement is minimal.

Only adjacent and next-but-one banks are linked, so I solved it with DP.

`g(a,b)` is the table of weighted disagreement between the equations picked in two banks.

```python
st={(i,j):(g(0,1)[i][j],(i,j)) for i in range(8) for j in range(8)}
for b in range(2,24):
    st={(j,k):min((st[i,j][0]+g(b-2,b)[i][k]+g(b-1,b)[j][k],st[i,j][1]+(k,)) for i in range(8)) for j in range(8) for k in range(8)}
best=min(st.values()); print('min weighted disagreement',best[0],'expected',J['minimum_weighted_disagreement'],'choice',best[1])
```

![Minimum disagreement 48](img/03.png)

The last one is a subset sum over 56 numbers of 192 bits.

The density is about 0.29, so LLL looked likely to work.

```python
from flint import fmpz_mat
def lll(m): R=fmpz_mat(m).lll(delta=0.999,eta=0.501); return [[int(v) for v in r] for r in R.tolist()]
# ...
ent=[e for b in range(24) for e in sorted(edges[b])[:3 if b<8 else 2]]; n=len(ent); assert n==56
w=[int.from_bytes(hashlib.sha256(json.dumps(e,separators=(',',':')).encode()).digest()[:24],'big') for e in ent]; T=int(L['checksum_decimal'])
def attempt(seed):
    rnd=random.Random(seed); o=list(range(n)); rnd.shuffle(o); K=1<<40
    m=[[2*(i==j) for j in range(n)]+[0,K*w[o[i]]] for i in range(n)]+[[1]*n+[1,K*T]]
    R=lll(m)
    for i in range(n+1):
        r=R[i]
        if r[-1]==0 and all(abs(v)==1 for v in r[:-1]):
            s=r[n]; b=[0]*n
            for j in range(n): b[o[j]]=int(r[j]==-s)
            for c in (b,[1-v for v in b]):
                if sum(p*q for p,q in zip(c,w))==T: return c
```

It came out on the first try.

I swapped the pair order in the entries whose bit is 1 and opened the envelope the same way.

![The run that printed the flag](img/04.png)

flag is

***BYPASS_CTF{7h3_r3pl4y_4w4k35_wh47_7h3_w0rld_f0r907}***
