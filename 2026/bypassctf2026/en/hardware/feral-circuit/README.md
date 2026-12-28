# BYPASS CTF 2026-27 Quals - [Hardware] Feral Circuit

| Category | Points | Solved |
|---|---|---|
| Hardware | 200 | 2026-12-26 18:31 KST |

### Description

> A salvaged electronic recorder captured the final moments of an underground laboratory. Its last activity remains unexplained.

<br>

### Analysis

Only one VCD file was given. I expected a bus such as UART or SPI, so I checked the signal list first.

![VCD signal list](img/06.png)

It was not a bus, and its own format was written out in the comments.

`MODE 0` holds pairs of original bytes and bus bytes, so comparing them bit by bit gives the bit permutation and the XOR. The 11 error bits were filtered out by majority vote.

Below, `m0`, `m1` and `m2` are the (MODE, REF, BUS, ARCHIVE) samples grouped by `MODE`.

```python
mp={}
for p in range(8):
    for l in range(8):
        a=sum(((r[2]>>p)^(r[1]>>l))&1 for r in m0)
        if a<20 or a>len(m0)-20: mp[p]=(l,int(a>len(m0)//2));print('phys',p,'log',l,'xor',int(a>len(m0)//2),'errors',min(a,len(m0)-a))
def dec(b): return sum((((b>>p)&1)^x)<<l for p,(l,x) in mp.items())
raw=bytes(r[2] for r in m1); d=bytes(dec(b) for b in raw)
print(d,zlib.crc32(d))
```

Undoing `MODE 1` with the same permutation gave a `DISPATCH-...` string, and the CRC32 matched too.

![Recovering DISPATCH](img/02.png)

Joining the `ARCHIVE` values of `MODE 2` gives 55 encrypted records.

```python
arc=b''.join(r[3].to_bytes(32,'big') for r in m2);print(len(arc));arc=arc[:1575824]
recs=[];o=0
while o<len(arc):
    n=struct.unpack('>I',arc[o:o+4])[0];recs.append(arc[o+4:o+4+n]);o+=4+n
```

The key to record n is the answer to the record before it. I tried the `DISPATCH` string as the first key.

```python
def openrec(n,prev,domain=b'FC'):
    c=recs[n-1]
    ks=hashlib.shake_256(domain+struct.pack('>I',n)+prev).digest(len(c))
    p=bytes(a^b for a,b in zip(c,ks))
    d=zlib.decompressobj(); r=d.decompress(p,200_000_000)
    return r
```

![The first record](img/03.png)

Each record holds two computation puzzles. Hm? The last record opens only after solving everything up to number 54.

<br>

### Rabbit Hole

In the slot placement puzzle of record 5, the value of every `before` constraint was 0, so I read it as false.

Exactly one answer came out, so I thought it was right, but record 6 did not open.

![Record 6 does not open](img/04.png)

The value was only a placeholder, and reading the constraint as a coming before b opened it.

```python
idx={x:i for i,x in enumerate(N)}
F={'distance':lambda p,q:abs(p-q),'before':lambda p,q:int(p<q),'parity':lambda p,q:abs(p-q)%2}
def chk(c,p,q):
    if c['kind']=='before':return p<q
    if c['kind']=='gap':return abs(p-q)>=c['value']
    return F[c['kind']](p,q)==int(c['value'])
by=[[] for _ in N]
for c in C:a,b=idx[c['a']],idx[c['b']];by[max(a,b)].append((c,a,b))
S=[]
def go(i,pos):
    if i==len(N):S.append(pos[:]);return
    for s in range(10):
        if s in pos:continue
        pos.append(s)
        if all(chk(c,pos[a],pos[b]) for c,a,b in by[i]):go(i+1,pos)
        pos.pop()
go(0,[]);print(len(S));p=S[0];A=','.join(N[p.index(s)] for s in range(10))
```

<br>

### Exploit

A wrong answer breaks the zlib of the next record, so each step can be checked one at a time.

For puzzles with errors mixed in, I solved from randomly chosen samples and then counted the mismatches.

In the linear recurrence of record 1, exactly one value is wrong in each trace, so I looked for coefficients that fit that condition.

```python
def solve(A,b,p):
    n=len(A[0]);M=[r[:]+[y] for r,y in zip(A,b)]
    for c in range(n):
        q=next((r for r in range(c,len(M)) if M[r][c]%p),None)
        if q is None:return None
        M[c],M[q]=M[q],M[c];iv=pow(M[c][c],-1,p);M[c]=[v*iv%p for v in M[c]]
        for r in range(len(M)):
            if r!=c and M[r][c]: f=M[r][c];M[r]=[(x-f*y)%p for x,y in zip(M[r],M[c])]
    return [M[i][n] for i in range(n)]
def rec(d):
    p=d['modulus'];n=d['order'];T=d['traces'];rnd=random.Random(1)
    def run(c,s,k):
        s=list(s)
        for _ in range(k): s.append(sum(x*y for x,y in zip(c,s[::-1]))%p)
        return s[n:]
    for it in range(5000):
        t=rnd.sample(T,n);c=solve([x[:n][::-1] for x in t],[x[n] for x in t],p)
        if c and all(sum(a!=b for a,b in zip(run(c,x[:n],7),x[n:]))==1 for x in T):
            return ','.join(map(str,c))+'|'+','.join(map(str,run(c,d['terminal_seed'],d['forecast_count'])))
```

I solved the optimization puzzles with DP and pruning.

The placement puzzle, also in record 1, drops a branch when adding the cheapest site for each remaining instrument exceeds the current minimum.

```python
def qap(d):
    P=d['placement'];I=d['interaction'];X=d['distance'];n=11
    S=d['sites'];assert all(X[a][b]==abs(S[a][0]-S[b][0])+abs(S[a][1]-S[b][1]) for a in range(n) for b in range(n))
    order=sorted(range(n),key=lambda i:sum(v is not None for v in P[i]))
    INF=10**12;best=[INF,[]]
    def rec(k,used,cost,asg,inc):
        # inc[i][s]: fixed cost of putting remaining instrument i at site s + cost against instruments already placed
        if cost>best[0]: return
        if k==n:
            if cost<best[0]: best[0]=cost;best[1]=[]
            best[1].append(dict(asg));return
        lb=cost
        for i in order[k:]:
            m=min(inc[i][s] for s in range(n) if not used>>s&1)
            lb+=m
        if lb>best[0]: return
        i=order[k]
        for s in sorted((s for s in range(n) if not used>>s&1 and inc[i][s]<INF),key=lambda s:inc[i][s]):
            ni={j:[inc[j][t]+I[i][j]*X[s][t] for t in range(n)] for j in order[k+1:]}
            asg[i]=s;rec(k+1,used|1<<s,cost+inc[i][s],asg,ni);del asg[i]
    rec(0,0,0,{},{i:[INF if v is None else v for v in P[i]] for i in range(n)})
    assert len(best[1])==1,best
    a=best[1][0];return ','.join(str(a[i]) for i in range(n))+'|'+str(best[0])
```

The budget puzzle in record 8 is a DP whose state is the three costs spent so far. `D(8,3)` is the data of the second puzzle in record 8, and `J` is a function that joins with commas.

```python
e=D(8,3);G=e['budgets'];S={(0,0,0):(0,())}
for it in sorted(e['items'],key=lambda i:i['id'])[::-1]:
    N=dict(S)
    for k,(v,l) in S.items():
        q=tuple(a+b for a,b in zip(k,it['costs']))
        if all(a<=b for a,b in zip(q,G)):
            n=(-(v+it['value']),(it['id'],)+l);o=N.get(q)
            if o is None or n<(-o[0],o[1]):N[q]=(-n[0],n[1])
    S=N
v,l=min((-v,l) for v,l in S.values());B=f'{-v}|'+J(l);print(len(S))
```

I saved the answer to each record and opened them in a row from 1 to 55. `parse` is a function that splits the SPEC and DATA after `FWR3`.

```python
prev=open('work/dispatch.bin','rb').read()
for n in range(1,56):
    r=openrec(n,prev)
    if n==55:print(f'record {n:02d} terminal {len(r)} bytes');print(r.decode());break
    g=parse(r);t=[x.decode().split('\n')[0] for k,x in g if k=='SPEC'];prev=open(f'work/a{n:02d}.txt','rb').read()
    print(f'record {n:02d} FWR3 ok, {len(r)} bytes: '+' / '.join(t))
```

With the answer to number 54, the last record gave the flag.

![The run that printed the flag](img/05.png)

flag is

***BYPASS_CTF{feral_circuit_73fbfc602356d5cc79253748c5511ec1}***
