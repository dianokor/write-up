# BYPASS CTF 2026-27 Quals - [Reverse Engineering] Hollow Automaton

| Category | Points | Solved |
|---|---|---|
| Reverse Engineering | 200 | 2026-12-26 18:31 KST |

### Description

> An abandoned FEDRA controller still holds the remnants of its final operation. Its operator disappeared before the system could be shut down.

<br>

### Analysis

Opening `Hollow_Automaton.cvm` showed 7 sections split by a 4-character tag and a length.

The VM spec is written out in HEAD as is.

Comparing the instruction pairs in ASMB showed that a physical instruction is `opcode,a,b` reversed and XORed with fixed values.

5 of the 48 pairs had one wrong value each, so I settled the constants by majority vote.

![The sections and the ASMB table](img/01.png)

For the opcode numbers I ran all 7! orders against TRCE, and only one got all 100 entries right.

```python
K=(0x9f,0xa3,0x5c);T=D['TRCE'];p=0;R=[]
dec=lambda ph:[(ph[i+2]^K[2],ph[i+1]^K[1],ph[i]^K[0]) for i in range(0,len(ph),3)]
while p<len(T):
    c=T[p];R.append((T[p+1:p+81],dec(T[p+81:p+81+3*c]),T[p+81+3*c:p+161+3*c]));p+=161+3*c
M=[]
for i in range(80):
    M.append(max((lambda x:(x[1],j,x[0]))(Counter(e[i]^b[j] for b,_,e in R).most_common(1)[0]) for j in range(80)))
# ...
rol=lambda x,n:((x<<(n&7))|(x>>(8-(n&7))))&255
N=['XOR','ADD','ROL','SWAP','MIX','MUL','XORMIX']
def step(s,n,a,b,inv=False):
    if n=='XOR': s[a]^=b
    elif n=='ADD': s[a]=(s[a]+(-b if inv else b))&255
    elif n=='ROL': s[a]=rol(s[a],(-b if inv else b)&7)
    elif n=='SWAP': s[a],s[b]=s[b],s[a]
    elif n=='MIX': s[a]=(s[a]+(-s[b] if inv else s[b]))&255
    elif n=='MUL': s[a]=s[a]*(pow(2*b+1,-1,256) if inv else 2*b+1)&255
    elif n=='XORMIX': s[a]^=s[b]
res=[]
for pm in itertools.permutations(N):
    ok=0
    for b,I,e in R:
        s=list(b)
        for o,x,y in I: step(s,pm[o],x,y)
        ok+=all(s[j]^k==e[i] for i,(_,j,k) in enumerate(M))
    res.append((ok,pm))
res.sort(reverse=True);print(res[:3]);pm=res[0][1]
```

Running the 6500 PROG instructions backwards from TERM gave `DISPATCH-...`, and the crc32 matched too.

```python
P=dec(D['PROG'])
# ...
s=[0]*80
for i,(_,j,k) in enumerate(M): s[j]=D['TERM'][i]^k
for o,a,b in reversed(P): step(s,pm[o],a,b,True)
s=bytes(s);print(s)
n=s[2];data=s[3:3+n];print(data,'crc',s[3+n:7+n].hex(),'%08x'%zlib.crc32(data))
```

![Running PROG in reverse](img/02.png)

This value is the key to the first ARCV record.

`arcv()` cuts ARCV by length and returns the 55 records.

```python
def opn(seq,prev):
    c=arcv()[seq-1];k=hashlib.shake_256(b'HA'+struct.pack('>I',seq)+prev.encode()).digest(len(c))
    x=bytes(a^b for a,b in zip(c,k))
    if seq==55: return x
    try: return zlib.decompress(x)
    except zlib.error: return None
```

I decrypted it, and this time a nonogram came out. Hmm?

There are 55 records, and records 1-54 hold 2 puzzles each.

The two answers joined together are the key to the next record, so none can be skipped.

<br>

### Rabbit Hole

In record 9 I took `count,index` to mean repeating the same character, and only 3 of the 16 fragments had a valid CRC.

![The misread run](img/03.png)

```python
t=list(T);o=[];ok=True
for c,i in zip(r[::2],r[1::2]):
    if c==0 or i>=len(t): ok=False;break
    x=t.pop(i);t.insert(0,x);o+=[x]*c
# ...
```

It was the move-to-front operation that had to be repeated count times, not the character.

```python
t=list(T);o=[];ok=True
for c,i in zip(r[::2],r[1::2]):
    if c==0 or i>=len(t): ok=False;break
    for _ in range(c): x=t.pop(i);t.insert(0,x);o.append(x)
# ...
```

![The fixed run](img/04.png)

In record 44 I read the `value: 0` of `before` as false, so record 45 did not open.

It was a meaningless value that only filled the slot.

`put` is a function that saves an answer to a file.

```python
def ok(c,x,y):
    k,v=c[2:];d=abs(x-y)
    return {'distance':d==v,'before':x<y,'parity':d%2==v,'gap':v is not None and d>=v}[k]
by=[[] for _ in range(n)]
for c in C: by[max(c[0],c[1])].append(c)
sol=[]
def rec(p):
    i=len(p)
    if i==n: sol.append(p);return
    for s in range(n):
        if s in p: continue
        q=p+[s]
        if all(ok(c,q[c[0]],q[c[1]]) for c in by[i]): rec(q)
rec([]);print(len(sol));p=sol[0];put(44,0,','.join(N[p.index(s)] for s in range(n)))
```

<br>

### Exploit

I wrote a solver for each puzzle and opened the records one by one.

For the nonogram in record 1, I generated every possible pattern for each line and filtered rows and columns in turn. When nothing more drops out, it guesses one cell and filters again.

```python
def comps(k,t):
    if k==0:
        if t==0: yield ()
        return
    for x in range(1,t-k+2):
        for r in comps(k-1,t-x): yield (x,)+r
def pats(runs):
    out=[]
    def rec(i,pos,m):
        if i==len(runs): out.append(m);return
        rest=sum(runs[i:])+len(runs)-i-1
        for s in range(pos,N-rest+1): rec(i+1,s+runs[i]+1,m|(((1<<runs[i])-1)<<s))
    rec(0,0,0);return out
def cands(l):
    r=l['runs'];k=r.count(None);t=l['total']-sum(x for x in r if x);S=set()
    for c in comps(k,t):
        it=iter(c);q=[x if x else next(it) for x in r]
        if sum(q)+len(q)-1<=N: S.update(pats(q))
    a=np.array(sorted(S),dtype=np.int64);return ((a[:,None]>>np.arange(N))&1).astype(np.int8)
R=[cands(l) for l in D['rows']];C=[cands(l) for l in D['columns']]
# ...
q=D['quadrants'];dg=D['diagonals'];sol=[]
def prop(g,R,C):
    ch=True
    while ch:
        ch=False
        for L,ax in ((R,0),(C,1)):
            for i in range(N):
                ln=g[i] if ax==0 else g[:,i]
                kn=ln>=0;c=L[i]
                if kn.any():
                    c=c[(c[:,kn]==ln[kn]).all(1)]
                    L[i]=c
                if not len(c): return False
                s=c.sum(0);new=np.where(s==len(c),1,np.where(s==0,0,-1))
                if (new!=ln).any():
                    ch=True
                    if ax==0:g[i]=new
                    else:g[:,i]=new
    h=N//2
    parts=[g[:h,:h],g[:h,h:],g[h:,:h],g[h:,h:],np.diag(g),np.diag(g[:,::-1])]
    return all((p==1).sum()<=t<=(p!=0).sum() for p,t in zip(parts,q+dg))
def dfs(g,R,C):
    if not prop(g,R,C): return
    if (g>=0).all(): sol.append(''.join(map(str,g.flatten())));return
    best=min([(len(R[i]),0,i) for i in range(N) if len(R[i])>1]+[(len(C[i]),1,i) for i in range(N) if len(C[i])>1])
    _,ax,i=best;ln=g[i] if ax==0 else g[:,i];j=int(np.where(ln<0)[0][0])
    for v in (0,1):
        h=g.copy()
        if ax==0:h[i,j]=v
        else:h[j,i]=v
        dfs(h,list(R),list(C))
dfs(np.full((N,N),-1,dtype=np.int8),R,C);print('solutions',len(sol));put(1,0,sol[0])
```

Record 8 has 5 bad channels mixed in. I fitted the slope and intercept of each channel to undo it, then left out 5 channels, combined the rest with CRT and looked for the combination whose hash matched.

```python
for c in C['channels']:
    p=c['modulus'];V=c['test_vectors'];S=set()
    for (x,y),(u,v) in itertools.combinations(V,2):
        if (x-u)%p==0: continue
        g=(y-v)*pow(x-u,-1,p)%p;b=(y-g*x)%p
        if g and sum((g*s+b-t)%p==0 for s,t in V)>=len(V)-C['faults_per_channel']: S.add((g,b))
    assert len(S)==1;g,b=S.pop();q.append((c['channel'],p,(cap[c['channel']]-b)*pow(g,-1,p)%p))
print(len(q));n=len(q)
for bad in itertools.combinations(range(n),5):
    x=0;M=1
    for i in range(n):
        if i in bad: continue
        _,p,r=q[i];x+=M*((r-x)*pow(M,-1,p)%p);M*=p
    if x<1<<150 and hashlib.sha256(x.to_bytes(19,'big')).hexdigest()==D['captures.json']['sha256']:
        put(8,1,f'{x}|'+','.join(sorted(q[i][0] for i in bad)));break
```

If an answer is wrong, the next record's zlib does not decompress, so I could tell right away.

From record 48 on, the earlier puzzle types came up again, so I reused the solvers.

Finally, I opened the whole chain from the start using only the saved answers. `tlv` splits the sections by tag and length.

```python
for n in range(1,56):
    c=arcv()[n-1];k=hashlib.shake_256(b'HA'+struct.pack('>I',n)+prev.encode()).digest(len(c))
    d=zlib.decompress(bytes(a^b for a,b in zip(c,k)))
    # ...
    if n==55: print('record 55 (terminal):',d.decode());break
    t=[b.decode().split('\n')[0] for x,b in tlv(d) if x=='SPEC'];print(f'record {n:02d} opened',len(d),'|',' + '.join(t))
    prev='\n'.join(open(f'{W}/ans/{n:02d}_{i}.txt',newline='').read() for i in range(len(t)))
```

![The run that printed the flag](img/06.png)

flag is

***BYPASS_CTF{hollow_automaton_02be89f94ee7acaa85671ca7c3b50e9f}***
