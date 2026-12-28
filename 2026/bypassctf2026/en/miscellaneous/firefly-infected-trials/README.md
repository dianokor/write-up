# BYPASS CTF 2026-27 Quals - [Miscellaneous] Firefly Infected Trials

| Category | Points | Solved |
|---|---|---|
| Miscellaneous | 150 | 2026-12-26 15:55 KST |

### Description

> Beneath the abandoned Firefly hospital, researchers left a notebook documenting a succession of experiments involving an unfamiliar device. (...) The notebook appears to follow a deliberate progression, with the outcome of one experiment necessary to understand another.

<br>

### Analysis

Opening the JSON showed that only the first experiment is in plain text and the other 33 pages are encrypted.

![The register section](img/01.png)

The `SHA256` of the previous answer is the key to the next page. There is also a digest, so an answer can be checked right away.

```python
def canon(r): return json.dumps(r,separators=(',',':'),ensure_ascii=True).encode()
def dec(s,key):
    n=bytes.fromhex(s['nonce']);c=bytes.fromhex(s['ciphertext']);o=b'';i=0
    while len(o)<len(c):
        o+=hashlib.sha3_256(key+n+i.to_bytes(4,'big')).digest();i+=1
    p=bytes(a^b for a,b in zip(c,o))
    return p if hashlib.sha256(p).hexdigest()==s['digest'] else None
def openpage(num,result):
    s=[x for x in D['sealed_experiments'] if x['number']==num][0]
    return dec(s,hashlib.sha256(canon(result)).digest())
```

For L01 I tried 6 operations on each gate and picked the one with the fewest rows that disagreed with the record.

```python
G={'AND':lambda a,b:a&b,'OR':lambda a,b:a|b,'XOR':lambda a,b:a^b,'NAND':lambda a,b:1-(a&b),'NOR':lambda a,b:1-(a|b),'XNOR':lambda a,b:1-(a^b)}
def solve():
    d=D['first_experiment']['data'];T=d['trace'];W=d['wires'];opts=[]
    for i,(a,b) in enumerate(W):
        s=sorted((sum(f(r[a],r[b])!=r[9+i] for r in T),n) for n,f in G.items());opts.append(s)
    def ok(gs):
        bad=0
        for r in T:
            v=r[:9]
            for g,(a,b) in zip(gs,W): v.append(G[g](v[a],v[b]))
            k=sum(x!=y for x,y in zip(v,r))
            if k>1:return False
            bad+=k
        return bad==13
    c=[[n for m,n in s if m<=13] for s in opts]
    return opts,[list(g) for g in product(*c) if ok(g)]
```

The rest were also small puzzles such as logic circuits, SAT and linear equations with errors mixed in, so I wrote one script per page.

Solving up to L33 gives the token, and `sealed_archive` opens.

`tok` is the token and `D` is the original JSON.

```python
A=D['sealed_archive'];ds=A['descriptor'];c=base64.b64decode(A['data']);k=hashlib.sha256(tok).digest();nn=bytes.fromhex(ds['nonce'])
s=b''.join(hmac.new(k,nn+i.to_bytes(4,'big'),'sha256').digest() for i in range(len(c)//32+1))
p=zlib.decompress(bytes(a^b for a,b in zip(c,s)))
```

Hm? There was a second set of 20 more inside.

<br>

### Rabbit Hole

In the S08 seating puzzle every `value` of `before` was 0, so I read it as false.

That gave exactly one arrangement, so I thought it was right, but the next page did not open.

![Comparing readings of before](img/03.png)

The `value` has to be ignored, and the rule read as described: a comes before b.

`K` is the constraints turned into (a, b, kind, value), and the arrangements are collected in `S`.

```python
def ok(pos,i):
    for a,b,k,v in K:
        if max(a,b)!=i:continue
        x=pos[a]-pos[b];z=abs(x)
        if not {'distance':z==v,'before':x<0,'parity':z%2==v,'gap':v is None or z>=v}[k]:return False
    return True
def go(pos):
    if len(pos)==len(N):S.append(pos);return
    for s in range(len(N)):
        if s not in pos and ok(pos+[s],len(pos)):go(pos+[s])
go([]);print(len(S))
```

<br>

### Exploit

For the second set, the first key is `DISPATCH-...`, which comes from solving 64-bit parity equations. After that, the key is the answers of the previous pages joined with LF.

```python
def solve_block(obs):
    rows={}
    for r,p in obs:
        v=int(I['mask_rows'][r],16)|p<<64
        for b in sorted(rows,reverse=True):
            if v>>b&1: v^=rows[b]
        low=v&(2**64-1)
        if not low:
            if v: return None
            continue
        b=low.bit_length()-1
        for k in rows:
            if rows[k]>>b&1: rows[k]^=v
        rows[b]=v
    return rows
def opens(seq,prev):
    ct=bytes.fromhex(I['archive'][seq-1])
    ks=hashlib.shake_256(CF['domain'].encode()+seq.to_bytes(4,'big')+prev.encode()).digest(len(ct))
    try:return zlib.decompress(bytes(a^b for a,b in zip(ct,ks)))
    except zlib.error:return None
# ...
if __name__=='__main__':
    out=b''
    for o in I['observations']:
        r=solve_block(o);print(len(o),r and len(r))
        out+=sum(1<<b for b,v in r.items() if v>>64&1).to_bytes(8,'little')
    out=out[:CF['dispatch_bytes']];print(out,zlib.crc32(out)==CF['dispatch_crc'])
    # ...
```

`I` is the opened set, `CF` is the configuration inside it, and `domain` is `IL`.

For the VM puzzle I tried all 5040 opcode assignments, found the one that matched the trace, and ran the program backwards.

`T` is the trace and `pg` is the program to run backwards.

```python
NM=['XOR','ADD','ROL','SWAP','MIX','MUL','XORMIX']
rl=lambda x,k:((x<<k)|(x>>(8-k)))&255
def step(r,o,a,b):
    if o=='XOR':r[a]^=b
    elif o=='ADD':r[a]=(r[a]+b)&255
    elif o=='ROL':r[a]=rl(r[a],b%8)
    elif o=='SWAP':r[a],r[b]=r[b],r[a]
    elif o=='MIX':r[a]=(r[a]+r[b])&255
    elif o=='MUL':r[a]=r[a]*(b|1)&255
    else:r[a]^=r[b]
def back(r,o,a,b):
    if o=='XOR':r[a]^=b
    elif o=='ADD':r[a]=(r[a]-b)&255
    elif o=='ROL':r[a]=rl(r[a],-b%8)
    elif o=='SWAP':r[a],r[b]=r[b],r[a]
    elif o=='MIX':r[a]=(r[a]-r[b])&255
    elif o=='MUL':r[a]=r[a]*pow(b|1,-1,256)&255
    else:r[a]^=r[b]
T=[(bytes.fromhex(t['before']),t['instructions'],bytes.fromhex(t['exported_after'])) for t in cal['compound_traces']]
sol=[]
for q in permutations(NM):
    m=dict(zip(ops,q));cand=[set(range(n)) for _ in range(n)]
    try:
        for b,I_,e in T:
            r=list(b)
            for o,x,y in I_: step(r,m[o],x,y)
            if sorted(r)!=sorted(e):break
            for i in range(n): cand[i]={j for j in cand[i] if r[j]==e[i]}
        else: sol.append((m,cand))
    except IndexError: pass
print(len(sol),sol)
m,cand=sol[0];perm=[min(x) for x in cand];assert all(len(x)==1 for x in cand)
e=bytes.fromhex(pg['exported_terminal']);r=[0]*n
for i,j in enumerate(perm): r[j]=e[i]
for o,x,y in pg['instructions'][::-1]: back(r,m[o],x,y)
```

For the linear equations with errors mixed in, I picked equations at random, solved them, and chose the solution whose number of wrong equations met the condition.

`p` is 1000003 and `perm` is the channel order worked out earlier.

```python
X=[t['probe'] for t in d['probe_tests']];Y=[t['measured'] for t in d['probe_tests']]
def solve(rows,ch):
    M=[[v%p for v in X[r]]+[Y[r][ch]%p] for r in rows]
    for k in range(n):
        q=next((i for i in range(k,n) if M[i][k]),None)
        if q is None:return None
        M[k],M[q]=M[q],M[k];iv=pow(M[k][k],-1,p);M[k]=[v*iv%p for v in M[k]]
        for i in range(n):
            if i!=k and M[i][k]:
                f=M[i][k];M[i]=[(a-f*b)%p for a,b in zip(M[i],M[k])]
    return [m[-1] for m in M]
A=[None]*n
for ch in range(n):
    for t in range(3000):
        s=solve(random.sample(range(len(X)),n),ch)
        if s and all(v in(0,1) for v in s):
            e=sum(sum(a*b for a,b in zip(s,x))!=y[ch] for x,y in zip(X,Y))
            if e<=d['max_corrupt_per_channel']:A[perm[ch]]=s;break
    else: raise SystemExit(f'fail {ch}')
```

Entering the answer to page 19 opened the last record.

![The run that solved page 19](img/08.png)

This code opens everything again in sequence from the start. `ans0.txt` is `DISPATCH-...`, and the others are the answers I had saved for each page.

```python
for n in range(1,34):
    r=json.load(open(f'{ROOT}/work/results/{n}.json'));p=openpage(n+1,r)
    print(f'L{n:02d} -> page {n+1} SHA256',p is not None,json.loads(p)['record'] if n<33 else 'token '+p.decode()); assert p
A=D['sealed_archive'];c=base64.b64decode(A['data']);k=hashlib.sha256(p).digest();nn=bytes.fromhex(A['descriptor']['nonce'])
s=b''.join(hmac.new(k,nn+i.to_bytes(4,'big'),'sha256').digest() for i in range(len(c)//32+1))
q=zlib.decompress(bytes(a^b for a,b in zip(c,s)));assert hashlib.sha256(q).hexdigest()==A['descriptor']['sha256']
I=json.loads(q);print('sealed archive sha256 True',len(q),I['configuration']['edition'],I['configuration']['count'])
for n in range(1,21):
    prev=open(f'{ROOT}/work/s2/ans{n-1}.txt','rb').read();ct=bytes.fromhex(I['archive'][n-1])
    t=zlib.decompress(bytes(a^b for a,b in zip(ct,hashlib.shake_256(b'IL'+n.to_bytes(4,'big')+prev).digest(len(ct)))))
    print(f'S{n:02d}',' / '.join(x['record'] for x in json.loads(t)['cases']) if n<20 else t.decode())
```

![The run that opened everything from the start](img/07.png)

flag is

***BYPASS_CTF{7h3\_1mp05518l3\_m4ch1n3\_dr34m3d}***
