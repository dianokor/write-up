# BYPASS CTF 2026-27 Quals - [Forensics] Quarantine Ward Six

| Category | Points | Solved |
|---|---|---|
| Forensics | 100 | 2026-12-26 15:07 KST |

### Description

> FEDRA personnel abandoned a records terminal when Ward Six was sealed. Some versions of the medical register contradict each other, and a few entries appear to have been rewritten during the evacuation. The last committed record may explain what happened to the patients before the doors were permanently closed.

<br>

### Analysis

It is a SQLite file with 4 tables: `note`, `patient`, `commits` and `sealed_notes`.

`sealed_notes` holds 22 locked notes and the rules for opening them. The answer to each note is the key to the next one, and the first key is only described as the `native token`.

The token probably has to come from the patient records.

`patient` has 589 rows but only 31 patients. Listing one patient by generation showed several different records for the same generation.

Filtering by CRC left 403 rows, but fakes such as `["add",0,100000]` with a valid CRC were still mixed in.

![Records of one patient by generation](img/02.png)

`commits` holds the last hash for each patient. Following `before` backwards from there, only one branch reaches the start.

I turned the final state of all 31 patients into JSON and took its SHA256, and note 1 opened.

<br>

### Exploit

This code computes the token and opens the notes.

```python
c=sqlite3.connect(f"file:{sys.argv[1]}?mode=ro&immutable=1",uri=True)
J=lambda o:json.dumps(o,separators=(",",":"),ensure_ascii=True)
H=lambda s:hashlib.sha256(s.encode()).hexdigest()
rows=c.execute("select id,generation,before,after,patch,crc from patient").fetchall()
good=[r for r in rows if zlib.crc32(r[4].encode())==r[5]]
print("CRC ok",len(good),"/",len(rows))
by=collections.defaultdict(list)
for r in good: by[r[0],r[3]].append(r)
def paths(i,h):                      # backwards from the committed end to the zero hash
    if h=="0"*64: yield []; return
    for r in by[i,h]:
        for p in paths(i,r[2]): yield p+[r]
final=[]
for i,t in c.execute("select id,terminal from commits order by id"):
    ok=[]
    for p in paths(i,t):
        cells=None; valid=True
        for r in p:
            o=json.loads(r[4])
            if o[0]=="base": cells=list(o[1])
            else: cells[o[1]]+=o[2]
            valid&=H(J(cells))==r[3]
        if valid: ok.append((len(p),cells))
    assert len({J(x[1]) for x in ok})==1,(i,len(ok),"path is not unique")
    final.append([i,ok[0][1]])
print("restored",len(final),"patients, e.g.",final[0])
token=H(J(sorted(final)))
d=json.loads(c.execute("select body from sealed_notes").fetchone()[0]); salt=bytes.fromhex(d["salt"])
def openpage(p,prev):
    n=p["number"]; b=base64.b64decode(p["body"]); k=hashlib.sha256(prev.encode()+salt).digest(); s=b""; i=0
    while len(s)<len(b): s+=hmac.new(k,struct.pack(">HI",n,i),hashlib.sha256).digest(); i+=1
    t=zlib.decompress(bytes(x^y for x,y in zip(b,s)))
    want=p.get("sha256") or p.get("sha") or p.get("digest")
    print("note",n,"hash",("match" if hashlib.sha256(t).hexdigest()==want else "mismatch") if want else f"fields {list(p)}")
    return t.decode()
```

Every note was a different puzzle. There were 21 of them, such as payment reconciliation, inverting a BWT and job scheduling.

The next note's SHA256 tells whether an answer is right, so I wrote one function per puzzle and ran them in order. All of them would be too long, so only note 5 (restoring the order of events) and note 7 (job scheduling) are shown here.

```python
# note 5
def solve(t):
    j=json.loads(t)["evidence"][0]["json"]; G=[]
    for g in j["groups"]:
        m=sorted(g["members"]); G.append([dict(zip(m,p)) for p in itertools.permutations(range(24),4) if sum(p)==g["slot_sum"] and sum((k+1)*x for k,x in enumerate(p))==g["weighted"]])
    prec=[tuple(p) for p in j["precedence"]]; res=[]
    ok=lambda P:all(P[a]<P[b] for a,b in prec if a in P and b in P)
    G=[[c for c in g if ok(c)] for g in G]; print("candidates per group",[len(g) for g in G])
    def go(k,P,used):
        if k==len(G):
            o=",".join(sorted(P,key=P.get)); res.append(o) if zlib.crc32(o.encode())==j["order_crc32"] else None; return
        for c in G[k]:
            if used.isdisjoint(c.values()):
                Q={**P,**c}
                if ok(Q): go(k+1,Q,used|set(c.values()))
# note 7
def n7(t):
    from functools import lru_cache
    j=json.loads(t)['evidence'][0]['json'];Q=j['jobs'];sys.setrecursionlimit(10000)
    def step(st,i):
        pr,jr,mr=st;m,d=Q[i][pr[i]];e=max(jr[i],mr[m])+d;u=lambda a,k,v:a[:k]+(v,)+a[k+1:]
        return u(pr,i,pr[i]+1),u(jr,i,e),u(mr,m,e)
    @lru_cache(None)
    def f(st):
        o=[f(step(st,i)) for i in range(len(Q)) if st[0][i]<len(Q[i])];return min(o) if o else max(st[1])
    st=((0,)*len(Q),(0,)*len(Q),(0,)*j['machines']);best=f(st);o=[]
    while len(o)<sum(map(len,Q)):
        i=next(i for i in range(len(Q)) if st[0][i]<len(Q[i]) and f(step(st,i))==best);o.append(i);st=step(st,i)
    return f"{best}|{','.join(map(str,o))}"
# ...
if __name__=='__main__':
    prev=s.token;print('token',prev);last=None
    for p in s.d['pages']:
        n=int(p['number']);b=io.StringIO()
        with contextlib.redirect_stdout(b):t=s.openpage(p,prev)
        assert 'mismatch' not in b.getvalue()
        if n==len(s.d['pages']):print(n,'terminal:',t);break
        if n not in F:last=t;print('== new note',n);break
        with contextlib.redirect_stdout(b):prev=F[n](t)
        print(f"{n:2} hash match, answer: {prev[:70]}{'...' if len(prev)>70 else ''}",flush=True)

```

The last note, number 22, contains only the flag.

![The run that printed the flag](img/04.png)

flag is

***BYPASS_CTF{7h3_d00r5_cl053d_47_d4wn}***
