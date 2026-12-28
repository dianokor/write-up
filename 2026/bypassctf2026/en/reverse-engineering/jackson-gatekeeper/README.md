# BYPASS CTF 2026-27 Quals - [Reverse Engineering] Jackson Gatekeeper

| Category | Points | Solved |
|---|---|---|
| Reverse Engineering | 100 | 2026-12-26 22:27 KST |

### Description

> The control unit from Jackson’s old gate has stopped responding to its operators. Its surviving diagnostics include examples of the controller interpreting unfamiliar instructions. Tommy believes the device stored more than the usual entry and exit records; restoring its intended program behavior may reveal what it remembered.

<br>

### Analysis

Opening the file showed plain JSON after `JGATE4`, with 7200 bytes of program attached at the very end.

It is a stack machine, and each of its 5 modules uses its own shuffled opcode numbers.

In return, each module comes with 80 diagnostic records of the state before and after execution.

It looked like I could try all 16 instructions on each record and keep only those with the right result.

`step` is a function that executes one instruction.

```python
for x in m['calibration']:
    w,a=x['word'];ok={op for op in o['possible_operations'] if step(op,a,*x['before'])==x['after']}
    c[w]=c.get(w,set(o['possible_operations']))&ok
```

All five modules came down to a single mapping.

The JSON has 21 pages of locked notes.

It says that the answer to each page is the key to the next, and that the last page is the flag.

The first key is the SHA256 of the final states after running the 20 programs.

```python
def openpage(nb,n,prev):
    pg=nb['pages'][n-1];body=base64.b64decode(pg['body'])
    k=hashlib.sha256(prev.encode()+bytes.fromhex(nb['salt'])).digest()
    ks=b'';c=0
    while len(ks)<len(body):
        ks+=hmac.new(k,n.to_bytes(2,'big')+c.to_bytes(4,'big'),hashlib.sha256).digest();c+=1
    return zlib.decompress(bytes(x^y for x,y in zip(body,ks)))
```

Page 1 opened and its `sha256` matched too, but inside was yet another VM puzzle.

Each page up to page 20 holds one puzzle like this, and I only describe two of them here.

Page 14 is a VM where the meanings of 7 opcodes are shuffled.

I tried every mapping, picked the one that did not conflict with the records, and ran it backwards from the final state.

`f` executes one instruction, and the `-1` at the end means the inverse operation.

```python
for pm in itertools.permutations(OPS):
    mp=dict(zip(ops,pm));bad=0
    for be,ins,af in e['probes']:
        r=list(be)
        for o,a,b in ins: f(mp[o],r,a,b)
        bad+=r!=af
    R.append((bad,pm))
R.sort();print('n14',R[:2],ops);mp=dict(zip(ops,R[0][1]));r=list(e['terminal'])
for o,a,b in reversed(e['program']): f(mp[o],r,a,b,-1)
```

On page 17, 25 of the 48 rows for sensor A are fake, and the page says not to trust the model that matches many rows.

I drew 9 rows at random, solved the linear system, and two models were left.

`gauss` is Gaussian elimination modulo the prime `Q`.

```python
for t in range(20000):
    g=gauss([x+[y] for x,y,_ in random.sample(X,9)],9)
    if not g: continue
    g=tuple((v+Q//2)%Q-Q//2 for v in g)
    if max(map(abs,g))>27 or g in models: continue
    models[g]=[i for x,y,i in X if sum(a*b for a,b in zip(x,g))!=y]
```

The one with 23 mismatched rows looks like the better fit, but the one that agrees with the 25 rows stated in the puzzle is the other.

I applied it to sensor B, and there too 37 rows mismatched, as stated.

![Solving page 17](img/03.png)

<br>

### Rabbit Hole

Page 18 asks how many positions a row was rotated left, but the way of counting could be read in two ways.

Read as a list with bit 0 first, it is 45 positions, but the next page did not open with this value.

Read as an integer rotated left, it is `47-45=2` positions, and this value opened it.

![The answer that failed and the answer that opened on page 18](img/04.png)

<br>

### Exploit

I joined the solving functions made for each page and ran everything at once from the attachment.

The `a` at the start is the first key, and when there are several candidate answers, the one whose `sha256` matches is used.

```python
cand=[a]
for n in range(1,len(nb['pages'])+1):
    for a in cand:
        try: pt=openpage(nb,n,a)
        except zlib.error: continue
        if hashlib.sha256(pt).hexdigest()==nb['pages'][n-1]['sha256']: break
    else: sys.exit(f'page {n} not opened')
    print(f'[page {n} opened, sha256 match] key {a[:70]}',flush=True)
    if n==len(nb['pages']): print('last page:',pt.decode());break
    r=importlib.import_module(f'n{n}').solve(pt);cand=r if isinstance(r,list) else [r]
```

![The run that printed the flag](img/05.png)

flag is

***BYPASS_CTF{7h3_l47ch_k3p7_175_pr0m153}***
