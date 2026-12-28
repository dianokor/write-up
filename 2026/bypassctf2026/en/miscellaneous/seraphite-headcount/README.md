# BYPASS CTF 2026-27 Quals - [Miscellaneous] Seraphite Headcount

| Category | Points | Solved |
|---|---|---|
| Miscellaneous | 100 | 2026-12-26 15:41 KST |

### Description

> A fragmented Seraphite settlement register lists its residents in unusual arrangements. The missing names and positions were recorded indirectly through witness observations and comparisons between groups. Each surviving entry captures only part of the truth, but the full record might still be recovered from the combined evidence.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

Opening the CSV showed 47 rows of five kinds, `control`, `census`, `notebook`, `page` and `body`.

The 3 `census` rows are plaintext puzzles, and the 21 `body` rows are base64 ciphertext.

The rules are written in the `control` and `notebook` rows as they are.

```
Token SHA256 of compact ASCII JSON array of answers to census records, in printed order, lowercase hex.
For record n (1-based), key=SHA256(UTF-8 previous_answer || salt bytes). HMAC-SHA256(key, uint16be(n) || uint32be(counter)) beginning counter 0, concatenate and XOR base64-decoded body; zlib inflate, check SHA256.
```

The token made from the census answers is the first key, and from then on the answer of the previous page becomes the key to the next page.

The `page` rows have the SHA256 of the plaintext, so I could tell right away if an answer was wrong.

<br>

### Exploit

The census puzzles are a 5x5 Latin square that gives only the sums of two neighboring cells, a lineup of 8 people that gives only the gaps between people, and 13 witnesses where only the number of true ones in each group is given.

They are all small, so I solved them by brute force, and each had exactly one solution.

```python
# c = census JSON. the lineup and the witnesses (n = 13)
line=[list(p) for p in itertools.permutations(range(c['residents'])) if all(p.index(b)-p.index(a)==d for a,b,d in c['offsets'])]
wit=[list(v) for v in itertools.product((0,1),repeat=n) if all(sum(v[i] for i in g)==k for g,k in c['counts']) and all(v[a[0]]==a[1] for a in c['anchors'])]
```

I put the three answers into a JSON array and took its SHA256, which gave `09515f1c...`, and page 1 opened.

```python
def dec(n,prev):   # B[n] = base64-decoded body, SHA[n] = sha256 from the page row
    k=hashlib.sha256(prev.encode()+salt).digest(); b=B[n]
    ks=b''.join(hmac.new(k,n.to_bytes(2,'big')+i.to_bytes(4,'big'),hashlib.sha256).digest() for i in range(len(b)//32+1))
    try: p=zlib.decompress(bytes(x^y for x,y in zip(b,ks)))
    except zlib.error: return None
    assert hashlib.sha256(p).hexdigest()==SHA[n]
    return p.decode()
```

Pages 1 to 20 are puzzles of different kinds, such as nonograms and minimum cost flow, so I wrote a script for each one.

Page 5 asks for the position of a beacon from 35 distance records and for the IDs of the corrupted records.

The description says that 17 records point to the real beacon, 15 to a fake beacon, and 3 have altered values.

I picked 4 records at a time, computed the position and counted the records whose distance matched.

```python
# P = station positions in one common coordinate system, r = squared distance, q = |P|^2 - r
for c in itertools.combinations(range(len(P)),4):
    M=2*(P[list(c[1:])]-P[c[0]]);d=np.linalg.det(M)
    if abs(d)<1:continue
    x=np.linalg.solve(M,q[list(c[1:])]-q[c[0]])
    # ...
    X=np.rint(x).astype(int)
    if tuple(X) in found:continue
    ok=((P-X)**2).sum(1)==r
    if ok.sum()>=8: found[tuple(X)]=ok
```

The real beacon is `(-725,-99,-409)`, but writing only the 3 altered ones as the corrupted records does not open the next page.

Seen from the real position, the 15 records for the fake beacon also have wrong distances, so all 18 have to be written.

![Comparing 3 and 18 corrupted records](img/01.png)

Page 16 asks to pick 15 of 34 items so that the sum of weights and the sum of the cubes of their numbers match.

Split into halves of 17, each side has only 131072 cases, so meet in the middle gives the answer right away.

```python
def half(o):   # (count, sum of weights, sum of cubes) in subset order. W = weights, h = 17
    L=[(0,0,0)]
    for i in range(h):L+=[(c+1,s+W[o+i],q+(o+i+1)**3) for c,s,q in L]
    return L
R={t:m for m,t in enumerate(half(h))}
S=[(m,R[k]) for m,(c,s,q) in enumerate(half(0)) if (k:=(15-c,d['sum']-s,d['check']-q)) in R]
```

I solved up to page 20 and opened page 21, and the flag was inside.

![The run that printed the flag](img/02.png)

flag is

***BYPASS_CTF{n0_0n3_15_ju57_4_num83r}***
