# BYPASS CTF 2026-27 Quals - [Cryptography] When the Network Went Dark

| Category | Points | Solved |
|---|---|---|
| Cryptography | 200 | 2026-12-27 14:37 KST |

### Description

> Decades after the outbreak, an abandoned FEDRA relay network continues to transmit fragmented recordings. The operators are long gone, but something within the corrupted signals has survived.
>
> **Flag format:** `BYPASS{...}`

<br>

### Analysis

There are two attachments: `cordyceps.py`, which made the data, and its output `recovered_signal.json`.

```python
def profile():
    z = [rng.randrange(-2, 3) for _ in range(6)]
    return z + [z[i] * z[(i + 1) % 6] for i in range(6)] + [z[0] * z[2] * z[4]]
# ...
            a = random_matrix(1, N, q)[0]
            g = rng.randrange(1, q)
            b = [
                (
                    sum(x * s[j] for x, s in zip(a, S))
                    + g * sum(x * e[j] for x, e in zip(H[t], E))
                ) % q
                for j in range(C)
            ]
            rows.append([t, g, a, b])
```

In one line, it is `b = a*S + g*(H[t]*E) mod q`.

`S` (38x6) and `E` (13x6) are secret matrices drawn anew for each prime, and `t`, `g`, `a` and `b` are in the file as they are.

`H` is 144x13, and each row is made of 6 values in [-2,2], 6 products of neighbors and one `z0*z2*z4`.

All 12 primes share this one `H` of small integers.

This is the weak point.

The key is a hash of the 12 `S` matrices and the first 6 columns of `H`, and there is an HMAC tag, so I could check right away whether a key was correct.

![Shape of the data](img/01.png)

<br>

### Rabbit Hole

The first two attempts ended with only looking at the shape of the data.

I also tried to check the solve script on fake data with a known flag, but the HMAC of the real data matched first, so I stopped partway.

<br>

### Exploit

Dividing `b` and `a` by `g` gives `v = a'*S + H[t]*E`.

Taking the `a'` part out of `v` leaves only a mix of `H` columns, so the space spanned by the 38 columns of `a'` and the 6 columns of `v` contains combinations of `H` columns.

I left the 12 values of `t` missing for each prime free with unit vectors, and used CRT to combine the integer vectors that fall in this space for every prime into a 144-dimensional lattice.

```python
# n: 144 / caps: [q, rows] per prime / P: product of the 12 primes / rref: Gaussian elimination mod q
# pari: cypari2 / IntegerMatrix, LLL: fpylll / lg: prints the time (some lines are left out)
gens=[]; per=[]
for q,rows in caps:
    ts=[r[0] for r in rows]; om=sorted(set(range(n))-set(ts))
    Ap=[]; V=[]
    for t,g,a,b in rows:
        gi=pow(g,-1,q); Ap.append([x*gi%q for x in a]); V.append([x*gi%q for x in b])
    per.append((q,ts,Ap,V))
    G=[]
    # ... put the 38 columns of Ap and the 6 columns of V into G as vectors of length 144
    for t in om: G.append([1 if i==t else 0 for i in range(n)])
    R,piv=rref(G,q,n); assert len(R)==56,len(R)
    gens+= [[x*(P//q) for x in r] for r in R]
H=pari.mathnfmodid(pari.matrix(n,len(gens),[gens[c][r] for r in range(n) for c in range(len(gens))]),P)
B=[[int(H[c][r]) for r in range(n)] for c in range(n)]   # column c is a basis vector
M=IntegerMatrix.from_matrix(B); LLL.reduction(M); lg('LLL done')
```

I estimated about 2^88 for vectors that mix `H` columns and about 2^97 for the rest, so running LLL would probably separate them.

The lengths that came out 2 minutes later were 2^88.5~2^88.9 for the first 13, and jumped to around 2^100 from the 14th on.

The first 13 are `H` columns mixed with large coefficients, so they are not `H` yet.

Switching to the lattice of all integer vectors in the same 13-dimensional space brought the lengths down to 16~36, and searching there for vectors with every entry in [-2,2] gave exactly 6.

```python
k=13
S13=[[int(x) for x in M[i]] for i in range(k)]
K1=pari.matkerint(pari.matrix(k,n,[x for r in S13 for x in r]))          # n x (n-k)
K1t=pari.mattranspose(K1)
Sat=pari.matkerint(K1t)                                                  # n x k
# ... move the columns of Sat into Sb, then enumerate length 26 or less in M2, reduced with LLL and BKZ
    if v and max(map(abs,v))<=2 and any(v):
        s=next(1 if x>0 else -1 for x in v if x); v=[s*x for x in v]
        if v not in cand: cand.append(v)
# ...
strains=sorted(cand)
```

These 6 are the first 6 columns of `H`.

Their signs and order are unknown, but the generator also normalizes the signs and sorts them before hashing, so it does not matter.

Now solving `[a' | 13-dimensional basis] x = v` for each prime gives `S` in the first 38 rows.

```python
# solve: solves a linear system mod q
mats=[]
for (q,ts,Ap,V) in per:
    A=[Ap[k_]+[Sb[c][t]%q for c in range(k)] for k_,t in enumerate(ts)]
    X=solve(A,V,q); mats.append([row[:] for row in X[:38]])
key=hashlib.sha256(b"CORDYCEPS/2\x00"+json.dumps([mats,strains],separators=(",",":")).encode()).digest()
```

I computed the HMAC with the key I made, it matched the tag, and the flag came out.

![The run that printed the flag](img/02.png)

flag is

***BYPASS{the_infection_outlived_the_network_bb44fd920c4bb893a5893dbd70065310}***
