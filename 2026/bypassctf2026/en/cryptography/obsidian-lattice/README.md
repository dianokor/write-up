# BYPASS CTF 2026-27 Quals - [Cryptography] Obsidian Lattice

| Category | Points | Solved |
|---|---|---|
| Cryptography | 200 | 2026-12-27 18:36 KST |

### Description

> The Fireflies concealed the results of a failed expedition in the records of an isolated research facility. Years later, the archive has resurfaced.

<br>

### Analysis

The attachment is a single file, `Obsidian_Lattice.json`, which holds `bench`, `streams` and `archive`.

`bench` has 18 rows of the form `a,b,c,(ab+c) mod p`, but `p` is missing.

I subtracted the result from `ab+c` for each row and took the gcd, and got 1.

So I tried candidates for `p` one by one, and exactly one prime came out, matching only 15 of the 18 rows.

![The run that left only one prime candidate](img/01.png)

Fitting the `calibration` in `streams` showed that tag was an affine transform of x and export was an affine transform of y.

`samples` gives the values of two polynomials only as a sum and a product, so I undid the export and got the two values as the roots of a quadratic.

There was no way to know which root belonged to which polynomial, so I repeatedly picked 10 samples, guessed one root for each and interpolated at degree 9.

```python
for si,s in enumerate(d['streams']):
    # ... rows = (x, two roots) per sample. None if there are no roots
    good=[r for r in rows if r[1]]
    random.seed(1); found={}
    for it in range(20000):
        sub=random.sample(good,10)
        pts=[(x,rr[random.randrange(2)]) for x,rr in sub]
        c=interp(pts)                            # interp = Lagrange interpolation
        ok=sum(ev(c,x) in rr for x,rr in good)   # ev = polynomial value
        if ok>=20:
            found[tuple(c)]=ok
```

Each stream gave two polynomials that match 37 of the 44.

I joined the coefficients as u16be as described in `packing`, and the CRC32 matched for only one order, which gave the dispatch.

![The order whose CRC32 matched, and the dispatch](img/02.png)

<br>

### Exploit

The 55 folios in `archive` form a chain where the answer to one folio is the key to the next, and the first key is the dispatch.

```python
def dec(i,prev):   # i starts at 1, the first prev is the dispatch
    ct=bytes.fromhex(E[i-1])
    ks=hashlib.shake_256(b'OL'+i.to_bytes(4,'big')+prev.encode()).digest(len(ct))
    return zlib.decompress(bytes(a^b for a,b in zip(ct,ks))).decode()
```

Opening the first folio showed two puzzles inside.

I wrote a solver for each puzzle name, solved them, and joined the two answers with LF to open the next folio.

![The two answers of the first folio](img/03.png)

There are 54 folios like this and 108 puzzles (94 kinds).

<br>

### Rabbit Hole

A wrong answer breaks the zlib of the next folio, and it broke twice.

For Reversible Loom in folio 5 I wrote the rule and the rotation count as `193,2`, and number 6 did not open.

I tried all four combinations of left/right and rotation direction. I had read the rotation direction backwards, and it opened with `193,45`.

Fragmented Seating in folio 45 is a puzzle about seating ten people to satisfy 32 conditions.

All 15 `before` conditions had a `value` of 0, so I read them as meaning that a is not in front.

Exactly one arrangement came out, but number 46 did not open. Hmm?

```python
def fragmented_seating(rec):
    # ...
    def ok(c,pos):   # c = (a, b, kind, value), pos = seat of each person
        a,b,k,v=c; pa,pb=pos[a],pos[b]; d=abs(pa-pb)
        if k=='distance': return d==v
        if k=='parity': return d%2==v
        if k=='gap': return d>=v
        # BEFORE_MODE 0 = read value as true/false, 1 = ignore value
        if k=='before': return (pa<pb)==bool(v) if BEFORE_MODE==0 else pa<pb
```

When I ignored `value` and only required a to be in front, I got exactly the reversed seating, and number 46 opened.

From number 48 on, only puzzles that had already appeared came up, so the solvers I had made passed them as they were.

Opening number 55 with the answer to number 54 gave the flag instead of a puzzle.

![The run that printed the flag](img/04.png)

flag is

***BYPASS_CTF{obsidian_lattice_585116ffe1087faf5185db9c00b2f23a}***
