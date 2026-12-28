# BYPASS CTF 2026-27 Quals - [Cryptography] Firefly Archive

| Category | Points | Solved |
|---|---|---|
| Cryptography | 200 | 2026-12-27 06:11 KST |

### Description

> Deep inside an abandoned FEDRA research facility, the Fireflies discovered two encrypted archives documenting the same Cordyceps mutation. Something changed between the recordings. Hidden within their disagreement lies the last surviving secret.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

The attachments are the generator code, `challenge.py` and `jet_spec.py`, and its output, `instance.json`.

Reading the code, it makes 7 lines and uses their 21 intersection points.

Each point gets a slope and a curvature, and the two archives `vellum` and `glass` differ only in the curvature.

What is left in each archive is not the points but only the moments up to degree 25, mixed with random weights.

`glass` holds the values after a projective transformation, a Cremona transformation and another projective transformation on top of that.

The key is the SHA256 of `(x, y, curvature difference)` collected for each point and sorted.

Recovering the points from both archives and bringing `glass` back to the original coordinates should do it.

<br>

### Exploit

I built a Hankel matrix from the moments, and its rank is 63.

There are 21 points with 3 each, the value, the slope and the curvature, so the count fits.

Factoring `H`, the minimal polynomial of the multiply-by-x matrix, gives every factor cubed, and the roots are the x coordinates of the points.

y comes out as `G(x)`. Differentiating once gives the slope, and differentiating twice and dividing by 2 gives the curvature.

```python
# L(u, v): the moment at the product of two monomials, B: the 63 basis monomials of the Hankel matrix
HB = flint.nmod_mat([[L(u, v) for v in B] for u in B], P)
Hx = flint.nmod_mat([[L(u, (v[0]+1, v[1])) for v in B] for u in B], P)
Hy = flint.nmod_mat([[L(u, (v[0], v[1]+1)) for v in B] for u in B], P)
Mx = HB.solve(Hx); My = HB.solve(Hy)
e0 = flint.nmod_mat([[1 if i == 0 else 0] for i in range(n)], P)
vs = [e0]
for _ in range(n):
    vs.append(Mx*vs[-1])
V = flint.nmod_mat([[int(vs[k][i, 0]) for k in range(n)] for i in range(n)], P)
c = V.solve(vs[n]); g = V.solve(My*e0)
H = flint.nmod_poly([(-int(c[k, 0])) % P for k in range(n)]+[1], P)
G = [int(g[k, 0]) for k in range(n)]
# ... find the roots of H in F_p[i] and collect them in roots
G1 = [k*G[k] % P for k in range(1, n)]
G2 = [k*G1[k] % P for k in range(1, n-1)]
ev = lambda poly, x: sum_horner(poly, x)
jets = []
for x in roots:
    jets.append((x, ev(G, x), ev(G1, x), ev(G2, x)/2))
```

Now the transformation of `glass` has to be undone.

A Cremona transformation turns lines into conics, so I took 5 points at a time and looked for conics through 6 or more points, and exactly 7 came out.

These 7 have rank 3, so substituting the points into 3 independent ones among them leaves just one projective transformation.

I matched up 4 lines at a time and found the transformation that sends all 21 points onto the original points.

```python
# Q: coefficients of 3 independent conics, W: the values of those equations at the glass points
# opair, gpair: the point where two lines (two conics) meet, frame: the matrix that sends four points to the reference frame
for a, b, c, d in itertools.permutations(range(7), 4):
    src = [W[gpair(0, 1)], W[gpair(2, 3)], W[gpair(0, 2)], W[gpair(1, 3)]]
    dst = [(*opair(x, y), ONE) for x, y in ((a, b), (c, d), (a, c), (b, d))]
    try:
        t = mm(frame(dst), inv3(frame(src)))
    except (ZeroDivisionError, ValueError):
        continue
    ok = True
    for w in W:
        im = mv(t, w)
        if not im[2] or normalize(im) not in oset:
            ok = False; break
    if ok:
        T = t; print('match', (a, b, c, d)); break
assert T is not None
M6 = mm(T, Q)
records = []
for gj in G:
    x0, y0, s, c = tq_jet(gj, M6)     # carry the point, slope and curvature through the quadratic map M6
    aj = apt[(x0, y0)]                # the vellum values at the same point
    assert s == aj[2], 'slope mismatch'
    records.append((x0, y0, c - aj[3]))
# ...
ordered = sorted(records, key=lambda r: (r[0].pair(), r[1].pair()))
raw = b''.join(struct.pack('>II', *v.pair()) for r in ordered for v in r)
key = hashlib.sha256(b'jet-switch/v1/key/' + raw).digest()
```

The slopes of the 21 restored points were all the same as in `vellum`, and the HMAC of the key made from the curvature differences matched too.

![The run from recovering the points to the flag](img/01.png)

flag is

***BYPASS_CTF{second_order_descent_7497eb5d25611640406119fd7a02f154}***
