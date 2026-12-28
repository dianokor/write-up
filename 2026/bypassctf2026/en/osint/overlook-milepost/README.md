# BYPASS CTF 2026-27 Quals - [OSINT] Overlook Milepost

| Category | Points | Solved |
|---|---|---|
| OSINT | 100 | 2026-12-27 22:11 KST |

### Description

> A Jackson scout found a marked trail map inside a lookout station beyond the highway. The patrol report contains measurements made from several landmarks, but some readings conflict with one another. The map may still reveal where the missing scouts stopped and what they recovered at those locations.

<br>

### Analysis

The picture is a small 148x37 PNG, yet the file is 171KB. Hm?

I split it into chunks, and most of it is `tEXt`, with the spec written inside as JSON.

![The spec written in tEXt](img/01.png)

The picture is four 37x37 maps, and in each map the coordinates are shuffled by an affine transform mod 37.

One observation is the squared distances to 6 landmarks, and exactly one of them is wrong.

The coordinates and terrain numbers of the 28 target cells are collected and hashed with SHA256 to get the first key, and the 20 notes are built so that each answer is the key to the next.

<br>

### Exploit

Each landmark color appears in only one cell per map, so I found the transform coefficients from those positions.

All four maps had a single answer.

For the target cells I searched for every cell where only 5 of the 6 were right, and again all 28 came down to one cell each.

```python
# L: logical coordinates of the landmarks, pos: pixels with the landmark colors, o: 6 squared distances, g: pixel colors
rows = [[(a, b, t) for a in range(37) for b in range(37) for t in range(37)
         if all((a*x + b*y + t - p[ax]) % 37 == 0 for (x, y), p in zip(L, pos))]
        for ax in (0, 1)]
(a, b, e), (d, f, h) = rows[0][0], rows[1][0]

s = [(x, y) for x in range(37) for y in range(37) if [x, y] not in L and
     sum((x-u)**2 + (y-v)**2 != r for (u, v), r in zip(L, o)) == 1]
x, y = s[0]
out.append([chart, x, y, legend.index(g[(a*x + b*y + e) % 37, (d*x + f*y + h) % 37])])
# ...
token = hashlib.sha256(json.dumps(out, separators=(',', ':')).encode()).hexdigest()
```

![The run that printed the first key](img/02.png)

I opened the notes exactly as the spec says.

```python
def open_page(ct, n, prev):
    key = hashlib.sha256(prev.encode() + salt).digest()
    ks = b''.join(hmac.new(key, struct.pack('>HI', n, c), 'sha256').digest()
                  for c in range(len(ct) // 32 + 1))
    return zlib.decompress(bytes(a ^ b for a, b in zip(ct, ks)))
```

Numbers 1 to 19 each hold one puzzle.

They were things like piecing together a mural from 49 rotated tiles, packing 15 pieces of cargo into containers, and the minimum-cost alignment of two sequences.

I solved them in order with the per-type solver functions I had collected while solving other challenges in the same CTF.

I did not write any new functions.

Each page has the SHA256 of its plaintext written on it, so I could check right away whether the previous answer was correct.

The 20th note was the flag.

![The run that reopened all 20 notes with the answers found](img/03.png)

flag is

***BYPASS_CTF{7h3_r04d_83nd5_70w4rd_h0m3}***
