# BYPASS CTF 2026-27 Quals - [Forensics] Ashen Testament

| Category | Points | Solved |
|---|---|---|
| Forensics | 200 | 2026-12-27 06:27 KST |

### Description

> The last surviving storage volume from a burned FEDRA records office has been pulled from the rubble. Its final account was never filed.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

`file` just says data, but the first sector has `ASHN2` along with the record spec in plaintext.

![Spec written in the first sector](img/01.png)

`CLK2` is clock correction values for the two media, `HIX2` is a hash chain, and `PLF2` is 16-byte fragments scattered over each medium.

I corrected the two clocks by 4311 and 6340, the most common values of `local - reference`, and dropped 3 outliers from each.

Sector 1339 has a second spec called `PLV4`, and `PLX4` fragments follow after it.

<br>

### Rabbit Hole

The spec says `trailing CRC32`, so I checked against the last 4 bytes of each sector, and 0 sectors passed.

The CRC was attached right after the record, not at the end of the sector.

Next I looked only for fragments exactly equal to the corrected time, and no combination matched from the very first stage. Hm?

![Matching the time exactly gets stuck at stage 0](img/02.png)

<br>

### Exploit

Allowing a tolerance of 5 ticks on the time linked all 24 stages, and the matching fragments turned out to be off by up to 3 ticks.

Each stage has 5 records with a valid hash, so only the ones that link to the `prev` of the next stage must be picked.

The last stage is compared with the hash written in the first sector.

```python
# fr[medium][time] = clock-corrected PLF2 fragments, W = time tolerance (5), d = image
# bys[q] = HIX2 of stage q (sector, seq, tick, id, prev, sha256)
near=lambda m,t:[x for k in range(t-W,t+W+1) for x in fr[m].get(k,[])]
# ...
for q in range(24):
    hit=[]
    for h in bys[q]:
        if h[4]!=prev: continue
        for (ia,a),(ib,b) in itertools.product(near(0,h[2]),near(1,h[2])):
            pt=bytes(x^y for x,y in zip(a+b,prev))
            for nm,pl in(('plain',pt),('cipher',a+b)):
                if hashlib.sha256(struct.pack('>HI',h[1],h[2])+h[3]+h[4]+pl).digest()==h[5]: hit.append((h,ia,ib,nm,pt))
    nxt={x[4] for x in bys.get(q+1,[])} or {d[6:38]}
    n0=len(hit); hit=[x for x in hit if x[0][5] in nxt]
    # ...
```

Collecting the three of the 24 recovered stages that start with `D` and decompressing them with zlib gives a `DISPATCH-` string.

![The dispatch string](img/04.png)

This value is the first key to the 55 `PLX4` bundles.

Each bundle holds two puzzles, and their answers become the key to the next bundle.

```python
# P[q] = fragments of bundle q with a valid CRC, prev = the two answers of the previous bundle joined with a newline
def openseq(q,prev):
    c=b''.join(P[q][k] for k in sorted(P[q]))
    k=hashlib.shake_256(b'AT'+struct.pack('>I',q)+prev.encode()).digest(len(c))
    return zlib.decompress((int.from_bytes(c,'big')^int.from_bytes(k,'big')).to_bytes(len(c),'big'))
```

A wrong answer means the zlib does not decompress, so I could check right away every time.

For linear systems with errors mixed in, I solved from randomly drawn samples and checked whether the number of wrong ones equaled the number given in the puzzle, and the rest I solved mostly with DP and backtracking.

After solving up to number 54 I opened the last bundle, and it held the flag instead of a puzzle.

![The run that printed the flag](img/05.png)

flag is

***BYPASS_CTF{ashen_testament_f2bb92ca22d2d6683f745cf3da6b7e86}***
