# BYPASS CTF 2026-27 Quals - [Cryptography] The Shifting Transmission

| Category | Points | Solved |
|---|---|---|
| Cryptography | 150 | 2026-12-27 06:09 KST |

### Description

> After the outbreak, the relay operators abandoned their last communication station.
>
> Ten damaged transmission exposures remain in a recovered recording. Their order has been lost, some orientations are uncertain, and most of their symbols are missing.
>
> The archive preserves one final encrypted transmission. Reassemble the relay's changing key and recover what the survivors were trying to say.
>
> Everything you need is inside the video.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

I extracted 780 frames from `The_Shifting_Transmission.avi` and grouped the identical ones, and there were only 16 different screens.

4 of them have the solving rules and the ciphertext written out as text.

![The rules and the ciphertext](img/01.png)

There are 10 plates, 5x5 grids with most of their letters erased.

![The 10 plates](img/02.png)

The letters stand upright, but on some plates the amber dot is at the bottom left.

This dot is originally at the top left, so I could tell that only the cell positions had been rotated.

Plates without the dot have to be tried in all four orientations.

For the rows, the first row moves down 4 times and then the new first row moves down 3 times, so the states are fixed as 8, from `12345` to `34521`.

<br>

### Exploit

2 of the 10 plates are corrupted, so I left out each of the 45 pairs in turn and assigned the remaining 8 plates to the 8 states.

If one letter lands in two places or two letters land in one place, that assignment is discarded.

```python
# P: plates read from the screens, CT: ciphertext
# orients(): returns only the rotation that puts the dot at the top left (4 directions if there is no dot)
O = {n: orients(n) for n in P}
order = [0, 1, 2, 3, 4]; STATES = [order[:]]
for n in (4, 3):
    for i in range(n):
        order[i], order[i+1] = order[i+1], order[i]; STATES.append(order[:])

def merge(m, used, st, cells):
    m2, u2 = dict(m), dict(used)
    for ch, (r, c) in cells.items():
        p = (STATES[st][r], c)
        if m2.get(ch, p) != p or u2.get(p, ch) != ch: return None
        m2[ch] = p; u2[p] = ch
    return m2, u2

def search(names, m, used, free, asg):
    if not names:
        yield m, dict(asg); return
    for deg, cells in O[names[0]]:
        for st in free:
            x = merge(m, used, st, cells)
            if x: yield from search(names[1:], *x, free - {st}, asg + [(names[0], (st + 1, deg))])

# encryption moves 1 down and 1 right, so go the other way. Next state every 5 letters
def decrypt(m):
    inv = {p: ch for ch, p in m.items()}; out = ''
    for i, ch in enumerate(CT):
        o = STATES[i // 5 % 8]
        if ch not in m: out += '?'; continue
        r, c = m[ch]; r = o.index(r)
        out += inv.get((o[(r - 1) % 5], (c - 1) % 5), '?')
    return out
# ...
for bad in combinations(P, 2):
    good = [n for n in P if n not in bad]
    good.sort(key=lambda n: len(O[n]))
    found = list(search(good, {}, {}, frozenset(range(8)), []))
    print('corrupted', bad, '-> solutions', len(found))
    sols += [(bad, *f) for f in found]
# ...
```

![The run that gave a single solution](img/03.png)

Only one solution came out, and all 25 letters were filled in.

When I checked the 10 plates against the recovered grid, only `Q3` and `B7` had two mismatched letters wherever they were placed.

![Checking the corrupted plates](img/04.png)

I split the plaintext according to `WORD LENGTHS: 5-8-5-8-7-3-4`, changed it to lowercase and joined the words with `_`.

flag is

***BYPASS_CTF{ashes_remember_every_footstep_through_the_snow}***
