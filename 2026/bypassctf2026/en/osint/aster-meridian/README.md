# BYPASS CTF 2026-27 Quals - [OSINT] Aster Meridian

| Category | Points | Solved |
|---|---|---|
| OSINT | 250 | 2026-12-27 02:20 KST |

### Description

> A Firefly surveyor vanished outside the quarantine zone. A weathered map is the only surviving record of her final journey.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

The attachment is a single image, `Aster_Meridian.png`.

![The challenge image](img/Aster_Meridian.png)

The map on the left is 96x96 cells, and every cell has one background color and one character. On the right are 11x11-cell plates A-F and the distance table `SURVEY R2 - 1 BAD`, and at the very bottom is `DISPATCH B32 / A-F`.

It looked like I had to find the color pattern of each plate on the map, read the characters in number order and decode them as base32.

I opened it with PIL and printed `im.info`, and a text chunk called `field-record` held the grid coordinates and the distance table as they are. I used these values for the coordinates to cut the cells.

I rotated and flipped the plates and compared them against the whole map. Every plate had exactly 3 places where 118 of the 121 cells matched. Hmm?

The pattern alone could not decide, so the distance table was needed. For each of the 729 combinations of positions for the six plates, I compared the sum of the squared coordinate differences with the distance table.

```python
import itertools, json
from collections import Counter
import numpy as np
from PIL import Image

im = Image.open('Aster_Meridian.png')
R = json.loads(im.info['field-record'])
a = np.array(im.convert('RGB'))

def bg(x, y, s, r, c):          # background color of the cell, minus the text and number label colors
    k = Counter(map(tuple, a[y+r*s:y+r*s+s, x+c*s:x+c*s+s].reshape(-1, 3).tolist()))
    for t in ((22, 35, 40), (251, 248, 235)):
        k.pop(t, None)
    return next(iter(k))

x, y, s, n = R['atlas']
A = np.array([[bg(x, y, s, r, c) for c in range(n)] for r in range(n)])

cand = []
for x, y, s, m in R['plates']:
    P = np.array([[bg(x, y, s, r, c) for c in range(m)] for r in range(m)])
    cand.append([(r, c) for f in (P, P[:, ::-1]) for k in range(4)
                 for T in [np.rot90(f, k)]
                 for r in range(n-m+1) for c in range(n-m+1)
                 if (A[r:r+m, c:c+m] == T).all(2).sum() >= 100])

def bad(p):
    d = lambda i, j: (p[i][0]-p[j][0])**2 + (p[i][1]-p[j][1])**2
    return [('ABCDEF'[i]+'ABCDEF'[j], v, d(i, j)) for i, j, v in R['range2'] if d(i, j) != v]

best = sorted(itertools.product(*cand), key=lambda p: len(bad(p)))
print(best[0], bad(best[0]))
print(len(bad(best[1])))
```

```text
((16, 2), (58, 44), (72, 44), (72, 2), (30, 58), (58, 72)) [('CD', 1901, 1764)]
4
```

This is the only combination with just one mismatch, and the next one has 4. The value written wrong on purpose is `CD 01901`, and the real value is 1764.

![Red boxes are the real positions, gray boxes are fakes with only the same pattern](img/w_01_positions.png)

Grouping cells with the same glyph shape gave exactly 32 kinds, so I named each kind. Reading from A to F in number order gives 92 characters.

```text
IREVGUCBKRBUQLJQGE3DEOKDIMYEGRJQGAYUCNJXHFCDKNJUII4EIRRQGE4EMNKCGVCEIMCGGVDEIOJZG4YDKQKDIFCA
-> DISPATCH-01629CC0CE001A579D554B8DF018F5B5DD0F5FD99705ACAD
```

<br>

### Rabbit Hole

It decoded cleanly, but it is not in the flag format. Should I just put the braces around it and submit, or are there more steps left? How was I supposed to read this..

It was also strange that a picture made only of flat-colored cells was as big as 754KB. I listed the PNG chunks from beginning to end.

```python
import struct
b = open('Aster_Meridian.png', 'rb').read()
o, REC = 8, {}
while o < len(b):
    size, t = struct.unpack('>I4s', b[o:o+8])
    d = b[o+8:o+8+size]
    o += 12 + size
    if t == b'tEXt':
        print(d.decode())
    if t == b'aSTr':
        REC[int.from_bytes(d[:4], 'big')] = d[4:]
print(len(REC))
```

After the image data there is one more text chunk called `archive-record`, and 61 chunks of a type I had never seen, `aSTr`, are attached. It did not show up in `im.info` at first because I had printed it before the image data was read.

```text
"transport":"PNG ancillary aSTr payload: sequence:u32be | ciphertext; inflated UTF-8 HTML. Observations in application/json blocks."
"stream":"XOR SHAKE256(domain ASCII || sequence u32be || previous UTF-8); inflate zlib"
"domain":"AM"
"initial":"recovered dispatch"
"previous":"canonical record answers in printed order, joined by LF, no trailing LF"
"terminal":"UTF-8 flag"
```

It is a chain where the answer of the previous record becomes the key to the next one. The first key is the DISPATCH string I had just obtained, and number 61 is the flag.

<br>

### Exploit

I wrote a function that opens a record as described.

```python
import hashlib, html, json, re, zlib

def rec(n, prev):
    key = hashlib.shake_256(b'AM' + n.to_bytes(4, 'big') + '\n'.join(prev).encode()).digest(len(REC[n]))
    return zlib.decompress(bytes(p ^ q for p, q in zip(REC[n], key))).decode()

def files(h):                   # data of each puzzle in the record
    return [{f['name']: f.get('json', f) for f in json.loads(j)}
            for j in re.findall(r'<script type="application/json">(.*?)</script>', h, re.S)]

h = rec(1, ['DISPATCH-01629CC0CE001A579D554B8DF018F5B5DD0F5FD99705ACAD'])
print(re.findall('<h2>(.*?)</h2>', h))
```

```text
['Interference Spectrum', 'State Bus']
```

Each record holds two puzzles. If even one answer is wrong, the next record gives a zlib error, so I could tell right away whether it was right.

`State Bus` in record 1 gives a table of state, input, output and next state, and asks to trace the inputs back from the outputs.

```python
o = files(h)[1]['observations.json']
T = {(s, out): (inp, nxt) for s, inp, out, nxt in o['probes']}
s, r = 0, ''
for out in o['target']:
    inp, s = T[s, out]
    r += str(inp)
print(hashlib.sha256(r.encode()).hexdigest() == o['answer_sha256'])
```

I got stuck once on `Fragmented Seating` in record 4. It is a puzzle about lining up ten people, and the `before` constraint had `value: 0` attached, so I read it as meaning false, and record 5 did not open.

Looking at the puzzle text again, before is only described as "a strictly earlier than b". I ignored value and solved it again, and it opened.

```python
def seating(S):
    for p in itertools.permutations(range(10)):
        q = dict(zip(S['names'], p))
        ok = {'distance': lambda d, v: abs(d) == v,
              'before':   lambda d, v: d < 0,          # value is not used
              'parity':   lambda d, v: abs(d) % 2 == v,
              'gap':      lambda d, v: abs(d) >= v}
        if all(ok[c['kind']](q[c['a']] - q[c['b']], c['value']) for c in S['constraints']):
            return ','.join(sorted(q, key=q.get))
```

`Last Logbook` in record 14 is a puzzle about joining text fragments split in half. I narrowed the candidates by the clock offset, kept only the pairs whose SHA-256 matched, and then followed the chain backwards from the last entry.

```python
def logbook(f):
    H, half, V = f['headers.json'], {}, {}
    for m in ('amber', 'obsidian'):
        off = Counter(c['raw'] - c['trusted'] for c in H['clock_calibration']
                      if c['medium'] == m).most_common(1)[0][0]
        half[m] = [(x['raw_time'] - off, x['fragment']) for x in f[m + '.json']['fragments']]
    for h in H['headers']:
        near = [{x for t, x in half[m] if abs(t - h['time']) <= 2} for m in half]
        for p in map(''.join, itertools.product(*near)):
            s = f"{h['id']}|{h['sequence']}|{h['time']}|{p}|{h['parent']}"
            if hashlib.sha256(s.encode()).hexdigest() == h['digest']:
                V[h['digest']] = (h, p)
    chain, cur = [], H['terminal']
    while cur != H['genesis']:
        chain.append(V[cur])
        cur = V[cur][0]['parent']
    chain.reverse()
    return ','.join(h['id'] for h, _ in chain) + '|' + \
           hashlib.sha256(''.join(p for _, p in chain).encode()).hexdigest()
```

I worked through the rest one by one in the same way. After solving up to record 36, from record 37 on the puzzles I had already seen came up again with only the data changed. I fed the new data to the solvers I had already written and ran them up to record 60.

Opening record 61 with the two answers of record 60 gives the flag.

```python
print(rec(61, answers[60]))     # answers[60] holds the two answers of record 60
```

The boxes on the map were drawn separately to show the positions.

flag is

***BYPASS_CTF{aster\_meridian\_4736c9080580fed527069271c3a36b3f}***
