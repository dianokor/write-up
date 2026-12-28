# BYPASS CTF 2026-27 Quals - [Steganography] The Last Exposure

| Category | Points | Solved |
|---|---|---|
| Steganography | 100 | 2026-12-26 15:26 KST |

### Description

> Long after the infected breached the quarantine zone, Camera 07 was still recording.
>
> Forty seconds of footage survived the collapse. An empty corridor, flickering lights, and a silence broken only by the failing recorder.
>
> The archived transmission is fragmented, corrupted, and contaminated with false records. Somewhere within the footage, the original message remains intact.
>
> **The camera never blinked. But something between its memories changed.**
>
> Recover the authentic transmission.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

Unpacking the archive gives `footage.avi`. It is an uncompressed grayscale video with 960 frames.

There is one information screen at the start of the video and one at the end.

![The information screens at the start and end](img/01.png)

It shows the phrase `SAME CAP-ID = SAME EXPOSURE`.

Checking the CAP numbers in the captions showed that they increase in order, but now and then an earlier number appears again.

![Two frames with the same CAP number](img/02.png)

There are 20 such pairs, and subtracting the two frames leaves only pixels whose brightness differs by 4.

![Differences of the 20 pairs](img/03.png)

The differences come out as text. Each piece has a sequence number and tags for the previous and next pieces.

<br>

### Rabbit Hole

Joining the pieces whose `PREV` and `NEXT` matched gave as many as 3 sentences that start with `BYPASS_CTF{` and end with `}`.

The tag calculation was correct for all three, so this alone could not pick one.

<br>

### Exploit

It looked like I only had to keep the chain that ends with `EXPECTED END TAG: 61c61436` from the last screen.

```python
# 1) extract the differences between frames with the same CAP number as an image  2) verify the pieces read from the image with the tag chain
import collections, hashlib, sys
import numpy as np
from PIL import Image
d = np.fromfile(sys.argv[1], np.uint8)
f = np.stack([d[0x4e8 + i*129608:][:129600].reshape(270, 480)[::-1] for i in range(960)])
g = collections.defaultdict(list)
for i in range(72, 900):                      # leave out the information screens at the start and end
    g[f[i][242:268, 60:190].tobytes()].append(i)
pairs = sorted(v for v in g.values() if len(v) == 2)
print('frames sharing a CAP number:', len(pairs), 'pairs')
im = [((f[a][24:200, :430] != f[b][24:200, :430])*255).astype('uint8') for a, b in pairs]
Image.fromarray(np.vstack([np.hstack(im[j:j+4]) for j in range(0, 20, 4)])).save('work/diff.png')

# values read from diff.png: number PREV NEXT DATA
rec = [r.split() for r in '''03 616aaf03 f939324b n0_s1gn4l_
03 84437af6 8238ab5a n3v3r_
# ...
05 92f3b4e7 a769b943 }'''.splitlines()]
tag = lambda p, n, s: hashlib.sha256(f'{p}|{n}|{s}'.encode()).hexdigest()[:8]
for n, p, x, s in rec:
    print(n, p, x, s.ljust(12), 'ok' if tag(p, n, s) == x else 'BAD ' + tag(p, n, s))
def walk(t, k, s):
    if k == 6:
        print('end tag', t, 'match' if t == '61c61436' else 'mismatch', s)
    for n, p, x, y in rec:
        if int(n) == k and p == t and tag(p, n, y) == x: walk(x, k + 1, s + y)
walk('9f07be62', 1, '')
```

![The run that printed the flag](img/05.png)

flag is

***BYPASS_CTF{th3_c4m3r4_n3v3r_bl1nk3d}***
