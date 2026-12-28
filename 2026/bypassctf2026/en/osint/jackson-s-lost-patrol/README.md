# BYPASS CTF 2026-27 Quals - [OSINT] Jackson's Lost Patrol

| Category | Points | Solved |
|---|---|---|
| OSINT | 150 | 2026-12-27 06:14 KST |

### Description

> A Jackson patrol disappeared while searching the abandoned highway, and the settlement has received no word since. Ellie recovered a folded survey map and a collection of uncertain sightings from their last shelter. The landmarks are familiar, but the observations do not align with the map as expected. Somewhere in those scattered records lies the route they actually followed.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

The attachment is one small 186x31 image, and opening it just shows what looks like noise.

In the PNG chunks, `tEXt` has the solving spec written as JSON, and a chunk called `caPT` holds the ciphertext.

The image is 6 maps of 31x31, and the coordinates of each map are scrambled by an affine transform mod 31.

I had to unscramble the maps, find the center coordinates of the 54 sightings of 5x5, and make the key from a token, the SHA256 of those coordinates put into JSON.

<br>

### Exploit

I worked out the transform from the positions of the anchors, whose colors are fixed, and restored the maps.

The sightings are rotated or flipped and up to 2 cells can be wrong, so I tried all 8 orientations at every position.

```python
# pos = screen coordinates of the 5 anchors, M = 31, t = board with colors turned into terrain numbers, L = restored board
q=np.array([a[:2] for a in pos]);b=q[0];B=np.stack([q[1]-b,q[2]-b],1)%M
# ...
for x in range(M):
    for y in range(M):
        X,Y=(B@np.array([x,y])+b)%M;L[y,x]=-1 if (x,y) in AN else t[Y,X]
# ...
# s = one 5x5 sighting
s=np.array(s);O=[np.rot90(f,k) for f in (s,s.T) for k in range(4)]
r=sorted((min(int((L[y-2:y+3,x-2:x+3]!=o).sum()) for o in O),x,y) for x in range(2,29) for y in range(2,29))
```

Each sighting had one position with only 2 cells wrong, and the next best position was always off by 12 cells or more.

Decrypting `caPT` with these coordinates gave one more image.

![The second image](img/01.png)

I looked for places in the letter grid on the left that match the color patterns of PLATE A-F, and each plate has three.

It says 1 of the 15 squared distances at the bottom is wrong, so I picked the combination where 14 are right.

Reading the letters in the order of the numbers on the plates and decoding them as Base32 gave a string starting with `DISPATCH-`, and this is the key to the first record.

The records are the 17 `aSTr` chunks of the second image, and the answers of the two puzzles in each record joined by a newline are the key to the next record.

```python
# C = aSTr chunks, seq = record number, prev = answers of the previous record
def dec(seq,prev):
    c=C[seq];k=hashlib.shake_256(b'BT'+struct.pack('>I',seq)+prev.encode()).digest(len(c))
    return zlib.decompress(bytes(a^b for a,b in zip(c,k))).decode()
```

The puzzles are things like polyomino filling, nonograms and knapsack, and if an answer is wrong zlib does not decompress, so I could tell right away.

<br>

### Rabbit Hole

Record 11 asks to find the position of a beacon from 35 distance records and also to write the numbers of the corrupted records.

It says 17 point to the real beacon, 15 point to a fake beacon, and 3 have altered values.

I wrote only the 3 altered ones, and the next record did not open. Hmm?

I counted the 15 pointing to the fake beacon as corrupted records too and wrote all 18, and it opened.

```python
# S = 35 distance records (converted to global coordinates), t = real beacon, f = fake beacon
# alt = the 3 altered ones, non = the 18 that do not match the real beacon
# bad = numbers of the wrong coordinate pairs, r = answer of the second puzzle, finish = function that opens the next record with this answer
ok=lambda r:{i for i,g,d in S if sum((u-v)**2 for u,v in zip(g,r))==d}
alt=sorted(i for i,_,_ in S if i not in ok(t)|(ok(f[0]) if f else set()))
non=sorted(i for i,_,_ in S if i not in ok(t));print(alt,len(non))
# ...
for c in (alt,non):
    try: finish(11,[','.join(map(str,t))+'|'+','.join(bad)+'|'+','.join(c),';'.join(r)]);break
    except Exception as e: print('no',e)
```

I solved up to record 16 and opened the last record, 17, and it held the flag instead of puzzles.

```text
rec 16 ok 5227
rec 17 ok 36
TERMINAL BYPASS_CTF{7h3_5n0w_k3p7_0ur_53cr37}
```

flag is

***BYPASS_CTF{7h3_5n0w_k3p7_0ur_53cr37}***
