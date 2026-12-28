# BYPASS CTF 2026-27 Quals - [Forensics] Firefly Darkroom

| Category | Points | Solved |
|---|---|---|
| Forensics | 150 | 2026-12-27 18:13 KST |

### Description

> A hidden Firefly laboratory yielded two sets of photographic exposures from shortly before its evacuation. Both appear to depict the same scenes, yet the images differ in orientation, color and certain unexpectedly small details. Someone may have used the second exposure to preserve information that could not safely be written down. The surviving photographs hold enough evidence to investigate what was changed.

<br>

### Analysis

The BMP header gives the size as 39798 bytes, but the actual file is 641826 bytes.

Opening the place where the picture ends showed JSON after `SNTRAIL1`.

![Trailer attached after the BMP](img/01.png)

The whole format is written in the JSON.

There are 12 pairs of 23x23 panels, and the second exposure has a changed rotation/reflection, cyclic shift, channel order and per-channel offset.

Only one transform per panel fit the anchor coordinates given with it.

After aligning them, I read the channel value difference at the specified coordinates, +1 as 1 and -1 as 0.

The bits joined and converted to hex are the token, and the SHA256 of the token is the key to the ciphertext attached behind.

![Recovering the token and checking the sha256](img/02.png)

<br>

### Exploit

What came out was another BMP, and it has another trailer, `BMF3`, at the very end. Huh?

![Trailer of the stage 2 BMP](img/03.png)

This time I read the places where the blue channel had changed and got a `DISPATCH-...` string.

It matched the CRC32 written in the trailer.

After that there are 19 packets.

The key to the first packet is this string, and from then on the key is the answers of the previous record joined with a newline.

```python
def dec(i, prev):   # pk = packet list, prev = first key or the answers of the previous record
    ks = hashlib.shake_256(b'SN' + i.to_bytes(4, 'big') + prev).digest(len(pk[i-1]))
    return zlib.decompress(bytes(x ^ y for x, y in zip(pk[i-1], ks)))
```

There are 18 records with two puzzles each, 36 in total.

If even one answer is wrong, zlib will not decompress, so if the next packet opens, the answers are right.

More than half of the puzzles had wrong observations or decoys mixed in, so many times I drew a sample, solved the equations and counted how many of the rest agreed.

Below is the F257 affine recovery from record 2.

```python
# P: 30 (input, output) pairs, modsolve: finds the unique solution with Gaussian elimination mod p
for k in range(6):
    while True:
        S = random.sample(P, 7)
        v = modsolve([x + [1, y[k]] for x, y in S], p)
        if v is None: continue
        good = sum((sum(a*b for a, b in zip(v, x + [1])) - y[k]) % p == 0 for x, y in P)
        if good >= 25: rows.append(v); break
```

I solved the rest to suit each puzzle.

I used integer programming for the grid recovery, backtracking for the 49 tiles and the polyominoes, DP for the sequence alignment and the triangulation, and branch and bound for the placement.

After entering the answers up to number 18, the flag came out of packet 19.

![The run that printed the flag](img/04.png)

flag is

***BYPASS\_CTF{wh47\_7h3\_l19h7\_l3f7\_83h1nd}***
