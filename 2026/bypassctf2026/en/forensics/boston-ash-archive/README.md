# BYPASS CTF 2026-27 Quals - [Forensics] Boston Ash Archive

| Category | Points | Solved |
|---|---|---|
| Forensics | 150 | 2026-12-27 18:15 KST |

### Description

> A fire destroyed a FEDRA administrative wing in Boston, leaving behind a storage archive that appeared beyond recovery. Its remaining data contains damaged fragments, competing revisions and references to records that no longer seem to exist. Someone preserved a final account of the incident before the building burned, and the surviving pieces may be enough to reconstruct that account.

<br>

### Analysis

I opened the given SQLite file, and the recovery spec was written as JSON in the `volume` table.

![The volume spec](img/01.png)

Following the spec, I found the address, field and bus correction values by majority vote and restored the 8 lanes with GF(256) polynomials.

Keeping only the combinations that matched `stripe_hash` brought back all 234 stripes, and another SQLite file came out from inside.

![Stage 1 recovery](img/02.png)

Replaying the journal of the second SQLite file up to the digest in `page_map` gave a third SQLite file.

The third one has 32 objects, each damaged in a different way, linked by the next object ID in their `RBL7` blocks.

The token made by XORing the 32 shares unlocked `sealed_evidence`.

![The 32 blocks and the unsealing](img/03.png)

The last SQLite file has 20 bundles, and the problems in one bundle have to be solved to get the key to the next.

<br>

### Rabbit Hole

Problems 3 and 4 each had only one solution, but bundle 3 still did not open.

I had put all the earlier answers into the key, but it turned out that only the answers of the previous bundle should go in.

![Comparing key ranges](img/04.png)

For number 36, Textile Codec, I expanded a run as repeats of the same letter, and only 4 of the 16 blocks passed the CRC.

After changing a run to repeats of the MTF index, all 16 blocks came out.

<br>

### Exploit

This is the part that opens a bundle.

`dispatch` is the first key, obtained by joining the journal of the last SQLite file, and `A[last:used]` is the answers of the previous bundle.

```python
prev = dispatch if i == 1 else '\n'.join(A[last:used]).encode()
ks = hashlib.shake_256(b'BI' + struct.pack('>I', i) + prev).digest(len(ct))
r = zlib.decompress(bytes(a ^ b for a, b in zip(ct, ks)))
```

This is the part I fixed in number 36. `r` is the (count, index) byte string, `t` is the MTF table, and `L` is the restored last column of the BWT.

```python
for i in range(0, len(r), 2):
    for _ in range(r[i]):
        v = t.pop(r[i+1])
        t.insert(0, v)
        L.append(v)
```

I solved 38 problems and opened bundle 20, and the flag came out instead of a problem.

![The run that printed the flag](img/05.png)

flag is

***BYPASS_CTF{c1nd3r5_c4nn07_8ury_7ru7h}***
