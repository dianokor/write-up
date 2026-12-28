# BYPASS CTF 2026-27 Quals - [Cryptography] Cordyceps Transmission

| Category | Points | Solved |
|---|---|---|
| Cryptography | 150 | 2026-12-26 22:31 KST |

### Description

> A terminal recovered from an abandoned Cordyceps research site contains fragments of a Firefly dispatch that never reached its destination. The communication channel suffered repeated failures, leaving damaged symbols and incomplete records throughout the transmission. The sender anticipated some of these failures and built protective measures into the dispatch. Enough of the original information may still survive to recover the report.

<br>

### Analysis

Opening the file showed `SPC9`, a 4-byte length and then plain JSON.

![File header](img/05.png)

The JSON holds 11 error-correcting code records and their specs, and the remaining 84260 bytes are ciphertext.

The bytes from the corrected records joined as hex are the token, and the SHA256 of the token is the key to the ciphertext.

For codes with short messages such as Hamming, BCH and Golay, I encoded every message in advance and picked the nearest word.

```python
def linear(r, enc):
    k = r['message_bits']; book = [enc(m) for m in range(1 << k)]
    out = ''; errs = []
    for w in r['words']:
        d = sorted((bin(c ^ w).count('1'), m) for m, c in enumerate(book))[:2]
        assert d[0][0] <= r['max_errors'] and d[0][0] < d[1][0], (r['mode'], w, d)
        out += format(d[0][1], f'0{k}b'); errs.append(d[0][0])
    # ... drop the pad_bits at the end and pack into bytes
```

![Recovering layer 1](img/02.png)

The sha256 matched, but what came out was more JSON, not the flag. Hm?

This time there are 20 ciphertexts, and the answer to one bundle goes in as the key to the next.

Each bundle has 2 puzzles, and number 20 is the flag.

The first key is recovered from tables of polynomials over F257.

Each table has 5 wrong values, so I solved it with Berlekamp-Welch.

`P` is 257.

```python
def bw(rows, K, E):
    nq = K + E; nc = nq + E
    M = [[pow(x, i, P) for i in range(nq)] + [-y*pow(x, i, P) % P for i in range(E)] + [y*pow(x, E, P) % P] for x, y in rows]
    # ... get Q and the error locator polynomial L by Gaussian elimination, then divide Q by L
```

Polynomials with fake values mixed in came up several more times in later bundles, so I kept using this function.

<br>

### Rabbit Hole

Textile Codec in bundle 6 is a puzzle about reversing 16 pieces compressed with BWT, MTF and run, in that order.

A run is two bytes, `count,index`.

I took it to mean that the same letter appears count times, and only 4 pieces had a matching CRC.

What repeats is the MTF index, not the letter, so MTF has to be applied again every time.

```python
for c, i in zip(s[::2], s[1::2]):
    if c == 0 or i >= len(t): ok = False; break
    for _ in range(c): v = t.pop(i); t.insert(0, v); L.append(v)
```

![Comparing the two readings](img/03.png)

<br>

### Exploit

The code that opens a bundle is as follows.

`prev` is the answers to the previous bundle joined with newlines.

```python
def openrec(j, i, prev):          # i starts at 1
    ct = base64.b64decode(j['archive'][i-1])
    ks = hashlib.shake_256(j['configuration']['domain'].encode() + struct.pack('>I', i) + prev.encode()).digest(len(ct))
    return zlib.decompress(bytes(a ^ b for a, b in zip(ct, ks)))
```

I read the spec of each puzzle and wrote one solver function for each.

If even one answer is wrong the zlib of the next bundle does not decompress, so it is clear right away whether it was right.

Running everything again from the start through bundle 19 opened the last 41 bytes.

![The run that printed the flag](img/06.png)

flag is

***BYPASS_CTF{4_wh15p3r_5urv1v3d_7h3_5p0r35}***
