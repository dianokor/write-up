# BYPASS CTF 2026-27 Quals - [Cryptography] The Vaccine Courier

| Category | Points | Solved |
|---|---|---|
| Cryptography | 100 | 2026-12-26 14:48 KST |

### Description

> A Firefly courier carried a coded medical dispatch toward the hospital, but the terminal was damaged before it arrived. Redundant observations survived alongside damaged symbols and torn sequences. Recovering the communication requires understanding how the sender protected the information before it was lost.

<br>

### Analysis

The attachment is a single `.dat` file. Removing the first 8 bytes (`VAC4` and the length) leaves JSON.

`records` holds 5 kinds of damaged codes along with their rules, and `notebook` holds 22 encrypted notes.

![Structure of the attachment](img/01.png)

The hex made by decoding the 5 codes and joining the results is the key to the first note. After that, the answer to each note is the key to the next.

The messages in the first three codes are at most 8 bits, so I encoded every one of them and picked the closest.

I solved the convolutional code with Viterbi and the F257 polynomial with Berlekamp-Welch.

![The token and the first notes](img/02.png)

Note 1 opened with the token. But each note holds a different puzzle. Hm?

![The puzzles in the notes](img/04.png)

<br>

### Exploit

If even one character of an answer is wrong, the zlib of the next note does not decompress, so I could solve them one at a time and check as I went.

```python
def page(n, prev):
    N = J['notebook']; pg = N['pages'][n - 1]
    key = hashlib.sha256(prev.encode() + bytes.fromhex(N['salt'])).digest()
    body = base64.b64decode(pg['body'])
    ks = b''.join(hmac.digest(key, struct.pack('>HI', n, c), 'sha256') for c in range(len(body) // 32 + 1))
    t = zlib.decompress(bytes(x ^ y for x, y in zip(body, ks)))
    assert hashlib.sha256(t).hexdigest() == pg['sha256']
    return t
```

Note 1 mixes the values of two polynomials without any order. The sum and product do not depend on order, so I restored `P+Q` and `P*Q` first and separated the two with the square root of `(P+Q)^2-4PQ`.

Note 7 is solved by the same function once the prime and the coordinates are found.

```python
# rs: Berlekamp-Welch, solve_mod: Gaussian elimination mod p, mulp: polynomial multiplication
def pairs(rows, deg, e, p):                      # unordered values of two polynomials: restore the sum and the product, then split them with the square root of the discriminant
    S, good = rs([(x, (a + b) % p) for x, a, b in rows], deg + 1, e, p)
    g = {x for x, _ in good}
    M = solve_mod([[pow(x, i, p) for i in range(2 * deg + 1)] + [a * b % p] for x, a, b in rows if x in g], p)
    D = [(s - 4 * m) % p for s, m in zip(mulp(S, S, p), M)]
    r = [0] * deg + [next(i for i in range(p) if i * i % p == D[-1])]
    for i in range(deg - 1, -1, -1):
        r[i] = (D[deg + i] - sum(r[a] * r[deg + i - a] for a in range(i + 1, deg))) * pow(2 * r[deg], -1, p) % p
    assert mulp(r, r, p) == D
    h = pow(2, -1, p)
    P, Q = sorted([[(s + d) * h % p for s, d in zip(S, r)], [(s - d) * h % p for s, d in zip(S, r)]])
    return '|'.join(','.join(map(str, v)) for v in (P, Q, sorted(x for x, _, _ in rows if x not in g)))
```

Note 6 is a 20-bit affine transform, but some output bits are wrong here and there. There are only 2^20 masks, so I compared all of them with a Walsh-Hadamard transform.

```python
def n6(ev, N):
    import numpy as np
    j = next(iter(ev.values())); w = j['width']; X, Y = np.array(j['traces']).T
    rows = []
    for b in range(w):                           # parity mask with the largest correlation, by Walsh-Hadamard transform
        f = np.zeros(1 << w, np.int32); np.add.at(f, X, 1 - 2 * (Y >> b & 1))
        for i in range(w):
            f = f.reshape(-1, 2, 1 << i); f = np.stack([f[:, 0] + f[:, 1], f[:, 0] - f[:, 1]], 1)
        f = f.ravel(); m = int(np.argmax(abs(f))); rows.append((m, int(f[m] < 0)))
    return ','.join(f"{sum(v << i for i, v in enumerate(solve_mod([[m >> i & 1 for i in range(w)] + [(y >> b & 1) ^ c] for b, (m, c) in enumerate(rows)], 2))):05x}" for y in j['capture'])
```

In note 17 the same parity is mixed into every output bit. XORing two outputs cancels the parity and leaves only two input bits.

```python
def n17(ev, N):
    from collections import Counter
    j = next(iter(ev.values())); P = j['probes']; n = len(P); full = (1 << n) - 1
    X, Y = ([sum((r[k] >> b & 1) << i for i, r in enumerate(P)) for b in range(32)] for k in (0, 1))
    near = lambda v: min((bin(v).count('1'), 0), (bin(v ^ full).count('1'), 1))
    pair = {}                                    # XORing two output bits cancels the common parity and leaves only two input bits
    for i in range(1, 32): pair[i] = min((*near(Y[i] ^ Y[0] ^ X[a] ^ X[b]), a, b) for a in range(32) for b in range(a))
    p0 = Counter(v for t in pair.values() for v in t[2:]).most_common(1)[0][0]
    pi, c = [p0], [0]
    for i in range(1, 32): _, inv, a, b = pair[i]; pi.append(a + b - p0); c.append(inv)
    assert sorted(pi) == list(range(32))
    maj = [int(sum((Y[i] ^ X[pi[i]]) >> t & 1 ^ c[i] for i in range(32)) > 16) for t in range(n)]
    L = solve_mod([[x >> b & 1 for b in range(32)] + [1, m] for (x, _), m in zip(P, maj)], 2)
    A = [[(b == pi[i]) ^ L[b] for b in range(32)] for i in range(32)]
    out = b''.join(sum(v << b for b, v in enumerate(solve_mod([A[i] + [(y >> i & 1) ^ c[i] ^ L[32]] for i in range(32)], 2))).to_bytes(4, 'little') for y in j['target']).decode()
    assert hashlib.sha256(out.encode()).hexdigest() == j['answer_sha256']
    return out
```

The rest were solved by drawing a few items from samples with errors and testing the fit (notes 5, 11, 14 and 19), by comparing every candidate, or by inverting the operations.

I solved up to note 21 and opened note 22, and the flag was inside.

![The run that printed the flag](img/03.png)

flag is

***BYPASS_CTF{50m3wh3r3_83y0nd_7h3_w4ll}***
