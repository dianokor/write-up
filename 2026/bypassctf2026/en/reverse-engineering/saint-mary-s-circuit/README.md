# BYPASS CTF 2026-27 Quals - [Reverse Engineering] Saint Mary's Circuit

| Category | Points | Solved |
|---|---|---|
| Reverse Engineering | 150 | 2026-12-26 15:00 KST |

### Description

> A signal recorder found beneath Saint Mary’s Hospital captured the last activity of an unfamiliar research circuit. The laboratory equipment was damaged during the evacuation, and several signal lines appear to have changed their behavior. The surviving trace includes repeated activity and readings from before the failure. Within those observations, the circuit may have preserved the results of its final operation.

<br>

### Analysis

The attachment is a VCD file, and its comments hold both the instructions for reading it and an encrypted file (`SEALED9`).

There are 16 modules, and each has a different wire order and XOR mask on its 12-bit bus.

The first training word is 0, so what is on the bus is the mask itself, and the next 12 have a single bit set each, which gave the wire order.

The remaining 7 training words also fit the same wiring.

![Wiring and token of each module](img/01.png)

I decrypted `SEALED9` with this token, and got not a flag but one more VCD. Hm?

This time there are 21 records, and records 1 to 20 hold 2 puzzles each.

The two answers joined with a newline are the key to the next record, so they have to be solved in order.

<br>

### Rabbit Hole

When picking the opcode table for the VM in record 3, I let a table pass if only 3 of the first 10 cases matched.

Besides the correct table 13 others passed, and the answer from the last one, a table with 12 matches, went in, so record 4 did not open.

![Opcode tables picked too loosely](img/03.png)

Once I kept only the table that matched all 60 cases, it opened right away.

<br>

### Exploit

For the first VCD, put the words in order by Gray code, fix one bit with Hamming(12,8), then XOR with the previous byte.

```python
# ...
def gray(g):
    n = 0
    while g: n ^= g; g >>= 1
    return n
tok = b""
for c in cfg["modules"]:
    m = c["module"]; w = [b for _, b in tr[m]]; T = c["training_words"]; assert len(w) == len(T)
    mask = w[0]; pos = [(w[1 + i] ^ mask).bit_length() - 1 for i in range(12)]   # logical bit i -> bus position
    un = lambda b: sum(((b ^ mask) >> pos[i] & 1) << i for i in range(12))
    assert [un(b) for b in w] == T
    seq = {(gray(i) - c["start_sequence"]) % 256: b for i, b in da[m]}; assert sorted(seq) == list(range(c["data_count"]))
    prev, out, fix = 0, [], 0
    for i in sorted(seq):
        x = un(seq[i]); syn = 0
        for p in range(1, 13):
            if x >> p - 1 & 1: syn ^= p
        if syn: assert syn <= 12; x ^= 1 << syn - 1; fix += 1
        prev ^= sum((x >> p - 1 & 1) << k for k, p in enumerate((3, 5, 6, 7, 9, 10, 11, 12))); out.append(prev)
    tok += bytes(out); print(f"module {m:2} {c['active_edge']:7} mask {mask:03x} pos {pos} fixed {fix:2} {bytes(out).hex()}")
tok = tok.hex(); print("token", tok); a = cfg["archive"]; key = hashlib.sha256(tok.encode()).digest(); n = bytes.fromhex(a["nonce"])
ks = b"".join(hmac.new(key, n + struct.pack(">I", i), hashlib.sha256).digest() for i in range(len(ct) // 32 + 1))
pt = zlib.decompress(bytes(x ^ y for x, y in zip(ct, ks)))
```

For the second VCD I picked, for each bus bit, the wiring that matched most often.

There were 11 wrong bits, just as the comments said, and the crc32 of the `DISPATCH-...` I read was also right.

```python
# ...
    pr = [(r, b) for m, r, b, _ in S if m == 0]; wire = []; bad = 0
    for j in range(8):   # bus bit j = logical bit i ^ x
        k = Counter((i, (r >> i ^ b >> j) & 1) for r, b in pr for i in range(8)).most_common(2); wire.append(k[0][0]); bad += len(pr) - k[0][1]
    un = lambda b: sum(((b >> j & 1) ^ x) << i for j, (i, x) in enumerate(wire))
    d = bytes(un(b) for m, _, b, _ in S if m == 1)
    ar = b"".join(e.to_bytes(32, "big") for m, _, _, e in S if m == 2)[:c["archive_bytes"]]; R = []; i = 0
    while i < len(ar): n = int.from_bytes(ar[i:i + 4], "big"); R.append(ar[i + 4:i + 4 + n]); i += 4 + n
# ...
def opn(R, n, prev):
    ct = R[n - 1]; ks = hashlib.shake_256(b"QC" + struct.pack(">I", n) + prev.encode()).digest(len(ct))
    try: return zlib.decompress(bytes(a ^ b for a, b in zip(ct, ks)))
    except zlib.error: return None
```

There are 40 puzzles, and in many of them some of the observations are false.

For the few that turn into linear equations, I solved just as many randomly chosen equations as needed and looked for a solution with no more wrong rows than the stated number.

```python
def gj(A, n, p):
    A = np.array(A, dtype=object) % p
    for c in range(n):
        k = [i for i in range(c, len(A)) if A[i, c]]
        if not k: return
        A[[c, k[0]]] = A[[k[0], c]]; A[c] = A[c] * pow(int(A[c, c]), -1, p) % p
        for i in range(len(A)):
            if i != c and A[i, c]: A[i] = (A[i] - A[i, c] * A[c]) % p
    return A[:, n:]
def ransac(rows, n, p, faults, seed=1):
    """rows: n coefficients, then the results. The solution with faults wrong rows, and the wrong row numbers"""
    R = random.Random(seed)
    while True:
        K = gj(R.sample(rows, n), n, p)
        if K is None: continue
        bad = [i for i, s in enumerate(rows) if any((np.array(s[:n], dtype=object) @ K - s[n:]) % p)]
        if len(bad) <= faults: return K, bad
```

Record 15 has the values of two polynomials `P` and `Q` mixed without order.

The sum does not depend on the order, so I found `P+Q` first, then `(P-Q)^2` from the remaining points, and took the square root.

```python
# ...
S, bad = ransac([[pow(x, i, p) for i in range(8)] + [(a + b) % p] for x, a, b in G], 8, p, e["bad_pairs"]); S = [int(v) for v in S[:, 0]]; bx = sorted(G[i][0] for i in bad); print(S, bx)
ok = [g for i, g in enumerate(G) if i not in bad]
D, b2 = ransac([[pow(x, i, p) for i in range(15)] + [(a - b) ** 2 % p] for x, a, b in ok], 15, p, 0); D = [int(v) for v in D[:, 0]]
# square root of D = (P-Q)^2, from the highest degree down
r = [0] * 8; r[7] = sqrt_mod(D[14], p); iv = pow(2 * r[7], -1, p)
for k in range(6, -1, -1): r[k] = (D[7 + k] - sum(r[i] * r[7 + k - i] for i in range(k + 1, 7))) * iv % p
assert all(sum(r[i] * r[n - i] for i in range(8) if 0 <= n - i < 8) % p == D[n] for n in range(15)); h = pow(2, -1, p)
P, Q = sorted([[(s + t) * h % p for s, t in zip(S, r)], [(s - t) * h % p for s, t in zip(S, r)]])
# ...
```

I solved up to record 20 and opened record 21, and the flag came out.

![The run that printed the flag](img/04.png)

flag is

***BYPASS_CTF{7h3_pul53_r3fu53d_70_d13}***
