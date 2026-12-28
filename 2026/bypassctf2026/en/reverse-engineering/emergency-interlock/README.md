# BYPASS CTF 2026-27 Quals - [Reverse Engineering] Emergency Interlock

| Category | Points | Solved |
|---|---|---|
| Reverse Engineering | 100 | 2026-12-26 14:57 KST |

### Description

> A portable recorder found in the hospital basement captured the final activity of a safety interlock. The electrical lines were rewired after a fault, and some of the readings are incomplete. Patterns in the observed signals suggest the circuit was trying to preserve a message before it failed.

<br>

### Analysis

The attachment is a single VCD file, and the comment `CONTROL4` spells out the decoding rules as they are.

The only unknowns are the bit order and toggle rule, which differ per module, so there are 4 combinations.

For each module, only one combination gave the training words `150, 59, 208` with correct parity.

![Rules and token per module](img/05.png)

The token made by joining the data bytes is the key that opens the first record in `NOTES4`.

I opened it, and instead of a flag there was an instrument calibration puzzle. Hm?

There are 21 records, and the answer to each puzzle is the key to the next record, so none can be skipped.

<br>

### Rabbit Hole

At first I split the VCD at every `#` to separate the timestamps, and got an `IndexError`.

`#` was also being used as the symbol of the reset signal, and splitting only at a `#` at the start of a line fixed it.

Number 7 is a problem where you find the rule and output rotation of a cellular automaton and rewind it 3612 steps.

I read the rotation direction backwards and entered 25, so number 8 did not open. Changing it to 22 opened it.

![Rotation values 25 and 22](img/03.png)

<br>

### Exploit

First, the part that reads the token from the VCD.

```python
def edges(body):
    """Apply every change at one timestamp, then yield (edge, state)"""
    st, prev = {}, None
    for blk in body.split("\n#")[1:]:
        for l in blk.split("\n")[1:]:
            if not l: continue
            if l[0] == "b": v, k = l[1:].split(); st[k] = int(v, 2)
            else: st[l[1]] = int(l[0])
        if prev is not None and st["!"] != prev: yield ("rising" if st["!"] else "falling"), dict(st)
        prev = st["!"]

def token(body, cfg, log=print):
    ed = {m["module"]: m["sampling_edge"] for m in cfg["modules"]}
    words = {m: [] for m in ed}
    for e, s in edges(body):
        m = s["%"]
        if ed.get(m) != e: continue
        if s["#"]: words[m].append([s["$"], [s["&"]]])
        elif s['"']: words[m][-1][1].append(s["&"])
    tok = b""
    for c in cfg["modules"]:
        w = [x for x in words[c["module"]] if len(x[1]) > 1]
        assert all(len(x[1]) == 10 for x in w), [len(x[1]) for x in w]
        tr, da = [x[1] for x in w if x[0]], [x[1] for x in w if not x[0]]
        assert len(tr) == 3 and len(da) == c["data_words"], (len(tr), len(da))
        ok = []
        for order in ("LSB", "MSB"):
            for tog in (0, 1):
                def dec(l):
                    b = [int((x != y) == bool(tog)) for x, y in zip(l, l[1:])]
                    d = b[:8] if order == "LSB" else b[:8][::-1]
                    return sum(v << i for i, v in enumerate(d)), sum(b) % 2
                if [dec(l) for l in tr] == [(v, 0) for v in c["training_bytes"]]: ok.append((order, tog, [dec(l) for l in da]))
        assert len(ok) == 1, ok
        order, tog, d = ok[0]
        assert not any(p for _, p in d), d
        by = bytes(v for v, _ in d); tok += by
        # ...
    return tok.hex()
```

A record is decrypted by XORing it with an HMAC-SHA256 keystream and decompressing it with zlib.

A wrong answer is caught right away by zlib or sha256.

```python
def opn(notes, n, ans):
    p = notes["pages"][n - 1]; ct = base64.b64decode(p["body"])
    key = hashlib.sha256(ans.encode() + bytes.fromhex(notes["salt"])).digest()
    ks = b"".join(hmac.new(key, struct.pack(">HI", n, i), hashlib.sha256).digest() for i in range(len(ct) // 32 + 1))
    try: pt = zlib.decompress(bytes(a ^ b for a, b in zip(ct, ks)))
    except zlib.error: return None
    return pt if hashlib.sha256(pt).hexdigest() == p["sha256"] else None
```

I wrote a solver for each type of puzzle and opened them one by one.

Many of them had some of the observations corrupted on purpose.

In number 16, 18 of the 100 observations of an F257 polynomial are false.

I solved from random picks of just as many as needed, and looked for a solution with 18 or fewer observations that did not fit.

```python
# ...
M = np.array([[1, *x, *(x[i] * x[j] % p for i, j in combinations(range(7), 2)), y] for x, y in O]); n = M.shape[1] - 1
for t in range(30000):
    A = M[random.sample(range(len(M)), n)].copy()
    for c in range(n):
        k = np.flatnonzero(A[c:, c])
        if not len(k): break
        k = k[0] + c; A[[c, k]] = A[[k, c]]; A[c] = A[c] * pow(int(A[c, c]), -1, p) % p
        f = A[:, c].copy(); f[c] = 0; A = (A - np.outer(f, A[c])) % p
    else:
        s = A[:, -1]; bad = ((M[:, :-1] @ s - M[:, -1]) % p != 0).sum()
        if bad <= 18: break
print("try", t, "bad", bad, "nonzero cross", (s[8:] != 0).sum()); a = ",".join(map(str, s)); print(hashlib.sha256(a.encode()).hexdigest() == e["answer_sha256"]); save(16, a)
```

For the VMs in numbers 4 and 8, I tried all 5040 permutations of the 7 opcodes and ran the program backwards with the one that fit.

```python
N = "XOR ADD ROL SWAP MIX MUL XORMIX".split()
rol = lambda v, b: (v << b % 8 | v >> 8 - b % 8) & 255
def ex(r, o, a, b):
    if o == "XOR": r[a] ^= b
    elif o == "ADD": r[a] = r[a] + b & 255
    elif o == "ROL": r[a] = rol(r[a], b)
    elif o == "SWAP": r[a], r[b] = r[b], r[a]
    elif o == "MIX": r[a] = r[a] + r[b] & 255
    elif o == "MUL": r[a] = r[a] * (b | 1) & 255
    else: r[a] ^= r[b]
# ...
def fit(m):
    c = [set(range(20)) for _ in range(20)]
    for t in T:
        r = list(bytes.fromhex(t["before"])); x = bytes.fromhex(t["exported_after"])
        for o, a, b in t["instructions"]: ex(r, m[o], a, b)
        c = [{i for i in s if r[i] == x[j]} for j, s in enumerate(c)]
        if not all(c): return
    return c
for p in permutations(N):
    m = dict(zip(ops, p))
    if any(m[o] in reg2 and mx[o] > 19 for o in ops): continue
    c = fit(m)
    if not c: continue
    print(m, c); perm = [min(s) for s in c]; assert all(len(s) == 1 for s in c) and len(set(perm)) == 20
    r = [0] * 20
    for j, v in enumerate(bytes.fromhex(P["exported_terminal"])): r[perm[j]] = v
    for o, a, b in reversed(P["instructions"]):
        k = m[o]
        if k == "ADD": r[a] = r[a] - b & 255
        elif k == "ROL": r[a] = rol(r[a], -b % 8)
        elif k == "MIX": r[a] = r[a] - r[b] & 255
        elif k == "MUL": r[a] = r[a] * pow(b | 1, -1, 256) & 255
        else: ex(r, k, a, b)
    save(4, bytes(r).hex() + "|" + ",".join(map(str, perm)) + "|" + ",".join(f"{o}:{m[o]}" for o in ops))
```

Number 19 is an audio file.

The training recording had 624 samples per character instead of 640, so the clock ratio is 0.975. Reading the frequency pairs at this ratio gave 64 characters with a correct CRC.

Opening number 21 with `34039`, the answer to number 20, gave the flag.

![The run that printed the flag](img/06.png)

flag is

***BYPASS_CTF{0n3_m0r3_h34r78347}***
