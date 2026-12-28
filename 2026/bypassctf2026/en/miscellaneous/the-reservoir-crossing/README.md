# BYPASS CTF 2026-27 Quals - [Miscellaneous] The Reservoir Crossing

| Category | Points | Solved |
|---|---|---|
| Miscellaneous | 100 | 2026-12-27 14:07 KST |

### Description

> A small group of survivors attempted to cross a flooded reservoir with a limited supply of food and fuel. Their route register contains several plans, measurements and conflicting schedules. Determine which plans could actually have worked, and the register may reveal why the group never reached its destination.

<br>

### Analysis

Opening the attachment showed one line of JSON.

`register` has three tasks, and `notebook` has 21 pages of encrypted notes.

The rule for opening the notes is written in `rule` as is.

The key is `SHA256(previous answer || salt)`, and the page is XORed with an HMAC-SHA256 stream and then decompressed with zlib.

Every page has a SHA256, so I could check right away whether an answer was right.

The first answer is the SHA256 of the results of the three tasks (fuel-limited route, job selection, assignment) written as JSON without spaces.

I solved them and put the value in, and page 1 opened.

![The run that opened page 1 with the register tasks](img/01.png)

<br>

### Rabbit Hole

Page 19 is a puzzle about finding a constant-acceleration track among points.

I did not fix a starting point and searched from every point, and as many as 14 tracks matched all 11 ticks. Hmm?

Looking at the data again, `anchored_position` was given as `(-884,-603)`.

Keeping only the tracks that start there left exactly one.

![The run without a fixed starting point](img/04.png)

<br>

### Exploit

The function that opens a page is as follows.

```python
def opn(n, prev):
    p = NB['pages'][n-1]
    b = base64.b64decode(p['body'])
    k = hashlib.sha256(prev.encode() + SALT).digest()
    s = b''.join(hmac.new(k, n.to_bytes(2,'big') + c.to_bytes(4,'big'), hashlib.sha256).digest()
                 for c in range(len(b)//32 + 1))
    t = zlib.decompress(bytes(x ^ y for x, y in zip(b, s)))
    assert hashlib.sha256(t).hexdigest() == p['sha256']
    return t.decode()
```

For the rest, I wrote one solver per page and moved on.

They are optimization and reconstruction puzzles such as nonograms, minimum cost flow, knapsack, triangulation and job shop.

Page 17 is a VM where the meaning of the 7 opcodes and the register permutation are unknown.

There are only `7! = 5040` possible mappings.

The 3 opcodes that take values of 20 or more in the main program cannot be register-to-register operations, so I dropped those mappings first and checked the rest against the 120 calibration entries.

```python
for pm in itertools.permutations(N):          # N = the 7 operation names
    M = dict(zip(ops, pm))
    if any(M[o] in ('SWAP','MIX','XORMIX') for o in big): continue   # big = opcodes that take values of 20 or more
    c = [set(range(20)) for _ in range(20)]   # possible registers for each output position
    for t in T:
        r = list(bytes.fromhex(t['before'])); x = bytes.fromhex(t['exported_after'])
        # ... drop this mapping if it is a register operation and b is 20 or more or a == b
        for o, a, b in t['instructions']: step(r, M[o], a, b)   # run one instruction
        c = [{i for i in s if r[i] == x[j]} for j, s in enumerate(c)]
        if not all(c): break
    else: res.append((M, c))
# ... run the 2600 instructions of the main program backwards with the one remaining mapping
```

![The run that settled on a single opcode mapping](img/03.png)

I put in the answer of page 20, and the flag came out on page 21.

![The run that printed the flag](img/02.png)

flag is

***BYPASS_CTF{c4rry_7h3_w319h7_70937h3r}***
