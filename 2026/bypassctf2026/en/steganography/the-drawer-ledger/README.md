# BYPASS CTF 2026-27 Quals - [Steganography] The Drawer Ledger

| Category | Points | Solved |
|---|---|---|
| Steganography | 150 | 2026-12-26 15:31 KST |

### Description

> Firefly scavengers kept a running joke about the treasures they rescued from abandoned offices. The archive clerk's duplicate-colored filing labels were shuffled during a blackout, and the inventory registers still disagree. With the final supply run approaching, recover the one selection worth saving.
>
> **Flag format:** `BYPASS_CTF{...}`
>
> fyi, these images are ai generated, we ran out of memes xD

<br>

### Analysis

It is a palette PNG, but its 256 entries hold only 64 colors, and each color appears under 4 indices.

This looked like the `duplicate-colored` in the description, so I shaded each pixel by where its index came among those of the same color.

![Image shaded by index order](img/01.png)

Letters show through in the title area. The index order is shuffled per color, so the rest cannot be read.

Inside an 8x8 cell, the same color always uses the same index.

I assumed one cell means one ink and matched up the 4 indices of each color, and no cell was inconsistent.

![After matching the indices](img/02.png)

<br>

### Rabbit Hole

I first tried to solve the grid of stage 2 below with a search that filled in candidates one by one, but after 128 seconds it was still hovering around 20 of the 256 cells.

<br>

### Exploit

Stage 1 just follows the instructions. I undid the permutations applied to each row and column of the 208x208 table, read the row and column numbers, and moved everything back into place.

```python
# ...
# 1. Each 8x8 cell holds only one ink. Use this to match the 4 indices of every color
H = np.zeros((288, 288, 64, 4)); yy, xx = np.indices(a.shape) // 8
H[yy, xx, col[a], dup[a]] = 1
h = H.reshape(-1, 64, 4); sc = np.zeros((len(h), 4))
for n, c in enumerate(np.argsort(-h.sum((0, 2)))):
    W = np.einsum('nk,ns->ks', h[:, c], sc)
    q = perms[np.argmax([sum(W[k, p[k]] for k in range(4)) for p in perms])] if n else range(4)
    for k in range(4): sc[:, q[k]] += h[:, c, k]
print('colors out of place inside cells', int(sc.sum() - sc.max(1).sum()))
ink = sc.argmax(1).reshape(288, 288)
# ...
# 2. As instructed, find the row permutations R and column permutations C of the 208x208 table. Y = R(C(X))
Y = ink[78:286, 40:248]
A = np.array([[hashlib.sha256(f'[{i},{j}]'.encode()).digest()[0] % 4 for j in range(16)] for i in range(16)])
comp = perms[:, perms]                         # comp[r, c, x] = R(C(x))
ok = np.array([[comp[:, :, A[i, j]] == Y[i, j] for j in range(16)] for i in range(16)])
ID = 0
# ...
for i in range(16, 208):
    m = [r for r in range(24) if all(comp[r, C[j], j % 4] == Y[i, j] for j in range(8))]; assert len(m) == 1, (i, m); R[i] = m[0]
    m = [c for c in range(24) if all(comp[R[k], c, k % 4] == Y[k, i] for k in range(8))]; assert len(m) == 1, (i, m); C[i] = m[0]
inv = np.argsort(comp, 2)
X = np.array([[inv[R[i], C[j], Y[i, j]] for j in range(208)] for i in range(208)])
# 3. Read the row and column numbers and move everything into place
def num(q):
    v = q[8:12]; assert list(q[12:16]) == [v.sum() % 4, np.bitwise_xor.reduce(v), 3, 2]
    return int(v @ [64, 16, 4, 1])
# ...
Z = np.zeros((192, 192), int)
for i, r in enumerate(ro):
    for j, c in enumerate(co): Z[r, c] = X[i+16, j+16]
b = bytes((Z.reshape(-1, 4) @ [64, 16, 4, 1]).astype('uint8'))
# ...
```

![Data starting with DRWR](img/07.png)

Stage 2 is 3 mutually orthogonal 16x16 Latin squares.

I moved every condition into SAT and it was solved in just 3.0 seconds.

```python
# ...
for j,(i,r,c,ga,gb,gc,A,B,C) in enumerate(D):
    t=Bool(f't{j}'); g=(ga,gb,gc); V=(A,B,C)
    for k in range(3): s.add(Or(Not(t),X(i,k,V[k]))); by['s',i,k,V[k]].append(t)
    s.add(Or(t,*[Not(X(i,k,V[k])) for k in range(3)])); by['cell',i].append(t)
    for a,b in ((0,1),(1,2),(0,2)): by['p',a,b,V[a],V[b]].append(t)
rows=collections.defaultdict(set)
for (i,r,c,ga,gb,gc,A,B,C) in D:
    for k,v in enumerate((A,B,C)):
        for key in (('r',k,r,v),('c',k,c,v),('g',k,(ga,gb,gc)[k],v)): rows[key].add((i,k,v))
        rows['v',k,i,0].add((i,k,v))
def one(L):
    s.add(Or(L))
    for a,b in itertools.combinations(L,2): s.add(Or(Not(a),Not(b)))
for v in rows.values(): one([X(*q) for q in sorted(v)])
for k,v in by.items():
    if k[0]=='s': s.add(Or(Not(X(*k[1:])),*v))
    elif k[0]=='cell': s.add(Or(v))
    else: one(v)
# ...
r=s.check()
# ...
```

From this grid, pick 16 cells with no repeated row, column, group or symbol at the lowest total cost. The SHA256 of the grids and the chosen cells packed as JSON is the key to the next data.

```python
# ...
# The 16 cells with the lowest total cost that use each row, column, 3 groups and 3 symbols exactly once
cost, cells, R = [], [], []
for i in range(256):
    r, c = divmod(i, 16); A, B, C = (g[r][c] for g in grids); (ma, mb, mc), (ga, gb, gc) = M[i], G[i]
    cost.append(((ma*131+mb*137+mc*149+ga*73+gb*193+gc*211) ^ (r*257+c*19+A*37+B*41+C*43)) % 65521)
    cells.append([r, c, A, B, C, ga, gb, gc]); R += [16*t+u for t, u in enumerate(cells[-1])]
E = csr_matrix((np.ones(2048), (R, np.repeat(range(256), 8))), shape=(128, 256))
s = milp(cost, constraints=LinearConstraint(E, 1, 1), integrality=np.ones(256), bounds=Bounds(0, 1), options={'mip_rel_gap': 0})
sel = [i for i in range(256) if s.x[i] > .5]
# ...
key = hashlib.sha256(js([*grids, [cells[i] for i in sel]])).digest(); ct = bytes.fromhex(J['sealed']['ciphertext'])
ks = b''.join(hmac.new(key, k.to_bytes(4, 'big'), hashlib.sha256).digest() for k in range(len(ct)//32+1))
pt = bytes(x ^ y for x, y in zip(ct, ks))
# ...
```

The SHA256 of the grids matched the value written in the data, and the cost of the 16 chosen cells matched the target `467324`, so the seal opened.

Stage 3 is the truth table of a Boolean function with 10 input bits and degree 4 or less. There are 3 copies with errors mixed in.

Majority voting still leaves 28 common errors, but they can be removed by fixing the coefficients with Reed decoding, starting from the degree 4 terms.

```python
# ...
# Put the three copies back in place and take the majority
v = np.zeros(1024, int)
for w in J['views']:
    d = np.unpackbits(np.frombuffer(bytes.fromhex(w['data']), np.uint8))
    for j in range(1024): v[(w['a']*j + w['b']) % 1024] += d[j]
maj = (v >= 2).astype(int); f = maj.copy()
# Reed decoding: from the degree 4 terms down, set each coefficient by a majority of the partial sums with the other variables fixed, then subtract it
X = np.arange(1024); coef = {}
for deg in range(4, -1, -1):
    ms = [m for m in range(1024) if m.bit_count() == deg]
    for m in ms:
        vote = np.bincount(X & ~m & 1023, weights=f, minlength=1024)[(X & m) == 0] % 2
        coef[m] = int(vote.mean() > .5)
    for m in ms:
        if coef[m]: f ^= (X & m) == m
# ...
```

I made a key from the coefficient list in the same way and decrypted the last ciphertext.

![The run that printed the flag](img/08.png)

flag is

***BYPASS_CTF{l457_5p00n_54v3d_c1v1l1z4710n}***
