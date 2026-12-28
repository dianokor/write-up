# BYPASS CTF 2026-27 Quals - [Steganography] The Drawer Ledger

| 분야 | 점수 | 풀이 |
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

팔레트 PNG인데 256칸에 색이 64개뿐이고, 같은 색이 번호 4개씩 들어있다.

설명의 `duplicate-colored`가 이것일것 같아 같은 색 안에서 몇 번째 번호인지를 명암으로 칠해보았다.

![번호 순서로 칠한 그림](img/01.png)

제목 자리에 글자가 비친다. 색마다 번호 순서가 섞여있어 다른 곳은 읽을수 없다.

8x8 칸 안에서는 같은 색이 항상 같은 번호를 쓴다.

한 칸은 잉크 하나라고 보고 색마다 번호 4개의 짝을 맞춰보니 어긋나는 칸이 없었다.

![짝을 맞춘 뒤](img/02.png)

<br>

### 삽질

아래 2단계의 격자는 후보를 하나씩 넣어보는 탐색으로 먼저 풀어보았으나, 128초가 지나도 256칸 중 20칸 안팎에서 맴돌았다.

<br>

### Exploit

1단계는 안내문 그대로다. 208x208 표의 행과 열마다 걸린 순열을 풀고, 행과 열 번호를 읽어 제자리로 옮겼다.

```python
# ...
# 1. 8x8 칸 하나에는 잉크가 하나뿐이다. 이걸로 색마다 번호 4개의 짝을 맞춘다
H = np.zeros((288, 288, 64, 4)); yy, xx = np.indices(a.shape) // 8
H[yy, xx, col[a], dup[a]] = 1
h = H.reshape(-1, 64, 4); sc = np.zeros((len(h), 4))
for n, c in enumerate(np.argsort(-h.sum((0, 2)))):
    W = np.einsum('nk,ns->ks', h[:, c], sc)
    q = perms[np.argmax([sum(W[k, p[k]] for k in range(4)) for p in perms])] if n else range(4)
    for k in range(4): sc[:, q[k]] += h[:, c, k]
print('칸 안에서 어긋난 색', int(sc.sum() - sc.max(1).sum()))
ink = sc.argmax(1).reshape(288, 288)
# ...
# 2. 안내문대로 208x208 표의 행 순열 R, 열 순열 C 를 구한다. Y = R(C(X))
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
# 3. 행과 열의 번호를 읽어 제자리로 옮긴다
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

![DRWR로 시작하는 자료](img/07.png)

2단계는 서로 직교하는 16x16 라틴방진 3개다.

조건을 전부 SAT로 옮기니 3.0초만에 풀렸다.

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

이 격자에서 행, 열, 그룹, 기호가 겹치지 않는 16칸을 비용이 가장 작게 고르면, 격자와 고른 칸을 JSON으로 묶은 SHA256이 다음 자료의 key가 된다.

```python
# ...
# 행, 열, 그룹 3개, 기호 3개를 하나씩만 쓰는 16칸 중 비용 합이 가장 작은 것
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

격자의 SHA256이 자료에 적힌 값과 같고, 고른 16칸의 비용도 목표인 `467324`와 같아 봉인이 풀렸다.

3단계는 입력 10비트, 4차 이하인 불 함수의 진리표다. 사본 3개에 오류가 섞여있다.

다수결을 해도 공통 오류 28개가 남는데, 4차 항부터 Reed 복호로 계수를 정하면 걷어낼 수 있다.

```python
# ...
# 세 사본을 제자리로 돌리고 다수결
v = np.zeros(1024, int)
for w in J['views']:
    d = np.unpackbits(np.frombuffer(bytes.fromhex(w['data']), np.uint8))
    for j in range(1024): v[(w['a']*j + w['b']) % 1024] += d[j]
maj = (v >= 2).astype(int); f = maj.copy()
# Reed 복호: 4차 항부터, 나머지 변수를 고정한 부분합들의 다수결로 계수를 정하고 빼 나간다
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

계수 목록으로 같은 방식의 key를 만들어 마지막 암호문을 풀었다.

![플래그가 나온 실행](img/08.png)

flag is

***BYPASS_CTF{l457_5p00n_54v3d_c1v1l1z4710n}***
