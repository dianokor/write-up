# BYPASS CTF 2026-27 Quals - [Reverse Engineering] Emergency Interlock

| 분야 | 점수 | 풀이 |
|---|---|---|
| Reverse Engineering | 100 | 2026-12-26 14:57 KST |

### Description

> A portable recorder found in the hospital basement captured the final activity of a safety interlock. The electrical lines were rewired after a fault, and some of the readings are incomplete. Patterns in the observed signals suggest the circuit was trying to preserve a message before it failed.

<br>

### Analysis

첨부는 VCD 파일 하나이고 주석 `CONTROL4`에 디코딩 규칙이 그대로 적혀있다.

모르는 것은 모듈마다 다른 비트 순서와 토글 규칙뿐이라 조합은 4개다.

훈련 워드가 `150, 59, 208`로 나오고 패리티도 맞는 조합은 모듈마다 하나씩만 있었다.

![모듈별 규칙과 토큰](img/05.png)

데이터 바이트를 이어붙인 토큰이 `NOTES4`의 첫 기록을 여는 키다.

풀어보니 플래그가 아니라 계측기 보정 퍼즐이 나온다. 음?

기록은 21개이고 앞 퍼즐의 답이 다음 기록의 키라서 건너뛸 수 없다.

<br>

### 삽질

처음에는 VCD를 `#`마다 잘라서 시각을 나눴더니 `IndexError`가 났다.

`#`은 reset 신호의 기호로도 쓰이고 있었고, 줄 맨앞의 `#`에서만 자르니 해결됐다.

7번은 셀룰러 오토마타의 규칙과 출력 회전값을 찾아 3612단계를 되감는 문제다.

회전 방향을 반대로 읽어서 25를 넣었더니 8번이 열리지 않았고, 22로 바꾸니 열렸다.

![회전값 25와 22](img/03.png)

<br>

### Exploit

먼저 VCD에서 토큰을 읽는 부분이다.

```python
def edges(body):
    """시각 하나의 변화를 모두 적용한 뒤 (엣지, 상태)를 낸다"""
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

기록은 HMAC-SHA256 키스트림으로 XOR하고 zlib을 풀면 된다.

답이 틀리면 zlib이나 sha256에서 바로 걸린다.

```python
def opn(notes, n, ans):
    p = notes["pages"][n - 1]; ct = base64.b64decode(p["body"])
    key = hashlib.sha256(ans.encode() + bytes.fromhex(notes["salt"])).digest()
    ks = b"".join(hmac.new(key, struct.pack(">HI", n, i), hashlib.sha256).digest() for i in range(len(ct) // 32 + 1))
    try: pt = zlib.decompress(bytes(a ^ b for a, b in zip(ct, ks)))
    except zlib.error: return None
    return pt if hashlib.sha256(pt).hexdigest() == p["sha256"] else None
```

퍼즐은 유형마다 풀이를 짜서 하나씩 열었다.

관측값 일부를 일부러 망가뜨려둔 것이 많다.

16번은 F257 다항식의 관측값 100개 중 18개가 거짓이다.

필요한 만큼만 무작위로 골라 풀고 안 맞는 관측이 18개 이하인 해를 찾았다.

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

4번과 8번의 VM은 opcode 7개의 순열 5040가지를 전부 넣어보고 맞는 하나로 프로그램을 거꾸로 실행했다.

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

19번은 음성 파일이다.

훈련 녹음이 글자당 640이 아니라 624샘플이어서 클럭 비율은 0.975이고, 이 비율로 주파수 쌍을 읽으니 64글자의 CRC가 맞았다.

20번의 답 `34039`로 21번을 여니 플래그가 나왔다.

![플래그가 나온 실행](img/06.png)

flag is

***BYPASS_CTF{0n3_m0r3_h34r78347}***
