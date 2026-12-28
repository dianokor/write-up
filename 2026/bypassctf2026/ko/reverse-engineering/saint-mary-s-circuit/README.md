# BYPASS CTF 2026-27 Quals - [Reverse Engineering] Saint Mary's Circuit

| 분야 | 점수 | 풀이 |
|---|---|---|
| Reverse Engineering | 150 | 2026-12-26 15:00 KST |

### Description

> A signal recorder found beneath Saint Mary’s Hospital captured the last activity of an unfamiliar research circuit. The laboratory equipment was damaged during the evacuation, and several signal lines appear to have changed their behavior. The surviving trace includes repeated activity and readings from before the failure. Within those observations, the circuit may have preserved the results of its final operation.

<br>

### Analysis

첨부는 VCD 파일이고 주석에 읽는 방법과 암호화된 파일(`SEALED9`)이 같이 들어있다.

모듈 16개는 12비트 버스의 배선 순서와 XOR 마스크가 전부 다르다.

훈련 워드의 첫 값이 0이라 그대로 마스크이고, 그다음 12개는 비트가 하나씩만 켜져있어 배선 순서를 알 수 있었다.

남은 훈련 워드 7개도 같은 배선으로 맞았다.

![모듈별 배선과 토큰](img/01.png)

이 토큰으로 `SEALED9`를 풀었더니 플래그가 아니라 VCD가 하나 더 나온다. 음?

이번에는 기록이 21개이고 1~20번에는 퍼즐이 2개씩 들어있다.

두 답을 줄바꿈으로 이은 것이 다음 기록의 키라서 순서대로 풀어야한다.

<br>

### 삽질

3번의 VM에서 opcode 표를 고를때 앞 10건 중 3건만 맞아도 통과시켰다.

정답 표 말고도 13개가 통과했고, 마지막에 나온 12건짜리 표의 답이 들어가서 4번이 열리지 않았다.

![느슨하게 고른 opcode 표](img/03.png)

60건이 모두 맞는 표만 남기니 바로 열렸다.

<br>

### Exploit

첫 VCD는 그레이 코드로 순서를 맞추고, Hamming(12,8)로 한 비트를 고친 뒤 앞 바이트와 XOR하면 된다.

```python
# ...
def gray(g):
    n = 0
    while g: n ^= g; g >>= 1
    return n
tok = b""
for c in cfg["modules"]:
    m = c["module"]; w = [b for _, b in tr[m]]; T = c["training_words"]; assert len(w) == len(T)
    mask = w[0]; pos = [(w[1 + i] ^ mask).bit_length() - 1 for i in range(12)]   # 논리 비트 i -> 버스 자리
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

두 번째 VCD는 버스 비트마다 가장 많이 맞는 배선을 골랐다.

틀린 비트가 주석에 적힌 대로 11개였고 읽은 `DISPATCH-...`의 crc32도 맞았다.

```python
# ...
    pr = [(r, b) for m, r, b, _ in S if m == 0]; wire = []; bad = 0
    for j in range(8):   # 버스 비트 j = 논리 비트 i ^ x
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

퍼즐은 40개이고 관측값 일부가 거짓인 것이 많다.

그중 선형식으로 바뀌는 몇 개는 식을 필요한 만큼만 무작위로 골라 풀고, 틀린 행이 정해진 개수 이하인 해를 찾았다.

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
    """rows: 계수 n개 뒤에 결과들. 틀린 행이 faults개인 해와 틀린 행 번호"""
    R = random.Random(seed)
    while True:
        K = gj(R.sample(rows, n), n, p)
        if K is None: continue
        bad = [i for i, s in enumerate(rows) if any((np.array(s[:n], dtype=object) @ K - s[n:]) % p)]
        if len(bad) <= faults: return K, bad
```

15번에는 두 다항식 `P`, `Q`의 값이 순서 없이 섞여있다.

합은 순서와 상관없으니 `P+Q`를 먼저 구하고 남은 점으로 `(P-Q)^2`을 구해 제곱근을 씌웠다.

```python
# ...
S, bad = ransac([[pow(x, i, p) for i in range(8)] + [(a + b) % p] for x, a, b in G], 8, p, e["bad_pairs"]); S = [int(v) for v in S[:, 0]]; bx = sorted(G[i][0] for i in bad); print(S, bx)
ok = [g for i, g in enumerate(G) if i not in bad]
D, b2 = ransac([[pow(x, i, p) for i in range(15)] + [(a - b) ** 2 % p] for x, a, b in ok], 15, p, 0); D = [int(v) for v in D[:, 0]]
# D = (P-Q)^2 의 제곱근을 높은 차수부터 구한다
r = [0] * 8; r[7] = sqrt_mod(D[14], p); iv = pow(2 * r[7], -1, p)
for k in range(6, -1, -1): r[k] = (D[7 + k] - sum(r[i] * r[7 + k - i] for i in range(k + 1, 7))) * iv % p
assert all(sum(r[i] * r[n - i] for i in range(8) if 0 <= n - i < 8) % p == D[n] for n in range(15)); h = pow(2, -1, p)
P, Q = sorted([[(s + t) * h % p for s, t in zip(S, r)], [(s - t) * h % p for s, t in zip(S, r)]])
# ...
```

20번까지 풀고 21번을 여니 플래그가 나왔다.

![플래그가 나온 실행](img/04.png)

flag is

***BYPASS_CTF{7h3_pul53_r3fu53d_70_d13}***
