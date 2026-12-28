# BYPASS CTF 2026-27 Quals - [Cryptography] The Vaccine Courier

| 분야 | 점수 | 풀이 |
|---|---|---|
| Cryptography | 100 | 2026-12-26 14:48 KST |

### Description

> A Firefly courier carried a coded medical dispatch toward the hospital, but the terminal was damaged before it arrived. Redundant observations survived alongside damaged symbols and torn sequences. Recovering the communication requires understanding how the sender protected the information before it was lost.

<br>

### Analysis

첨부는 `.dat`파일 하나다. 앞 8바이트(`VAC4`와 길이)를 떼면 JSON이 나온다.

`records`에 깨진 코드 5종이 규칙과 함께 들어있고, `notebook`에는 암호화된 노트 22장이 있다.

![첨부 구조](img/01.png)

코드 5종을 복호해 이어 붙인 hex가 첫 노트의 열쇠고, 그 다음부터는 앞 노트의 정답이 열쇠가 된다.

앞의 세 코드는 메시지가 최대 8비트라 전부 인코딩해놓고 가장 가까운 것을 골랐다.

convolutional은 Viterbi, F257 다항식은 Berlekamp-Welch로 풀었다.

![token과 첫 노트들](img/02.png)

token으로 1번 노트가 열렸다. 그런데 노트마다 다른 문제가 들어있다. 음?

![노트에 든 문제](img/04.png)

<br>

### Exploit

정답이 한 글자라도 틀리면 다음 노트의 zlib이 풀리지 않으니, 한 장씩 풀면서 확인할 수 있다.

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

1번은 두 다항식의 값이 순서 없이 섞여있다. 합과 곱은 순서와 상관없으니 `P+Q`, `P*Q`를 먼저 복원하고 `(P+Q)^2-4PQ`의 제곱근으로 둘을 갈랐다.

7번도 소수와 좌표를 찾은 뒤에는 같은 함수로 풀린다.

```python
# rs: Berlekamp-Welch, solve_mod: mod p 가우스 소거, mulp: 다항식 곱
def pairs(rows, deg, e, p):                      # 순서 없는 두 다항식 값: 합과 곱을 각각 복원하고 판별식의 제곱근으로 가른다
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

6번은 20비트 아핀 변환인데 출력 비트가 군데군데 틀려있다. 마스크가 2^20개뿐이라 Walsh-Hadamard 변환으로 전부 비교했다.

```python
def n6(ev, N):
    import numpy as np
    j = next(iter(ev.values())); w = j['width']; X, Y = np.array(j['traces']).T
    rows = []
    for b in range(w):                           # Walsh-Hadamard 변환으로 상관이 가장 큰 패리티 마스크
        f = np.zeros(1 << w, np.int32); np.add.at(f, X, 1 - 2 * (Y >> b & 1))
        for i in range(w):
            f = f.reshape(-1, 2, 1 << i); f = np.stack([f[:, 0] + f[:, 1], f[:, 0] - f[:, 1]], 1)
        f = f.ravel(); m = int(np.argmax(abs(f))); rows.append((m, int(f[m] < 0)))
    return ','.join(f"{sum(v << i for i, v in enumerate(solve_mod([[m >> i & 1 for i in range(w)] + [(y >> b & 1) ^ c] for b, (m, c) in enumerate(rows)], 2))):05x}" for y in j['capture'])
```

17번은 모든 출력 비트에 같은 패리티가 섞여있다. 출력 두개를 XOR하면 패리티가 사라지고 입력 비트 두 개만 남는다.

```python
def n17(ev, N):
    from collections import Counter
    j = next(iter(ev.values())); P = j['probes']; n = len(P); full = (1 << n) - 1
    X, Y = ([sum((r[k] >> b & 1) << i for i, r in enumerate(P)) for b in range(32)] for k in (0, 1))
    near = lambda v: min((bin(v).count('1'), 0), (bin(v ^ full).count('1'), 1))
    pair = {}                                    # 출력 두 비트를 XOR하면 공통 패리티가 사라지고 입력 비트 두 개만 남는다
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

나머지는 오류가 섞인 표본에서 몇 개를 뽑아 맞춰보는 방식(5, 11, 14, 19번)이나 전수 비교, 역연산으로 풀렸다.

21번까지 풀고 22번 노트를 열어보니 플래그가 들어있었다.

![플래그가 나온 실행](img/03.png)

flag is

***BYPASS_CTF{50m3wh3r3_83y0nd_7h3_w4ll}***
