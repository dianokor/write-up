# BYPASS CTF 2026-27 Quals - [Cryptography] When the Network Went Dark

| 분야 | 점수 | 풀이 |
|---|---|---|
| Cryptography | 200 | 2026-12-27 14:37 KST |

### Description

> Decades after the outbreak, an abandoned FEDRA relay network continues to transmit fragmented recordings. The operators are long gone, but something within the corrupted signals has survived.
>
> **Flag format:** `BYPASS{...}`

<br>

### Analysis

첨부는 자료를 만든 `cordyceps.py`와 그 출력인 `recovered_signal.json` 두개다.

```python
def profile():
    z = [rng.randrange(-2, 3) for _ in range(6)]
    return z + [z[i] * z[(i + 1) % 6] for i in range(6)] + [z[0] * z[2] * z[4]]
# ...
            a = random_matrix(1, N, q)[0]
            g = rng.randrange(1, q)
            b = [
                (
                    sum(x * s[j] for x, s in zip(a, S))
                    + g * sum(x * e[j] for x, e in zip(H[t], E))
                ) % q
                for j in range(C)
            ]
            rows.append([t, g, a, b])
```

한 줄로 적으면 `b = a*S + g*(H[t]*E) mod q`다.

`S`(38x6)와 `E`(13x6)는 소수마다 새로 뽑은 비밀 행렬이고 `t`, `g`, `a`, `b`는 파일에 그대로 있다.

`H`는 144x13이고 한 줄이 [-2,2] 값 6개, 이웃끼리 곱한 값 6개, `z0*z2*z4` 하나로 되어있다.

이렇게 작은 정수로 된 `H` 하나를 소수 12개가 같이 쓴다.

여기가 약점이다.

키는 `S` 12개와 `H`의 앞 6열을 해시한 값이고 HMAC tag가 있어 맞는 키인지 바로 확인할수 있다.

![자료 모양](img/01.png)

<br>

### 삽질

처음 두 번은 자료 모양만 보다가 끝났다.

플래그를 아는 가짜 자료를 만들어 풀이 스크립트를 확인하려고도 했는데 실제 자료의 HMAC이 먼저 맞아 중간에 멈췄다.

<br>

### Exploit

`b`와 `a`를 `g`로 나누면 `v = a'*S + H[t]*E`가 된다.

`v`에서 `a'` 쪽을 빼면 `H` 열을 섞은 값만 남으므로, `a'` 38열과 `v` 6열이 만드는 공간 안에 `H` 열의 조합이 들어있다.

소수마다 빠진 `t` 12개는 단위벡터로 비워두고 모든 소수에서 이 공간에 드는 정수 벡터를 CRT로 묶어 144차원 격자를 만들었다.

```python
# n: 144 / caps: 소수마다 [q, rows] / P: 소수 12개의 곱 / rref: mod q 가우스 소거
# pari: cypari2 / IntegerMatrix, LLL: fpylll / lg: 시간 출력(일부 줄은 뺐다)
gens=[]; per=[]
for q,rows in caps:
    ts=[r[0] for r in rows]; om=sorted(set(range(n))-set(ts))
    Ap=[]; V=[]
    for t,g,a,b in rows:
        gi=pow(g,-1,q); Ap.append([x*gi%q for x in a]); V.append([x*gi%q for x in b])
    per.append((q,ts,Ap,V))
    G=[]
    # ... Ap의 38열과 V의 6열을 길이 144 벡터로 G에 넣는다
    for t in om: G.append([1 if i==t else 0 for i in range(n)])
    R,piv=rref(G,q,n); assert len(R)==56,len(R)
    gens+= [[x*(P//q) for x in r] for r in R]
H=pari.mathnfmodid(pari.matrix(n,len(gens),[gens[c][r] for r in range(n) for c in range(len(gens))]),P)
B=[[int(H[c][r]) for r in range(n)] for c in range(n)]   # 열 c가 기저 벡터
M=IntegerMatrix.from_matrix(B); LLL.reduction(M); lg('LLL 끝')
```

`H` 열을 섞은 벡터는 2^88쯤, 나머지는 2^97쯤으로 어림했으니 LLL을 돌리면 갈릴것 같다.

2분 뒤에 나온 길이를 보니 앞 13개는 2^88.5~2^88.9이고 14번째부터 2^100 안팎으로 뛴다.

앞 13개는 `H` 열을 큰 계수로 섞은것이라 아직 `H`가 아니다.

같은 13차원 공간에 드는 정수 벡터를 전부 모은 격자로 바꾸면 길이가 16~36으로 줄고, 여기서 성분이 전부 [-2,2]인 벡터를 찾으니 딱 6개가 나왔다.

```python
k=13
S13=[[int(x) for x in M[i]] for i in range(k)]
K1=pari.matkerint(pari.matrix(k,n,[x for r in S13 for x in r]))          # n x (n-k)
K1t=pari.mattranspose(K1)
Sat=pari.matkerint(K1t)                                                  # n x k
# ... Sat의 열을 Sb로 옮기고 LLL, BKZ로 줄인 M2에서 길이 26 이하를 열거한다
    if v and max(map(abs,v))<=2 and any(v):
        s=next(1 if x>0 else -1 for x in v if x); v=[s*x for x in v]
        if v not in cand: cand.append(v)
# ...
strains=sorted(cand)
```

이 6개가 `H`의 앞 6열이다.

부호와 순서는 모르지만 생성기도 부호를 맞추고 정렬한 뒤 해시하므로 상관없다.

이제 소수마다 `[a' | 13차원 기저] x = v`를 풀면 앞 38줄이 `S`다.

```python
# solve: mod q 연립식 풀이
mats=[]
for (q,ts,Ap,V) in per:
    A=[Ap[k_]+[Sb[c][t]%q for c in range(k)] for k_,t in enumerate(ts)]
    X=solve(A,V,q); mats.append([row[:] for row in X[:38]])
key=hashlib.sha256(b"CORDYCEPS/2\x00"+json.dumps([mats,strains],separators=(",",":")).encode()).digest()
```

만든 키로 HMAC을 계산해보니 tag와 맞았고 플래그가 나왔다.

![플래그가 나온 실행](img/02.png)

flag is

***BYPASS{the_infection_outlived_the_network_bb44fd920c4bb893a5893dbd70065310}***
