# BYPASS CTF 2026-27 Quals - [Miscellaneous] Seraphite Headcount

| 분야 | 점수 | 풀이 |
|---|---|---|
| Miscellaneous | 100 | 2026-12-26 15:41 KST |

### Description

> A fragmented Seraphite settlement register lists its residents in unusual arrangements. The missing names and positions were recorded indirectly through witness observations and comparisons between groups. Each surviving entry captures only part of the truth, but the full record might still be recovered from the combined evidence.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

CSV를 열어보니 47행이고 종류는 `control`, `census`, `notebook`, `page`, `body` 다섯가지다.

`census` 3개는 평문 퍼즐이고 `body` 21개는 base64로 된 암호문이다.

`control`과 `notebook` 행에 규칙이 그대로 적혀있다.

```
Token SHA256 of compact ASCII JSON array of answers to census records, in printed order, lowercase hex.
For record n (1-based), key=SHA256(UTF-8 previous_answer || salt bytes). HMAC-SHA256(key, uint16be(n) || uint32be(counter)) beginning counter 0, concatenate and XOR base64-decoded body; zlib inflate, check SHA256.
```

census 답으로 만든 토큰이 첫 키이고, 그 다음부터는 앞 page의 답이 다음 page의 키가 된다.

`page` 행에 평문의 SHA256이 있어서 답이 틀리면 바로 알수 있다.

<br>

### Exploit

census는 이웃한 두 칸의 합만 주는 5x5 라틴 방진, 사람 사이의 간격만 주는 8명 줄서기, 묶음마다 참의 개수만 주는 증인 13명이다.

전부 작아서 완전탐색으로 풀었고 해는 각각 하나뿐이었다.

```python
# c = census JSON. 줄서기와 증인(n = 13)
line=[list(p) for p in itertools.permutations(range(c['residents'])) if all(p.index(b)-p.index(a)==d for a,b,d in c['offsets'])]
wit=[list(v) for v in itertools.product((0,1),repeat=n) if all(sum(v[i] for i in g)==k for g,k in c['counts']) and all(v[a[0]]==a[1] for a in c['anchors'])]
```

세 답을 JSON 배열로 묶어 SHA256을 구하니 `09515f1c...`가 나오고 page 1이 열렸다.

```python
def dec(n,prev):   # B[n] = base64를 푼 body, SHA[n] = page 행의 sha256
    k=hashlib.sha256(prev.encode()+salt).digest(); b=B[n]
    ks=b''.join(hmac.new(k,n.to_bytes(2,'big')+i.to_bytes(4,'big'),hashlib.sha256).digest() for i in range(len(b)//32+1))
    try: p=zlib.decompress(bytes(x^y for x,y in zip(b,ks)))
    except zlib.error: return None
    assert hashlib.sha256(p).hexdigest()==SHA[n]
    return p.decode()
```

page 1부터 20까지는 노노그램, 최소 비용 유량처럼 종류가 다른 퍼즐이라 하나씩 스크립트를 짰다.

page 5는 거리 기록 35개로 비콘의 위치를 찾고 손상된 기록의 ID를 적는 문제다.

설명에는 진짜 비콘을 가리키는 기록이 17개, 가짜 비콘이 15개, 값이 변조된 것이 3개라고 되어있다.

기록을 4개씩 골라 위치를 계산하고 거리가 맞는 기록을 세었다.

```python
# P = 좌표계를 통일한 관측소 위치, r = 거리 제곱, q = |P|^2 - r
for c in itertools.combinations(range(len(P)),4):
    M=2*(P[list(c[1:])]-P[c[0]]);d=np.linalg.det(M)
    if abs(d)<1:continue
    x=np.linalg.solve(M,q[list(c[1:])]-q[c[0]])
    # ...
    X=np.rint(x).astype(int)
    if tuple(X) in found:continue
    ok=((P-X)**2).sum(1)==r
    if ok.sum()>=8: found[tuple(X)]=ok
```

진짜 비콘은 `(-725,-99,-409)`인데 손상 기록으로 변조된 3개만 적으면 다음 page가 열리지 않는다.

진짜 위치에서 보면 가짜 비콘 쪽 15개도 거리가 틀린 기록이라 18개를 모두 적어야한다.

![손상 기록 3개와 18개 비교](img/01.png)

page 16은 34개 중 15개를 골라 가중치 합과 번호 세제곱 합을 맞추는 문제다.

17개씩 반으로 나누면 한쪽이 131072가지뿐이라 meet in the middle로 바로 나온다.

```python
def half(o):   # (개수, 가중치 합, 세제곱 합)을 부분집합 순서대로. W = 가중치, h = 17
    L=[(0,0,0)]
    for i in range(h):L+=[(c+1,s+W[o+i],q+(o+i+1)**3) for c,s,q in L]
    return L
R={t:m for m,t in enumerate(half(h))}
S=[(m,R[k]) for m,(c,s,q) in enumerate(half(0)) if (k:=(15-c,d['sum']-s,d['check']-q)) in R]
```

page 20까지 풀어 page 21을 여니 플래그가 들어있다.

![플래그가 나온 실행](img/02.png)

flag is

***BYPASS_CTF{n0_0n3_15_ju57_4_num83r}***
