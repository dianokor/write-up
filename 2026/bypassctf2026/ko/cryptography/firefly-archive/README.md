# BYPASS CTF 2026-27 Quals - [Cryptography] Firefly Archive

| 분야 | 점수 | 풀이 |
|---|---|---|
| Cryptography | 200 | 2026-12-27 06:11 KST |

### Description

> Deep inside an abandoned FEDRA research facility, the Fireflies discovered two encrypted archives documenting the same Cordyceps mutation. Something changed between the recordings. Hidden within their disagreement lies the last surviving secret.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

첨부는 생성 코드 `challenge.py`, `jet_spec.py`와 결과값 `instance.json`이다.

코드를 읽어보니 직선 7개를 만들고 그 교점 21개를 쓴다.

점마다 기울기와 곡률이 붙는데 두 자료 `vellum`과 `glass`는 곡률만 서로다르다.

각 자료에는 점이 아니라 무작위 가중치를 섞은 25차까지의 모멘트만 남아있다.

`glass`는 거기에 사영변환, Cremona 변환, 사영변환까지 거친뒤의 값이다.

열쇠는 점마다 `(x, y, 곡률 차이)`를 모아 정렬한 뒤 SHA256한 값이다.

두 자료에서 점을 복원하고 `glass`를 원래 좌표로 되돌리면 될것 같다.

<br>

### Exploit

모멘트로 한켈행렬을 만들어보니 rank가 63이다.

점 21개에 값, 기울기, 곡률까지 3개씩이니 개수가 맞다.

x를 곱하는 행렬의 최소다항식 `H`를 인수분해하면 모든 인수가 세제곱으로 나오고, 그 근이 점의 x좌표이다.

y는 `G(x)`로 나오고 한번 미분하면 기울기, 두 번 미분해서 2로 나누면 곡률이다.

```python
# L(u, v): 두 단항식을 곱한 자리의 모멘트, B: 한켈 행렬의 기저 단항식 63개
HB = flint.nmod_mat([[L(u, v) for v in B] for u in B], P)
Hx = flint.nmod_mat([[L(u, (v[0]+1, v[1])) for v in B] for u in B], P)
Hy = flint.nmod_mat([[L(u, (v[0], v[1]+1)) for v in B] for u in B], P)
Mx = HB.solve(Hx); My = HB.solve(Hy)
e0 = flint.nmod_mat([[1 if i == 0 else 0] for i in range(n)], P)
vs = [e0]
for _ in range(n):
    vs.append(Mx*vs[-1])
V = flint.nmod_mat([[int(vs[k][i, 0]) for k in range(n)] for i in range(n)], P)
c = V.solve(vs[n]); g = V.solve(My*e0)
H = flint.nmod_poly([(-int(c[k, 0])) % P for k in range(n)]+[1], P)
G = [int(g[k, 0]) for k in range(n)]
# ... H의 근을 F_p[i]에서 구해 roots에 모은다
G1 = [k*G[k] % P for k in range(1, n)]
G2 = [k*G1[k] % P for k in range(1, n-1)]
ev = lambda poly, x: sum_horner(poly, x)
jets = []
for x in roots:
    jets.append((x, ev(G, x), ev(G1, x), ev(G2, x)/2))
```

이제 `glass`의 변환을 되돌려야한다.

Cremona 변환은 직선을 원뿔곡선으로 바꾸므로 5점씩 골라 6점 이상을 지나는 원뿔곡선을 찾아보니 딱 7개가 나왔다.

이 7개는 rank가 3이라, 그중 독립인 3개의 식에 점을 대입하면 사영변환 하나만 남는다.

직선 4개를 짝지어가며 21점이 모두 원래점 위로 가는 변환을 찾았다.

```python
# Q: 독립인 원뿔곡선 3개의 계수, W: 그 식에 glass 점을 대입한 값
# opair, gpair: 두 직선(두 원뿔곡선)이 만나는 점, frame: 네 점을 기준틀로 보내는 행렬
for a, b, c, d in itertools.permutations(range(7), 4):
    src = [W[gpair(0, 1)], W[gpair(2, 3)], W[gpair(0, 2)], W[gpair(1, 3)]]
    dst = [(*opair(x, y), ONE) for x, y in ((a, b), (c, d), (a, c), (b, d))]
    try:
        t = mm(frame(dst), inv3(frame(src)))
    except (ZeroDivisionError, ValueError):
        continue
    ok = True
    for w in W:
        im = mv(t, w)
        if not im[2] or normalize(im) not in oset:
            ok = False; break
    if ok:
        T = t; print('match', (a, b, c, d)); break
assert T is not None
M6 = mm(T, Q)
records = []
for gj in G:
    x0, y0, s, c = tq_jet(gj, M6)     # 점, 기울기, 곡률을 2차 변환 M6으로 옮긴다
    aj = apt[(x0, y0)]                # 같은 점의 vellum 값
    assert s == aj[2], 'slope mismatch'
    records.append((x0, y0, c - aj[3]))
# ...
ordered = sorted(records, key=lambda r: (r[0].pair(), r[1].pair()))
raw = b''.join(struct.pack('>II', *v.pair()) for r in ordered for v in r)
key = hashlib.sha256(b'jet-switch/v1/key/' + raw).digest()
```

되돌린 21점의 기울기가 `vellum`과 전부같았고, 곡률 차이로 만든 열쇠의 HMAC도 맞았다.

![점 복원부터 플래그까지의 실행 결과](img/01.png)

flag is

***BYPASS_CTF{second_order_descent_7497eb5d25611640406119fd7a02f154}***
