# BYPASS CTF 2026-27 Quals - [OSINT] Sable Waypoint

| 분야 | 점수 | 풀이 |
|---|---|---|
| OSINT | 200 | 2026-12-27 18:24 KST |

### Description

> A Firefly lookout vanished while mapping the ruins beyond Jackson. A salvaged survey is the only record of the route she took.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

그림에는 글자와 색이 깔린 96x96 atlas, 번호가 적힌 PLATE A~F, 판 사이의 거리를 제곱해 적은 `SURVEY R2` 표가 보인다.

PNG 청크를 확인해보니 tEXt에 규칙이 그대로 적혀 있다.

![PNG tEXt에 적힌 규칙](img/01.png)

`aSTr` 청크 55개는 앞 기록의 답이 다음 기록의 키가 되는 체인이고 첫 키는 그림에서 찾아야하는 dispatch다.

판은 atlas를 잘라 돌리거나 뒤집은 것이라 칸 색으로 위치를 맞춰보았다.

그런데 판마다 121칸 중 118칸이 맞는 자리가 세곳씩 나온다. 음?

후보를 전부 조합해 판 사이의 거리 제곱을 표와 비교했다.

```python
# C = 판마다 후보 자리 3개, R = 표의 [판, 판, 거리 제곱] 15줄
o=[]
for c in itertools.product(*C):
    bad=[r for r in R if (c[r[0]][0]-c[r[1]][0])**2+(c[r[0]][1]-c[r[1]][1])**2!=r[2]]
    o.append((len(bad),c,bad))
o.sort(key=lambda t:t[0])
```

표에 적힌 `1 BAD`대로 하나만 틀리는 조합이 딱 하나 나오고 틀린 것은 `AF 05233`이다.

![판 위치가 정해진 실행](img/02.png)

<br>

### 삽질

판의 번호 칸을 흰 바탕(밝기 245 이상)으로 찾았더니 하나도 잡히지 않았다.

바탕색 대신 검은 글자 픽셀 수로 바꾸니 92칸이 모두 잡혔다.

<br>

### Exploit

그림에 적힌 `DISPATCH B32 / A-F`대로 판 A부터 번호 순서로 atlas 글자를 이어 base32로 풀었다.

![되찾은 dispatch](img/03.png)

이 값을 첫 키로 넣고 tEXt의 규칙대로 SHAKE256 키스트림을 XOR했다.

```python
def dec(c,seq,prev):   # 결과를 zlib으로 푼다. 첫 prev는 dispatch
    k=hashlib.shake_256(b'SW'+struct.pack('>I',seq)+prev).digest(len(c))
    x=bytes(a^b for a,b in zip(c,k))
    return x
```

첫 기록을 열어보니 작은 문제가 두 개 들어있다.

이런 기록이 54개, 문제는 108개(종류는 94가지)다.

첫 기록의 Cipher Cages는 8x8 숫자 퍼즐이라 조건을 그대로 z3에 넣었다.

```python
# c = 문제 JSON. cages = 칸 묶음과 그 합, givens = 미리 채워진 칸
v=[Int(f'c{i}') for i in range(64)];s=Solver()
for x in v:s.add(x>=1,x<=8)
for i in range(8):
    s.add(Distinct(v[8*i:8*i+8]));s.add(Distinct(v[i::8]))
for g in c['cages']: s.add(Sum([v[i] for i in g['cells']])==g['sum'])
for i,d in c['givens']: s.add(v[i]==d)
```

Split Codeword는 F257 위의 9차 다항식인데 샘플 27개중 5개가 거짓이다.

9개씩 뽑아 보간하고, 틀린 샘플이 5개 이하일때 멈췄다.

```python
while 1:   # p = 257, interp = 라그랑주 보간, ev = 다항식 값
    P=[(x,(y-pow(x,9,p))%p) for x,y in random.sample(O,9)]
    f=interp(P)+[1]
    if sum(ev(f,x)==y for x,y in O)>=len(O)-5: break
```

28번의 Quiet Carrier는 spread spectrum 프레임 두개가 겹친 신호다.

시작 위치와 칩 코드를 바꿔가며 sync와 상관값을 구하니 제일 큰 `(18644.0, 160, 7)`에서 CRC32가 맞았다.

![겹친 신호에서 찾은 프레임](img/04.png)

답이 틀리면 다음 기록의 zlib이 깨지므로 맞았는지 바로 알수 있다.

48번부터는 앞에서 나온 문제가 값만 바뀌어 나와서 앞의 풀이를 다시 썼다.

54번 답으로 55번을 여니 문제 대신 플래그가 들어 있다.

![플래그가 나온 실행](img/05.png)

flag is

***BYPASS_CTF{sable_waypoint_8b7d50e9025cd3bed12be7d41c92d9e6}***
