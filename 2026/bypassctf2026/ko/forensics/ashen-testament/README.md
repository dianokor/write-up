# BYPASS CTF 2026-27 Quals - [Forensics] Ashen Testament

| 분야 | 점수 | 풀이 |
|---|---|---|
| Forensics | 200 | 2026-12-27 06:27 KST |

### Description

> The last surviving storage volume from a burned FEDRA records office has been pulled from the rubble. Its final account was never filed.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

`file`로는 그냥 data인데 첫 섹터를 열어보니 `ASHN2`와 함께 레코드 규격이 평문으로 적혀있다.

![첫 섹터에 적힌 규격](img/01.png)

`CLK2`는 매체 두개의 시계 보정값, `HIX2`는 해시 체인, `PLF2`는 매체마다 흩어진 16바이트 조각이다.

두 시계는 `local - reference`의 최빈값인 4311과 6340으로 보정하고 튀는 값 3개씩은 버렸다.

1339번 섹터에는 `PLV4`라는 두번째 규격이 있고 그 뒤로 `PLX4` 조각이 이어진다.

<br>

### 삽질

규격에 `trailing CRC32`라고 되어있어 섹터 맨끝 4바이트로 검사했더니 통과하는 섹터가 0개였다.

CRC는 섹터 끝이 아니라 레코드 바로 뒤에 붙어있었다.

그다음은 보정한 시각과 똑같은 조각만 찾았는데 첫 단부터 맞는 조합이 없다. 음?

![시각을 정확히 맞추면 0단에서 막힌다](img/02.png)

<br>

### Exploit

시각에 허용폭을 5틱 주니 24단이 전부 이어졌고, 맞은 조각을 보면 최대 3틱씩 흔들려 있었다.

해시가 맞는 레코드가 단마다 5개씩 나오므로 다음 단의 `prev`와 이어지는 것만 골라야한다.

마지막 단은 첫 섹터에 적힌 해시와 비교한다.

```python
# fr[매체][시각] = 시계를 보정한 PLF2 조각, W = 시각 오차 허용폭(5), d = 이미지
# bys[q] = q단의 HIX2 (섹터, seq, tick, id, prev, sha256)
near=lambda m,t:[x for k in range(t-W,t+W+1) for x in fr[m].get(k,[])]
# ...
for q in range(24):
    hit=[]
    for h in bys[q]:
        if h[4]!=prev: continue
        for (ia,a),(ib,b) in itertools.product(near(0,h[2]),near(1,h[2])):
            pt=bytes(x^y for x,y in zip(a+b,prev))
            for nm,pl in(('plain',pt),('cipher',a+b)):
                if hashlib.sha256(struct.pack('>HI',h[1],h[2])+h[3]+h[4]+pl).digest()==h[5]: hit.append((h,ia,ib,nm,pt))
    nxt={x[4] for x in bys.get(q+1,[])} or {d[6:38]}
    n0=len(hit); hit=[x for x in hit if x[0][5] in nxt]
    # ...
```

복원한 24단 중 `D`로 시작하는 세개를 모아 zlib로 풀면 `DISPATCH-` 문자열이 나온다.

![dispatch 문자열](img/04.png)

이 값이 `PLX4` 묶음 55개의 첫 키다.

묶음 하나에 퍼즐이 두개씩 들어있고 그 답이 다음 묶음의 키가 된다.

```python
# P[q] = q번 묶음에서 CRC가 맞은 조각, prev = 앞 묶음의 두 답을 줄바꿈으로 이은 것
def openseq(q,prev):
    c=b''.join(P[q][k] for k in sorted(P[q]))
    k=hashlib.shake_256(b'AT'+struct.pack('>I',q)+prev.encode()).digest(len(c))
    return zlib.decompress((int.from_bytes(c,'big')^int.from_bytes(k,'big')).to_bytes(len(c),'big'))
```

답이 틀리면 zlib이 풀리지 않으니 매번 바로 확인할 수 있었다.

오류가 섞인 연립식은 표본을 무작위로 뽑아 푼 뒤 틀린 개수가 문제에 적힌 수와 같은지 보았고, 나머지는 주로 DP와 백트래킹으로 풀었다.

54번까지 풀고 마지막 묶음을 열어보니 퍼즐이 아니라 플래그가 들어있다.

![플래그가 나온 실행](img/05.png)

flag is

***BYPASS_CTF{ashen_testament_f2bb92ca22d2d6683f745cf3da6b7e86}***
