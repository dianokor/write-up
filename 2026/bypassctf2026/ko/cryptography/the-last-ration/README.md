# BYPASS CTF 2026-27 Quals - [Cryptography] The Last Ration

| 분야 | 점수 | 풀이 |
|---|---|---|
| Cryptography | 200 | 2026-12-27 14:10 KST |

### Description

> Salt Lake's quarantine zone has fallen silent. Three dispatchers left behind conflicting ration records, and the final shipment never arrived. Hidden among their discrepancies lies the last surviving transmission.
>
> **Flag format:** `BYPASS{...}`

<br>

### Analysis

첨부는 생성기 `salt_lake.py`와 그 출력인 `quarantine_receipts.json` 두개다.

표마다 비밀 2바이트가 있고 장부 셋이 이 값을 각각 little, big, 둘째 바이트를 뒤집은 little로 읽는다.

```python
def interpret(word, index):
    if index == 0:
        return int.from_bytes(word, "little")
    if index == 1:
        return int.from_bytes(word, "big")
    return word[0] + 256 * (255 - word[1])
# ...
            coefficients = [rng.randrange(q) for _ in tickets]
            salt = rng.randrange(q)
            cut = rng.randrange(16, 21)
            reading = (salt + sum(a * b for a, b in zip(coefficients, balances))) % q
            receipts.append([cut, salt, coefficients, reading >> cut])
```

영수증에는 `cut`, `salt`, 계수가 그대로 있고 합은 아래 16~20비트를 버린 값만 남는다.

장부 하나는 영수증 26장이 주는 정보가 약 1118비트인데 미지수가 72 × 16 = 1152비트라 혼자서는 답이 정해지지 않는다.

공통 표 64장으로 셋을 묶어야 할것 같은데, 표 번호가 장부마다 다른 `(ax+b)/(cx+d)`로 바뀌어있다.

<br>

### Exploit

사영변환은 비조화비를 보존한다.

장부0의 세점을 고정하고 다른 장부의 모든 세 점과 견줘보니 공통 표가 정확히 64장씩 이어졌다.

![세 장부의 같은 표](img/02.png)

이제 공통 표는 바이트 두개, 나머지 표는 16비트 값 하나를 변수로 두면 변수 152개에 식 78개인 격자가 된다.

처음에는 230차원 기저를 통째로 LLL에 넣었는데 몇분이 지나도 끝나지 않아 중단했다.

식을 하나씩 더하면서 그때마다 LLL을 돌리니 큰 수가 새 열 하나에만 남아 2분 안에 끝났다.

```python
# weight: 바이트 4096, 16비트 값 16 / 버린 비트의 오차는 2^(20-cut)을 곱해 크기를 맞춘다
R = [[weight[i] if i == k else 0 for k in range(nv)] for i in range(nv)]
for j, (q, cut, row, c0, r) in enumerate(eqs):      # row: 변수별 계수
    sc = 1 << (20 - cut)
    B = [[0] * (nv + j) + [q * sc]]
    for v in R:
        t = sum(v[i] // weight[i] * row.get(i, 0) for i in range(nv)) % q
        B.append(v + [(t - q if t > q // 2 else t) * sc])
    R = [[int(x) for x in v] for v in fmpz_mat(B).lll(delta=0.99).tolist()]

# target: 변수와 오차를 가운데 값으로 옮기고 남은 상수. 한 줄 붙여 다시 LLL
E = fmpz_mat([v + [0] for v in R] + [target + [1 << 18]]).lll(delta=0.99)
# 마지막 칸이 ±2^18인 줄을 weight로 나누고 가운데 값을 더하면 바이트가 나온다
```

`b"SALT-LAKE/QUARANTINE\x00"` 뒤에 공통 표의 바이트를 장부0 별칭 순서로 이어 붙이고 SHA256을 구하면 키가 된다.

복원한 값을 원래 식에 넣어보니 영수증 78장과 HMAC이 전부 맞았고 전문이 열렸다.

![플래그가 나온 실행](img/04.png)

flag is

***BYPASS{the_last_ration_off_western_avenue_8d168f7023313690cb5ae2066e48d87c}***
