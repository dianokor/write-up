# Sherlock'd 2026 Quals - [Cryptography] The Crooked Meridian

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Cryptography | 100 | 2026-12-20 14:17 KST |

### Description

> Holmes found nine repaired readings, a cabinet that would open only after calibration, an erased dispatch modulus, and six dispatch trays. The dispatch clerk insists that only six audit receipts and four trays carry the original ink.
> Read the conventions literally; a fraction on this instrument is not a real-number measurement, and a printed coefficient is not necessarily in key order.

<br>

### Analysis

evidence.json과 instrument-notes.txt를 받았다. 설명 숫자가 그대로 구조였다. 고장 난 관측값 9개, 교정 후에만 열리는 cabinet, 지워진 모듈러스, 트레이 6개 중 진짜 4개, 영수증 중 진짜 6개. 단계마다 가짜를 골라내며 열쇠를 하나씩 얻는다.

<br>

### Solve

#### 1. 교정과 cabinet

교정점 64개는 (x, reading) 쌍이고, reading은 3차/2차 유리함수를 mod p로 계산한 값이다. "분수는 실수가 아니다"가 이 뜻이었다. 분모를 넘기면 계수에 대해 선형이 되므로 점 7개로 만든 행렬식은 p의 배수다. 무작위 7점 행렬식 여러 개의 GCD에서 384비트 소수 p가 나왔다.

```python
def row(x, y):
    return [1, x, x*x, x**3, -y*x, -y*x*x, -y]
S = random.sample(range(len(pts)), 7)
d = int(fmpz_mat([row(*pts[i]) for i in S]).det())   # gcd(d_i, d_j) -> p
```

p를 알면 점 6개로 계수를 풀고 나머지 점이 맞는지 세는 RANSAC을 돌린다. 55개가 맞았고 불량 관측소는 0, 3, 10, 18, 19, 20, 35, 47, 55번 9곳이었다. 계수 바이트를 sha256해 AES-GCM으로 cabinet을 열었다.

#### 2. 지워진 모듈러스

cabinet JSON에는 manifest M과 audit 영수증들이 있다. 영수증이 N의 배수에 작은 값이 더해진 꼴이라 SDA(simultaneous Diophantine approximation) 격자를 LLL로 줄여 2048비트 N을 복구했다. 영수증을 하나씩 빼며 돌렸고 2번이 가짜였다. stamp_depth는 e=3이다.

#### 3. 트레이와 verdict

각 트레이는 박스 (A, B, C)와 stamp s를 갖고, s = (A u² + B u + C + d)³ mod N, u³ = origin 관계다. d는 작은 drift 값이다. Z_N[α]/(α³ - origin)에서 norm을 취해 d에 대한 일변수 다항식을 만들고 Coppersmith로 작은 근 d를 찾았다. d를 넣은 뒤 u³ - origin과의 다항식 GCD로 u를 얻는다.

트레이 1, 3, 4, 5가 같은 u를 냈고 u³ = origin도 맞았다. 0번과 2번이 가짜 스탬프다. u로 키를 만들어 verdict를 AES-GCM으로 복호했다.

<br>

### Flag

```
sherlockdgdg{9_b3nt_l1n3s_2_f4ls3_st4mps_e64dc2e180f08f81f9fddd2cc532bdab}
```
