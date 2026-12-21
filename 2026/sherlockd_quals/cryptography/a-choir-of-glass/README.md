# Sherlock'd 2026 Quals - [Cryptography] A Choir of Glass

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Cryptography | 100 | 2026-12-20 14:16 KST |

### Description

> Ninety-six plates survived the fire. Each carries four voices. [...] Holmes found that every scratch had copied the same false note into all four voices.
> Inside the rack, two winders exchange four secret registers. Its paired mirrors refuse to reflect in the ordinary field.

<br>

### Analysis

evidence.json에 소수체 위의 plate 96개가 있다. 각 plate는 contact x_i와 register 4개 y_ij를 갖는다. 설명대로 읽으면 y_ij = F(x_i) + G_j(x_i) + e_i이고, 오류 e_i는 네 레인에 똑같이 복사돼 있다. 1단계로 rack을 열고, 그 안의 행렬로 2단계 verdict를 여는 구조다.

<br>

### Solve

#### 1. rack

같은 오류가 모든 레인에 들어 있으니 레인끼리 빼면 오류가 사라진다. 차분을 보간하면 G_j가 정확히 나왔고 차수는 5 이하였다.

남은 레인 0은 F + e다. 길이 96, 차원 29인 Reed-Solomon 부호에 오류 40개라서 유일 복호 반경 33을 넘는다. Guruswami-Sudan 리스트 복호를 쓰니 후보가 하나 나왔다.

```python
# 간략화 (Sage)
G = [R(0)] + [R.lagrange_polynomial([(xs[i], ys[i][j] - ys[i][0]) for i in range(n)]) for j in range(1, 4)]
C = codes.GeneralizedReedSolomonCode(xs, 29)
D = codes.decoders.GRSGuruswamiSudanDecoder(C, tau=40)
cands = D.decode_to_message(vector(K, [ys[i][0] for i in range(n)]))
vals = [Integer((Fp + G[j])(0)) for j in range(4)]
key = hashlib.sha256(b'CHOIR/12:rack' + b'\x00' + b''.join(int(v).to_bytes(16, 'big') for v in vals)).digest()
```

이 키로 AES-GCM을 풀자 rack.bin이 나왔다. p = 2^31 - 1 위의 12x12 행렬 G, H, left, right가 들어 있다.

#### 2. verdict

G의 특성다항식은 전부 2차 인수로 갈라진다. "ordinary field에서 반사하지 않는 거울"은 고유값이 F_p가 아니라 F_{p^2}에 있다는 뜻인 듯하다. G의 일반화 고유공간(공진기마다 3차원)에 각 행렬을 제한해서 두 가지를 따로 봤다.

- unipotent 부분의 로그로 비밀값 a, b를 mod p로 얻었다.
- 고유값은 F_{p^2}의 이산로그로 풀었다. p^2 - 1이 smooth라 빠르다.

둘을 격자로 묶으니 64비트 a, b, c, d가 유일하게 정해졌고 검증도 통과했다. 이 값으로 verdict를 복호했다.

<br>

### Flag

```
sherlockdgdg{40_br0k3n_v01c3s_4_h1dd3n_cl0cks_8f4123ee97b1f9c989001abee4d4aa2b}
```
