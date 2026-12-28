# BYPASS CTF 2026-27 Quals - [Steganography] The Ladder Tax

| 분야 | 점수 | 풀이 |
|---|---|---|
| Steganography | 150 | 2026-12-27 18:12 KST |

### Description

> Two exhausted survivors documented the least glamorous part of crossing a ruined city. A Firefly survey team kept the same image as a stack of faulty exposures, with a final route somewhere in the recording.

<br>

### Analysis

청크를 나열해보니 `acTL`이 있는 APNG였고 프레임이 129장이다.

960x960 기본 프레임 뒤에 576x176 노출 8장(지연 `201~208`/100)과 72x264 띠 120장(지연 1\~44가 3번씩, 17, 21, 32, 37은 빠져있다)이 붙어 있다.

노출 8장에서 기본 프레임을 빼보니 R과 B가 정확히 반대로 움직이고 G는 그대로이며 2x2 셀마다 값이 같다.

셀 하나에 8장의 값을 모아보니 패턴이 정확히 256가지라서 평면 8개를 ±1 직교 부호로 섞은것 같았다.

내적이 항상 ±4가 되는 부호 벡터 8개를 찾아 평면을 풀었고 그중 하나가 안내문이다.

![숨은 평면](img/03.png)

안내문대로 평면을 4개씩 XOR하니 `LDR0`, `LDR1` 조각이 나왔고(SHA256 일치), 두 조각을 이으면 JSON 규격이 나온다.

43x43 6비트 행렬의 유한 Radon 투영 44개 중 4개가 빠져 있고(남은 40개 x 사본 3개 = 띠 120장), 앵커는 PNG 스캔라인 필터 바이트를 5진수로 읽은 값이다.

복원한 행렬 위의 사다리 경로가 첫번째 봉투의 키다.

<br>

### 삽질

라벨 8\~43이 어느 기울기인지 모르는데 안내문에 `FIRST 3 MOMENTS FLAT`이라 되어있다.

1\~3차 모멘트로 맞춰보니 모든 라벨이 모든 기울기를 통과해서 하나로 정해지지 않았다. 음?

1\~3차 값은 모든 기울기에서 `(0, 18, 15)`로 똑같아서 거르기에만 쓸 수 있었다.

<br>

### Exploit

k차 모멘트 `sum v^k * P_s[v] mod 43`은 기울기 s의 k차 다항식이다.

최고차 계수는 y 투영의 k차 모멘트이므로 라벨 1\~7(기울기 0\~6)로 보간하면 4\~7차까지 예측할수 있다.

라벨 8\~43에는 사본 3개가 모두 다른 빈이 두개씩 있어서 후보 9가지를 합계와 모멘트로 거르니 순열이 하나로 정해졌다.

빠진 기울기 9, 17, 25, 36은 역 Radon 식에서 미지수 4x43개로 두고 앵커 250개와 합계 조건으로 풀었다.

```python
# 43*M[y,x] = K[y,x] + sum_{빠진 s} u_s[(x+s*y)%43]   (K는 아는 투영으로 만든 항)
# P=43, R[44]: y 투영, V: 기울기->투영, miss: 빠진 기울기, anch: 앵커 {(y,x):값}, T: 합계
Y,X=np.mgrid[:P,:P]
K=np.array(R[44])[Y]-T
for s,r in V.items():K=K+np.array(r)[(X+s*Y)%P]
rows=[];rhs=[]
for (y,x),v in anch.items():          # 앵커 하나가 식 하나
    e=np.zeros(4*P)
    for i,s in enumerate(miss):e[i*P+(x+s*y)%P]=1
    rows.append(e);rhs.append(P*v-K[y,x])
for i in range(4):                     # 빠진 투영도 합계는 T
    e=np.zeros(4*P);e[i*P:i*P+P]=1;rows.append(e);rhs.append(T)
u=np.linalg.lstsq(np.array(rows),np.array(rhs,float),rcond=None)[0]
```

경로는 (행, 열, 오른쪽 사다리 수, 아래 사다리 수, 꺾임 수, 방향, 도장합 mod 11) 상태로 DP를 돌렸고 최적 경로가 하나 나왔다.

경로 JSON의 SHA256을 키로 HMAC-SHA256 스트림을 만들어 XOR하니 평문 해시가 맞았다.

![규격 복원부터 첫 봉투까지](img/04.png)

안에는 두 번째 문제가 들어있다.

`p=2^61-1`에서 `sum t_ij*z_j mod p`의 상위 24비트만 36개 남아 있고 그중 2개는 가짜다.

전형적인 HNP라서 표본 22개를 골라 Kannan embedding 격자를 만들고 LLL로 줄였다.

```python
# T[i][j]=t_ij, obs[i]: 남은 상위 24비트, Q=2^37, S: 고른 표본 22개
n=len(S);W=1<<24;C=1<<60;dim=n+7;B=[]
for j in range(6):B.append([T[i][j]*W for i in S]+[int(k==j) for k in range(6)]+[0])
for a in range(n):B.append([p*W*int(a==b) for b in range(n)]+[0]*7)
B.append([-(obs[i]*Q+Q//2)*W for i in S]+[-C]*6+[C])
R=DomainMatrix([[ZZ(x) for x in r] for r in B],(dim,dim),ZZ).lll().to_list()
# 끝 좌표가 ±C인 행에서 z_j = ±r[n+j]+C
```

두번째 시도에서 36개 중 34개가 맞는 z가 나왔고, 이 z를 JSON으로 만들어 같은 방식으로 두 번째 봉투를 여니 플래그가 나왔다.

![플래그가 나온 실행](img/05.png)

flag is

***BYPASS_CTF{gr4v17y_h45_n0_jur15d1c710n}***
