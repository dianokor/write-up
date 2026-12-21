# Sherlock'd 2026 Quals - [Reverse Engineering] The Vault of the Loom

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Reverse Engineering | 50 | 2026-12-20 17:53 KST |

### Description

> We intercepted a strange authentication binary protecting a high-value vault.
> The true labyrinth is hidden deep within the binary's memory, mathematically locked behind floating-point precision constraints and cubic root equations.

<br>

### Analysis

stripped ELF64 PIE다. import에 cbrt, getenv가 보인다. strings에는 플래그 모양 문자열이 세 개 있었다.

- `th1s_1s_4_f4k3_h0n3y`: main의 패스코드 경로가 출력하는 가짜
- `gh1dr4_c4nt_s4v3_y0u_n0w`: .rodata.trap 섹션에 분석자를 노린 지시문과 함께 들어 있는 미끼
- `1eee_754_poly_m4dn`: .rodata에 평문으로 있는 값

<br>

### Solve

진짜 검증은 main이 아니라 .init_array 생성자에 있었다. getenv("ROOT_D")가 "1"일 때만 노드 32개짜리 연결 리스트를 만든다.

- node[i].val = rol(f(i, S[i]), i % 13) ^ 0xd6e8feb86659fd93, S는 rodata의 기준 문자열
- 입력 32글자는 rol(f(i, in[i]), i % 13) ^ K == node[i].val로 검사
- f(i, c)는 c를 회전시킨 17바이트 표로 n×n 행렬 A, B를 만들고(n = (i & 31) + 3) det mod 1e9+7을 계수로 쓴 3차방정식을 Cardano 공식으로 푼다. 판별식이 음수면 0xdeadbeef를 돌려준다.

f를 파이썬으로 옮겨 바이너리 출력과 바이트 단위로 맞췄다.

```python
# 간략화
def coeffs(i, c):
    n, A, B = mats(i, c)
    a = float(det(A, n)) + 1.0
    b = float(det(B, n)) - 5e8
    d = float((c * i) % 999) - 400.0
    return a, b, d
...
disc = p * p * p / 27.0 + q * q * 0.25
if 0.0 > disc:
    return DEAD
```

노드 값이 S로 만들어지므로 S를 그대로 넣으면 검증을 통과한다. 그 S가 rodata의 `sherlockdgdg{1eee_754_poly_m4dn}`이고 이게 정답이었다. 판별식이 음수인 자리는 다른 글자도 같은 f를 낼 수 있어서 통과 입력이 S 하나뿐인지는 따지지 않았다.

ROOT_D=1로 S를 넣으면 "Validation successful. Stitching memory fragments..." 뒤에 쓰레기가 찍힌다. 대부분의 i에서 판별식이 음수라 0xdeadbeef 바이트가 섞이기 때문이다. 바이너리 자체 결함인 듯하다.

<br>

### Flag

```
sherlockdgdg{1eee_754_poly_m4dn}
```
