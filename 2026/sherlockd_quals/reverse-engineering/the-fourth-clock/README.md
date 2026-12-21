# Sherlock'd 2026 Quals - [Reverse Engineering] The Fourth Clock

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Reverse Engineering | 100 | 2026-12-20 14:15 KST |

### Description

> In the clockmaker's workshop, four clocks turn a single spool. [...] Before he fled, the clerk kept the final wheels and the last register readings, then erased the verdict.
>
> "The machine remembers how it ended, Watson," Holmes says. "Run it backwards and it will tell us how it began."

<br>

### Analysis

`clock` 바이너리와 spool 파일, 벤치 카드 3장을 받았다. spool 구조는 이렇다.

- magic `CLK5SPL`, `0x08`에 시계당 레코드 수 N(레코드 24바이트, 띠 4개는 `0xc0`부터)
- `0x0c` 초기 키, `0x2c` 초기 chooser
- `0x34..0xc0` 최종 wheel, 키, chooser, 알파벳(바이너리가 이 값과 비교)
- 끝에 FNV-1a64 트레일러

명령 9종(movement)은 `.rodata 0x3100`의 카드로 봉인된 작은 레지스터 프로그램이었다. 하나씩 풀어 보니 모두 역연산이 된다. 4번과 7번은 두 레지스터를 맞바꾸거나 빌려 주는 형태였다.

<br>

### Solve

먼저 정방향 에뮬레이터를 만들어 벤치 카드 3장의 최종 페이지가 바이너리와 똑같이 나오는지 확인했다. 그다음 최종 상태에서 거꾸로 DFS를 돌렸다. 단계마다 네 시계 중 어느 것이 직전에 움직였는지 가정하고, 레코드 seal 검사와 "그 상태에서 정말 그 시계가 골라지는가"(chooser) 검사로 가지를 쳤다.

```python
def unmove(o, A2, B2, D, imm, sh):   # movement o 이후 값 -> 이전 값
    if o == 0: return (A2 - (rol(B2, sh) ^ imm)) & M, B2
    if o == 1: return A2 ^ ((rol(B2, sh) * (imm | 1)) & M), B2
    if o == 6: return (((A2 - B2) & M) * pow(imm | 1, -1, 1 << 64)) & M, B2
    if o == 8: return sbox_inv(A2 ^ rol(B2, sh) ^ imm), B2
    # 간략화 (나머지 movement 생략)

# DFS 한 단계 (간략화, 다 쓴 시계 건너뛰기 생략)
if not seal_ok(buf, c, p, key):
    continue
cc = (ch_old ^ fw(W2, 4, t)) & 3      # 복원한 상태에서 골라지는 시계
if cc != c:
    continue
```

이력은 하나로 정해졌다. 복원한 초기 wheel 8개(64바이트)를 이어 붙이면 그대로 플래그 문자열이다. 실제 바이너리에 넣으니 `accepted`가 나왔고, 한 글자만 바꾸면 거절됐다.

<br>

### Flag

```
sherlockdgdg{4_cl0cks_1_sp00l__1cc7fb5f5684f3ffff7dd76efa178044}
```
