# Sherlock'd 2026 Quals - [Reverse Engineering] The Dancing Men

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Reverse Engineering | 50 | 2026-12-20 14:15 KST |

### Description

> Dr. Watson tried running the file. It demands a passkey, and when the wrong one is entered, the dancing men remain silent.
> "The key was never the point, Watson. Somewhere in that file is a locked room with our answer inside it. Find the room. Find the lock. The passkey is only the door handle."

<br>

### Analysis

패스키를 묻는 Windows PE64다. 안에는 커스텀 VM이 있다.

- 256바이트 테이블은 .rdata 바이트에 `(0x37 - 0x63*i)`를 XOR해서 만든다.
- VM 바이트코드(0x388바이트)와 문자열은 이 테이블을 시드로 한 ARX 스펀지 해시 출력과 XOR돼 있다. 도메인 값만 다르다(문자열 0x1001, 코드 0x2002).
- 명령어는 8바이트이고 다시 테이블과 XOR한 뒤 디스패처 표로 핸들러를 고른다.

해시와 VM을 파이썬으로 옮겨 그대로 돌렸다.

<br>

### Solve

패스키 검사는 바이트마다 역연산이 되는 식이라 27글자 패스키(`<redacted>`)는 금방 나왔다. 그런데 설명대로 패스키는 손잡이일 뿐이었다.

VM은 성공하면 mem[0x100]=1을 쓰고 key16을 만드는데, 이 key16이 입력과 무관하다. 마지막 블롭은 테이블과 key16으로 키를 두 번 해시해서 후보 7개와 XOR한다.

```python
def final(m):
    vm = m[A(VM):A(VM) + 0x200]
    key = bytes(m[A(TBL):A(TBL) + 256]) + bytes(vm[0x101:0x111])
    k1 = hsh(key, 0x3003, 0x20)
    k2 = hsh(k1, 0x3004, 0x40)
    return [bytes(x ^ y for x, y in zip(rd(0x20a70 + i * 0x40, 0x40), k2)) for i in range(7)]
```

key16이 0이거나 틀리면 `CTF{th3_g4m3_15_4f00t_m0r14rty}`라는 미끼가 나온다. VM이 만든 key16을 넣으면 `CTF{d4nc1ng_m3n_0f_b4k3r_5tr33t}`가 나온다. 원문이 CTF{...} 형식이라 대회 형식으로 바꿔 제출했고 정답이었다.

<br>

### Flag

```
sherlockdgdg{d4nc1ng_m3n_0f_b4k3r_5tr33t}
```
