# Sherlock'd 2026 Quals - [Reverse Engineering] The Engineer's Last Testament

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Reverse Engineering | 50 | 2026-12-20 14:12 KST |

### Description

> Sherlock has recovered a damaged authentication program from an abandoned engineer's workshop. The engineer claimed that the truth was hidden inside the program itself, but the authentication mechanism appears to contain something else.

<br>

### Analysis

16자 입력을 받아 해시를 `0x486e007b`와 비교하는 인증 바이너리다. 이 비교는 미끼였다.

main 안쪽 루프가 `.rodata`의 숨은 블롭을 XOR로 푸는데, 뒤 15바이트만 풀고 출력도 하지 않는다. 블롭은 `0x22a0`(16바이트)과 `0x22b0`(16바이트)을 스택에 겹쳐 쓴 31바이트이고, 키스트림은 `k ^ (0x10 + 0x11*i)` 꼴이다.

<br>

### Solve

`k`는 한 바이트 `bl`과 다른 숨은 버퍼 바이트 4개로 만들어진다. `bl` 256개를 전부 돌려 출력이 printable이 되는 값을 찾으니 `bl=102`, `k=216`이었다.

```python
s10 = bytearray(b[0x22a0:0x22b0] + b'\0' * 15)
s10[0xf:0x1f] = b[0x22b0:0x22c0]          # 두 조각이 한 바이트 겹친다
hid = bytes(ror3(x ^ bl) for x in b[0x2280:0x22a0])
stk = bytes(s10) + b'\0' + hid
k = bl
for idx in (7, 3, 19, 4):
    k ^= stk[0x1f + idx]
    k = ((k << 1) | (k >> 7)) & 0xff
# 프로그램은 i=0..14만 푼다. 키스트림을 앞으로 16칸 늘리면 31바이트 전체가 풀린다
out = bytes((k ^ ((0x10 + 0x11 * i) & 0xff)) ^ s10[0x10 + i] for i in range(-16, 15))
```

키스트림을 앞쪽으로 늘려 31바이트 전체를 복호하니 플래그가 나왔다.

<br>

### Flag

```
sherlockdgdg{w@ts0ns_l@st_clu3}
```
