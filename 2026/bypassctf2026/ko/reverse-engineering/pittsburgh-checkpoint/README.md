# BYPASS CTF 2026-27 Quals - [Reverse Engineering] Pittsburgh Checkpoint

| 분야 | 점수 | 풀이 |
|---|---|---|
| Reverse Engineering | 150 | 2026-12-27 22:07 KST |

### Description

> Its memory contains unfamiliar instructions, diagnostic traces and several recorded program states. (중략) Its final output may still be recoverable if the behavior of the machine can be reconstructed from the surviving records.

<br>

### Analysis

`.cvm` 파일을 열어보니 `CVM9` 뒤에 JSON이 있고 그 안에 16비트 VM의 규격이 그대로 적혀있다.

모듈 9개가 저마다 다른 opcode를 쓰고 명령 실행 전후를 찍은 calibration이 모듈마다 64개씩 들어있다.

연산 16개를 calibration에 전부 대입해서 전후가 맞는것만 남겼더니 opcode가 하나씩 정해졌다.

프로그램 27개를 돌린 끝 상태를 SHA256 하면 token이 되고 이걸로 뒤의 archive가 열린다.

해시도 일치했다.

![token으로 archive를 연 실행](img/04.png)

<br>

### 삽질

안에서 80바이트짜리 VM인 `CVM3`이 또 나왔다.

`ASMB` 예시를 비교해보니 물리 명령은 a, b, opcode 순서이고 각각 `0x84`, `0xf8`, `0xca`로 XOR 되어있었다.

48개 중 5개는 한 바이트가 틀린 값이다.

opcode 0~6을 설명에 적힌 순서대로 XOR, ADD, ROL.. 로 두고 `TERM`을 거꾸로 돌렸는데 CRC가 맞지 않았다. 음?

`TRCE`와 비교해보니 MUL로 본 명령이 실제로는 두 칸을 맞바꾸고 있었다.

번호가 설명 순서가 아니었다.

<br>

### Exploit

먼저 `TRCE`의 export는 칸을 섞고 칸마다 상수를 XOR 한것이라, 명령이 건드리지 않은 칸의 다수결로 되돌렸다.

그다음 opcode 순열 5040개를 trace 12개에 대입해보니 하나만 전부 맞았다.

`0 ROL, 1 XOR, 2 XORMIX, 3 MUL, 4 MIX, 5 SWAP, 6 ADD`이고 이 번호로는 trace 100개가 모두 일치했다.

```python
# OPM: 파일의 opcode 번호 -> 설명 순서 번호(XOR 0, ADD 1, ROL 2, SWAP 3, MIX 4, MUL 5, XORMIX 6)
def dec(s): return [(OPM[s[i+2]^0xca], s[i]^0x84, s[i+1]^0xf8) for i in range(0, len(s), 3)]
# run(c, ins): 설명대로 명령을 앞에서부터 실행하는 함수
# tr: (before, 명령, export) 100개, RAW: export를 되돌린 값
OPM = list(range(7)); sc = []
for pm in itertools.permutations(range(7)):
    OPM[:] = pm
    sc.append((sum(run(b, dec(i)) == r for (b, i, _), r in zip(tr[:12], RAW)), pm))
sc.sort(reverse=True); OPM[:] = sc[0][1]

def inv(c, ins):                      # TERM에서 처음 상태로
    c = list(c)
    for o, a, b in reversed(ins):
        if o in (4, 6): assert a != b
        if   o == 0: c[a] ^= b
        elif o == 1: c[a] = (c[a] - b) & 255
        elif o == 2: r = -b & 7; c[a] = ((c[a] << r) | (c[a] >> (8 - r))) & 255
        elif o == 3: c[a], c[b] = c[b], c[a]
        elif o == 4: c[a] = (c[a] - c[b]) & 255
        elif o == 5: c[a] = c[a] * pow(2 * b + 1, -1, 256) & 255
        elif o == 6: c[a] ^= c[b]
    return c
```

`TERM`을 거꾸로 돌리니 `DISPATCH-83A816B5...`가 나왔고 CRC도 맞았다.

이 값이 `ARCV`에 든 기록 17개의 첫 열쇠다.

앞 기록의 답이 다음 기록의 열쇠가 된다.

```python
s = hashlib.shake_256(b'SE' + i.to_bytes(4, 'big') + prev).digest(len(ct))
x = zlib.decompress(bytes(a ^ b for a, b in zip(ct, s)))
```

기록마다 퍼즐이 2개씩 있는데, 같은 대회의 다른 문제를 풀며 모아둔 풀이 함수로 32개를 차례로 풀었다.

답이 틀리면 다음 기록의 zlib이 안 풀리므로 바로 확인된다.

![구한 답으로 기록 17개를 연 실행](img/03.png)

flag is

***BYPASS_CTF{7h3_8r0k3n_9473_r3m3m83r5}***
