# BYPASS CTF 2026-27 Quals - [Hardware] dead air

| 분야 | 점수 | 풀이 |
|---|---|---|
| Hardware | 150 | 2026-12-27 18:09 KST |

### Description

> The capture has two channels. One of them is the wire that matters. The other is just the city at night.
>
> Nobody told you the speed of the line, the size of a packet, or how the bytes are scrambled. You have the raw transitions and nothing else. Figure out the rest from the shape of the signal itself.

<br>

### Analysis

압축을 풀어보니 `capture.vcd` 하나가 있고, 안에 `DATA`와 `NOISE` 두 채널이 보인다.

`DATA`의 전환 간격을 재보니 전부 42.633us의 배수였다.

속도로 바꾸면 약 23456 baud이다.

UART일것 같아서 데이터 비트와 정지 비트 수를 바꿔가며 풀어보았다.

![UART 틀 비교](img/04.png)

8비트 데이터, 정지 비트 1개에서만 프레임 오류가 0이고 144바이트가 나온다.

바이트 사이의 쉬는시간이 3바이트마다 나타나므로 3바이트 패킷 48개로 나누었다.

첫 바이트는 순번, 셋째 바이트는 앞의 두 바이트를 XOR한 검사값이다.

![패킷과 검사값](img/01.png)

검사에 실패한 14개를 버리니 순번 0부터 33까지 하나씩만 남는다.

<br>

### 삽질

플래그 앞부분 `BYPASS_CTF{`를 그대로 XOR해서 키를 뽑아보니 `51 f4 6c 6f 5d 5a ...`로 규칙이 보이지 않았다.

![접두어로 뽑은 키](img/05.png)

8비트 LFSR과 LCG, 자기동기 스크램블러를 넣어보았지만 맞는것이 없었다.

<br>

### Exploit

XOR 전에 바이트 안의 비트 자리를 바꿨을 것 같다.

비트 회전과 뒤집기를 먼저 적용하고 다시 키를 뽑아보았다.

![니블 교환 뒤의 키](img/02.png)

4비트 회전, 즉 니블을 교환했을때 키가 `37 38 39 3a ...`로 1씩 늘어난다.

`(0x37 + 순번)`으로 XOR하고 니블을 다시 바꾸면 된다.

```python
# out: UART로 풀어낸 144바이트
pk = [tuple(out[k:k + 3]) for k in range(0, len(out), 3)]
good = sorted(p for p in pk if p[0] ^ p[1] == p[2])

def dec(n, c):
    x = c ^ ((0x37 + n) & 255)
    return (x >> 4) | (x << 4 & 255)

print(bytes(dec(n, c) for n, c, _ in good).decode())
```

![플래그가 나온 실행](img/03.png)

flag is

***BYPASS_CTF{B4UD_R4T3_1S_NOT_G1V3N}***
