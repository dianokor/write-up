# BYPASS CTF 2026-27 Quals - [Reverse Engineering] tweaked

| 분야 | 점수 | 풀이 |
|---|---|---|
| Reverse Engineering | 200 | 2026-12-27 02:06 KST |

### Description

> A cracked licensing server left one binary behind. It validates keys with what the vendor swears is industry-standard crypto — symbols and all. One binary, one flag: recover the key it actually accepts. Don't trust everything you see.

<br>

### Analysis

심볼이 남아있어서 먼저 이름부터 확인해보았다.

![심볼 확인](img/01.png)

`verify_license`는 44바이트를 `DKEY`, `DCT`와 XOR로 비교하는 함수이다.

그런데 `main`은 `n*n-n`의 맨끝 비트가 1일 때만 이 함수를 부른다.

`n*n-n`은 항상 짝수이므로 `verify_license`는 절대 실행되지 않는다.

실제 비교는 그 아래의 50바이트 루프에서 한다.

![main의 비교 루프](img/02.png)

정리하면 `rol(SBOX[c] + K1[i], R[i]) ^ K2[i] == TGT[i]`이다.

`eSBOX`처럼 `e`가 붙은 표는 `boot`가 `main`보다 먼저 XOR로 풀어둔다.

이때 `ptrace`가 실패하면 키가 `0x3c`에서 `0xc3`으로 바뀐다.

디버거를 붙이고 돌리면 표가 틀어질것 같다.

<br>

### 삽질

`DKEY ^ DCT`를 계산하니 플래그 모양의 문자열이 나왔다.

넣어보았으나 `Incorrect.`가 출력되었다.

![미끼 입력](img/03.png)

<br>

### Exploit

표를 `0x3c`로 풀고 비교식을 거꾸로 계산하였다.

`SBOX`는 표준 AES와 10칸이 달랐다.

표준 표를 쓰지않고 파일에 든 표를 그대로 써야한다.

`.rodata`는 가상 주소와 파일 오프셋이 같아서 심볼 주소를 그대로 넣었다.

```python
d = open('tweaked', 'rb').read()
N, KEY = 0x32, 0x3c
g = lambda off, n: bytes(b ^ KEY for b in d[off:off+n])

S  = g(0x21e0, 256)
K1 = g(0x21a0, N)
K2 = g(0x2160, N)
R  = g(0x2120, N)
T  = g(0x20e0, N)

out = bytearray()
for i in range(N):
    v, r = T[i] ^ K2[i], R[i] & 7
    v = ((v >> r) | (v << (8 - r))) & 0xff
    out.append(S.index((v - K1[i]) & 0xff))
print(out.decode())
```

같은 방법으로 `KEY`만 `0xc3`으로 바꿔보니 글자가 아닌 값이 나왔다.

`0x3c`로 나온 값을 원본 바이너리에 넣어 확인해보았다.

![플래그가 나온 실행](img/04.png)

flag is

***BYPASS_CTF{tw34k3d_sb0x_n0t_4es_tr4c3_m3_1f_u_c4n}***
