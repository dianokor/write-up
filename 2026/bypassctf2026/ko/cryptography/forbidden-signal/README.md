# BYPASS CTF 2026-27 Quals - [Cryptography] Forbidden Signal

| 분야 | 점수 | 풀이 |
|---|---|---|
| Cryptography | 150 | 2026-12-27 22:20 KST |

### Description

> The checkpoint's radio authenticator signs every patrol log with AES-GCM so nobody can fake an "all clear". Whoever built it was in a hurry: every transmission from this post uses the exact same nonce.
>
> (중략)
>
> Forge a valid authentication tag for the transmission in `target_aad` / `target_ct` (given in the handout), the one the checkpoint has not seen yet but will accept the moment a correct tag arrives.
>
> Flag format: `BYPASS_CTF{<the forged tag, lowercase hex, no spaces>}`

<br>

### Analysis

첨부 json에는 같은 nonce로 만든 암호문과 태그가 두쌍 들어있다.

둘 다 AAD가 비어있고 암호문은 16바이트, 딱 한 블록이다.

GCM 태그는 GHASH 값에 `E_K(J0)`를 XOR한 것이고, nonce가 같으면 `E_K(J0)`도 같다.

```
T1 = C1*H^2 + L*H + E_K(J0)
T2 = C2*H^2 + L*H + E_K(J0)
```

길이 블록 `L`까지 같으므로 두 태그를 XOR하면 `H^2`만 남는다.

```
T1 + T2 = (C1 + C2)*H^2
```

GF(2^128)에서는 제곱근이 하나뿐이라 `H`도 하나로 정해진다.

<br>

### Exploit

`C1 + C2`의 역원을 곱해 `H^2`를 구하고, 2^127 제곱으로 제곱근을 구했다.

`H`를 알면 `T1`에서 `E_K(J0)`도 나오므로 target의 GHASH에 XOR하면 된다.

```python
import json

R = 0xE1 << 120
ONE = 1 << 127

def mul(x, y):  # GCM 비트 순서의 GF(2^128) 곱
    z = 0
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= y
        y = (y >> 1) ^ (R if y & 1 else 0)
    return z

def power(x, e):
    r = ONE
    while e:
        if e & 1:
            r = mul(r, x)
        x = mul(x, x)
        e >>= 1
    return r

def blocks(b):
    return [int.from_bytes(b[i:i+16].ljust(16, b"\0"), "big") for i in range(0, len(b), 16)]

def ghash(h, aad, ct):
    y = 0
    for b in blocks(aad) + blocks(ct) + [(len(aad) * 8 << 64) | len(ct) * 8]:
        y = mul(y ^ b, h)
    return y

d = {k: bytes.fromhex(v) for k, v in json.load(open("transmissions.json")).items()}
n = {k: int.from_bytes(v, "big") for k, v in d.items()}

h2 = mul(n["tag1"] ^ n["tag2"], power(n["ct1"] ^ n["ct2"], 2**128 - 2))
h = power(h2, 2**127)
s = ghash(h, b"", d["ct1"]) ^ n["tag1"]

tag = ghash(h, d["target_aad"], d["target_ct"]) ^ s
print("BYPASS_CTF{%032x}" % tag)
```

태그를 넣어볼 서버가 없으므로, 임의 키로 만든 AES-GCM 자료에 같은 풀이를 먼저 돌려보았다.

![자체 시험](img/02.png)

20번 모두 라이브러리가 만든 태그와 같았다.

실제 자료에 돌려보니 주어진 태그 두개가 그대로 다시 나오고 target 태그도 나왔다.

<br>

### 삽질

그런데 이 태그를 제출하니 오답이었다. 음?

첨부를 다시 받아봐도 같은 파일이었다.

이번에는 문제의 nonce와 `target_aad`, `target_ct`를 그대로 넣고 임의 키로 50번 시험해보았다.

라이브러리는 위조한 태그를 50번 모두 받아들였다.

계산이 맞다면 첨부를 의심해야한다.

`target_ct`를 글자로 바꿔보니 암호문이 아니라 읽히는 영어 문장이었다.

```
b'Fireflies held the gate tonight no contact for 3'
```

첨부가 잘못된것 같아 운영진에게 티켓으로 문의했다.

다시 확인해보라는 답이 왔고, 첨부가 새 파일로 바뀌어 있었다.

nonce와 암호문, 태그가 모두 새 값이고 `target_ct`도 이번에는 진짜 암호문이다.

풀이 코드는 그대로 두고 새 첨부로 다시 돌렸고, 이번에 나온 값이 정답이었다.

![바뀐 첨부로 다시 돌려 플래그가 나온 실행](img/04.png)

flag is

***BYPASS_CTF{053407e2800721e405e47803e978b8a6}***

