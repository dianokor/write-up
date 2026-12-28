# BYPASS CTF 2026-27 Quals - [Cryptography] Half a key

| 분야 | 점수 | 풀이 |
|---|---|---|
| Cryptography | 150 | 2026-12-27 22:04 KST |

### Description

> A courier's keybox uses RSA-1024 to wrap a radio key. During a supply raid you recovered the public modulus, the public exponent, the wrapped (encrypted) key material, and a damaged copy of the private prime `p` -- the top bits survived, the bottom bits did not.
>
> Factor the modulus, recover the key, and read what it protects.

<br>

### Analysis

첨부는 `leak.json` 하나이다.

![첨부 열기](img/01.png)

512비트 소수 `p`에서 아래 200비트만 비어있다.

미지수가 `p`의 절반(256비트)보다 작으므로 Coppersmith로 풀수 있을것 같다.

`f(x) = p_high + x`로 두고 m=2, t=2 격자를 돌렸으나 근이 나오지 않았다.

m=3, t=3으로 키우니 `p`가 나왔고 `p*q == N`도 맞았다.

![N 인수분해](img/02.png)

<br>

### 삽질

`d`를 구해 `flag_ciphertext`를 바로 RSA로 복호해보았으나 의미없는 128바이트가 나왔다.

다시 보니 암호문이 45바이트뿐이다. 음?

설명에는 포장된 키가 있다고 했으나 `leak.json`에는 빠져있고 키를 만드는 방법도 적혀있지 않다.

<br>

### Exploit

플래그 앞부분 `BYPASS_CTF{`는 알고 있으므로 `p`, `q`, `d` 등으로 키를 만드는 흔한 방식을 차례로 넣어 비교해보았다.

![키 유도 방식 비교](img/03.png)

`p`의 앞 16바이트를 키로 쓴 AES-128-CTR(카운터 0)이 맞았다.

그런데 `p_high`로도 똑같이 풀린다.

키로 쓴 앞 16바이트가 이미 유출된 부분에 들어있어 인수분해 없이도 복호할 수 있었다.

```python
# ph = p_high_bits_known, X = 2**200, ct = flag_ciphertext
# lll(): 정수 LLL, roots(): 정수 계수 다항식의 정수근
def attack(m, t):
    n = m + t; B = []
    for i in range(n):
        k = min(i, m); sh = i - k; mul = N**(m-k)
        row = [0] * n
        for j in range(k+1):
            row[j+sh] = mul * comb(k, j) * ph**(k-j) * X**(j+sh)
        B.append(row)
    for v in lll(B)[:2]:
        for r in roots([a // X**i for i, a in enumerate(v)]):
            for z in (r-1, r, r+1):
                if 1 < ph + z < N and N % (ph + z) == 0: return ph + z

for m, t in ((2, 2), (3, 3), (4, 4), (5, 5)):
    p = attack(m, t)
    if p: break
key = p.to_bytes(64, "big")[:16]
print(AES.new(key, AES.MODE_CTR, nonce=b"", initial_value=0).decrypt(ct))
```

![플래그가 나온 실행](img/04.png)

flag is

***BYPASS_CTF{c0ppersm1th_sees_th3_h4lf_y0u_h1d}***
