# BYPASS CTF 2026-27 Quals - [Cryptography] VANTAGE

| 분야 | 점수 | 풀이 |
|---|---|---|
| Cryptography | 200 | 2026-12-27 02:06 KST |

### Description

> VANTAGE is our new in-house 128-bit block cipher: an 8-bit S-box for confusion, a GF(2^8) MDS diffusion layer, and a 10-round key schedule. We intercepted a single message; its 16-byte ASCII header ("vantage-markets:") is public. Recover the rest. Files: cipher.py (the spec) and output.txt (nonce + ciphertext).
>
> Flag format: BYPASS_CTF{...}

<br>

### Analysis

`cipher.py`를 열어보니 AES와 비슷한 구조인데 S-box가 눈에 띈다.

```python
SBOX = [ _rotl8(gmul(x, 0x03), 1) for x in range(256) ]
```

3을 곱하고 1비트 돌리는것이 전부이다.

둘 다 XOR에 대해 선형이다.

모든 쌍을 넣어 확인해보니 `S(a^b) = S(a)^S(b)`가 어긋나는 쌍이 하나도 없었다.

![S-box 선형성 전수 확인](img/02.png)

MixColumns와 라운드 키 XOR도 선형이므로 10라운드를 돌려도 암호 전체가 `E(k, b) = A(b) ^ B(k) ^ c` 꼴로 남는다.

그러면 같은 키로 만든 두 블록을 XOR할때 키가 사라질 것 같다.

키를 다섯번 바꿔보았는데 차분이 모두 같았다.

![키를 바꿔도 같은 차분](img/03.png)

<br>

### Exploit

메시지는 CTR 모드로 암호화되어있다.

첫 블록의 평문 `vantage-markets:`를 알고 있으니 첫 키스트림 `ks0`을 바로 얻을수 있다.

나머지 키스트림은 키를 0으로 두고 계산한 차분을 `ks0`에 XOR하면 나온다.

```python
t = open(outp).read()
nonce = bytes.fromhex(re.search(r"nonce\s*=\s*([0-9a-f]+)", t)[1])
ct = bytes.fromhex(re.search(r"cipher\s*=\s*([0-9a-f]+)", t)[1])
hdr = b"vantage-markets:"
ks0 = xor(ct[:16], hdr)
# ...
zero = bytes(16)
e0 = C.keystream_block(zero, nonce, 0)
pt = b""
for i in range(0, len(ct), 16):
    ks = xor(ks0, xor(e0, C.keystream_block(zero, nonce, i // 16)))
    pt += xor(ct[i:i+16], ks)
```

`C`는 첨부된 `cipher.py`, `outp`는 `output.txt` 경로이고 `xor`는 두 바이트열을 XOR하는 함수다.

![플래그가 나온 실행](img/04.png)

flag is

***BYPASS_CTF{4ff1n3_c1ph3r_f4k3_sb0x_l1n34r_br34k_129_qu3r13s}***
