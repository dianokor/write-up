# BYPASS CTF 2026-27 Quals - [Cryptography] Half a key

| Category | Points | Solved |
|---|---|---|
| Cryptography | 150 | 2026-12-27 22:04 KST |

### Description

> A courier's keybox uses RSA-1024 to wrap a radio key. During a supply raid you recovered the public modulus, the public exponent, the wrapped (encrypted) key material, and a damaged copy of the private prime `p` -- the top bits survived, the bottom bits did not.
>
> Factor the modulus, recover the key, and read what it protects.

<br>

### Analysis

The attachment is a single file, `leak.json`.

![Opening the attachment](img/01.png)

Only the low 200 bits of the 512-bit prime `p` are blank.

The unknown part is smaller than half of `p` (256 bits), so it looked solvable with Coppersmith.

I set `f(x) = p_high + x` and ran an m=2, t=2 lattice, but no root came out.

Raising it to m=3, t=3 gave `p`, and `p*q == N` held too.

![Factoring N](img/02.png)

<br>

### Rabbit Hole

I computed `d` and tried decrypting `flag_ciphertext` directly with RSA, but 128 meaningless bytes came out.

Looking again, the ciphertext is only 45 bytes. Hmm?

The description said there was a wrapped key, but it is missing from `leak.json`, and how to make the key is not written there either.

<br>

### Exploit

The start of the flag, `BYPASS_CTF{`, is known, so I tried the common ways of making a key from `p`, `q`, `d` and so on one after another and compared.

![Comparing key derivation methods](img/03.png)

AES-128-CTR (counter 0) with the first 16 bytes of `p` as the key was the right one.

But it decrypts just the same with `p_high`.

The first 16 bytes used as the key are already inside the leaked part, so it could be decrypted even without factoring.

```python
# ph = p_high_bits_known, X = 2**200, ct = flag_ciphertext
# lll(): integer LLL, roots(): integer roots of a polynomial with integer coefficients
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

![The run that printed the flag](img/04.png)

flag is

***BYPASS_CTF{c0ppersm1th_sees_th3_h4lf_y0u_h1d}***
