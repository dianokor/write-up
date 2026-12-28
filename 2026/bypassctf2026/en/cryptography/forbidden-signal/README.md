# BYPASS CTF 2026-27 Quals - [Cryptography] Forbidden Signal

| Category | Points | Solved |
|---|---|---|
| Cryptography | 150 | 2026-12-27 22:20 KST |

### Description

> The checkpoint's radio authenticator signs every patrol log with AES-GCM so nobody can fake an "all clear". Whoever built it was in a hurry: every transmission from this post uses the exact same nonce.
>
> (omitted)
>
> Forge a valid authentication tag for the transmission in `target_aad` / `target_ct` (given in the handout), the one the checkpoint has not seen yet but will accept the moment a correct tag arrives.
>
> Flag format: `BYPASS_CTF{<the forged tag, lowercase hex, no spaces>}`

<br>

### Analysis

The attached json has two pairs of ciphertext and tag made with the same nonce.

Both have an empty AAD, and the ciphertext is 16 bytes, exactly one block.

A GCM tag is the GHASH value XORed with `E_K(J0)`, and if the nonce is the same, `E_K(J0)` is the same too.

```
T1 = C1*H^2 + L*H + E_K(J0)
T2 = C2*H^2 + L*H + E_K(J0)
```

The length block `L` is the same as well, so XORing the two tags leaves only `H^2`.

```
T1 + T2 = (C1 + C2)*H^2
```

In GF(2^128) there is only one square root, so `H` is also fixed to a single value.

<br>

### Exploit

I multiplied by the inverse of `C1 + C2` to get `H^2`, and took the square root by raising it to the power 2^127.

Knowing `H` also gives `E_K(J0)` from `T1`, so I only had to XOR that with the GHASH of the target.

```python
import json

R = 0xE1 << 120
ONE = 1 << 127

def mul(x, y):  # GF(2^128) multiplication in GCM bit order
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

There was no server to try the tag on, so I first ran the same solution on AES-GCM data made with random keys.

![Self test](img/02.png)

All 20 runs gave the same tag as the library.

Running it on the real data reproduced both of the given tags exactly, and the target tag came out as well.

<br>

### Rabbit Hole

But when I submitted this tag, it was wrong. Huh?

I downloaded the attachment again, and it was the same file.

This time I put in the challenge's nonce, `target_aad` and `target_ct` as they were and tested 50 times with random keys.

The library accepted the forged tag all 50 times.

If the calculation is right, the attachment has to be suspected.

Converting `target_ct` to characters showed that it was not ciphertext but a readable English sentence.

```
b'Fireflies held the gate tonight no contact for 3'
```

The attachment seemed to be wrong, so I asked the organizers through a ticket.

The reply told me to check again, and the attachment had been replaced with a new file.

The nonce, ciphertexts and tags were all new values, and this time `target_ct` was real ciphertext too.

I left the solution code as it was and ran it again on the new attachment, and the value that came out this time was correct.

![The run on the replaced attachment that printed the flag](img/04.png)

flag is

***BYPASS_CTF{053407e2800721e405e47803e978b8a6}***

