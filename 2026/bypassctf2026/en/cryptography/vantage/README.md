# BYPASS CTF 2026-27 Quals - [Cryptography] VANTAGE

| Category | Points | Solved |
|---|---|---|
| Cryptography | 200 | 2026-12-27 02:06 KST |

### Description

> VANTAGE is our new in-house 128-bit block cipher: an 8-bit S-box for confusion, a GF(2^8) MDS diffusion layer, and a 10-round key schedule. We intercepted a single message; its 16-byte ASCII header ("vantage-markets:") is public. Recover the rest. Files: cipher.py (the spec) and output.txt (nonce + ciphertext).
>
> Flag format: BYPASS_CTF{...}

<br>

### Analysis

Opening `cipher.py` showed a structure similar to AES, but the S-box stood out.

```python
SBOX = [ _rotl8(gmul(x, 0x03), 1) for x in range(256) ]
```

All it does is multiply by 3 and rotate by 1 bit.

Both are linear over XOR.

I tried every pair, and there was not a single one where `S(a^b) = S(a)^S(b)` failed.

![Checking S-box linearity over all pairs](img/02.png)

MixColumns and the round key XOR are linear too, so even after 10 rounds the whole cipher stays in the form `E(k, b) = A(b) ^ B(k) ^ c`.

Then the key should cancel out when two blocks made with the same key are XORed.

I changed the key five times, and the difference was the same every time.

![The same difference with different keys](img/03.png)

<br>

### Exploit

The message is encrypted in CTR mode.

The plaintext of the first block, `vantage-markets:`, is known, so the first keystream `ks0` can be obtained right away.

The rest of the keystream comes from XORing `ks0` with the difference calculated with the key set to 0.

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

`C` is the attached `cipher.py`, `outp` is the path of `output.txt`, and `xor` is a function that XORs two byte strings.

![The run that printed the flag](img/04.png)

flag is

***BYPASS_CTF{4ff1n3_c1ph3r_f4k3_sb0x_l1n34r_br34k_129_qu3r13s}***
