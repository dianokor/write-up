# BYPASS CTF 2026-27 Quals - [Cryptography] number station

| Category | Points | Solved |
|---|---|---|
| Cryptography | 200 | 2026-12-27 22:06 KST |

### Description

> An old transmitter still broadcasts on a dead frequency. Every cycle it repeats the same three numbers and a burst of static: a modulus, a generator, and a public value from a Diffie-Hellman exchange nobody ever finished. Whoever set up that beacon never rotated the modulus. Whoever picked it never checked what it was made of.
>
> Find the private value behind the public one. The static decodes with it.

<br>

### Analysis

The attached `beacon.json` holds `p` (a 525-bit prime), `g = 2`, `A` and a 48-byte `flag_ciphertext`.

From the phrase "what it was made of", `p-1` probably splits into small pieces.

I trial divided up to 2^24. Only a single 2 came out, and the rest was a composite with no small factors.

It could be a product of medium-sized primes, so I ran sympy's ECM on it.

![Factoring p-1](img/03.png)

It was `p-1 = 2 × (16 primes of at most 34 bits)`.

The largest factor is about 2^34, so the discrete log can be solved with Pohlig-Hellman.

<br>

### Rabbit Hole

After getting `a`, I tried `sha256(str(a))`, `sha256(a bytes)`, md5 and sha1 as the key with AES ECB, CBC (first 16 bytes as the IV) and repeating XOR, but no plaintext came out.

The cipher is not stated, so the encodings and modes have to be compared more widely.

<br>

### Exploit

I found `a mod q` for each prime factor with BSGS and combined them with CRT.

Since `ord(g) = p-1`, `a` is unique.

```python
fs = [2, 904898101, 2455863073, 3786465197, 3914599631, 4609161301, 5689296659, 7174665863, 8354868023,
      8579525827, 8712499427, 10288003463, 12819100267, 14484115433, 15109127641, 15815676271, 17070904247]
def bsgs(h, gg, q):
    m = isqrt(q) + 1; tbl = {}; e = 1
    for j in range(m): tbl.setdefault(e, j); e = e*gg % p
    f = pow(gg, -m, p); y = h
    for i in range(m):
        if y in tbl: return i*m + tbl[y]
        y = y*f % p
rs = []
for q in fs:
    gg = pow(g, (p-1)//q, p); h = pow(A, (p-1)//q, p); rs.append(bsgs(h, gg, q))
a = int(crt(fs, rs)[0]); assert pow(g, a, p) == A

key = hashlib.sha256(a.to_bytes((a.bit_length()+7)//8, 'big')).digest()[:16]
print(AES.new(key, AES.MODE_CTR, nonce=bytes(8)).decrypt(ct))
```

![Recovering the private value](img/01.png)

I compared key derivations and modes together, and only `sha256(big-endian bytes of a)[:16]` with AES-128-CTR (nonce 0) turned all 48 bytes into plaintext.

![The run that printed the flag](img/02.png)

flag is

***BYPASS\_CTF{sm00th\_ord3rs\_sp1ll\_th3\_wh0le\_s3cr3t}***
