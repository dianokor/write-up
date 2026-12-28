# BYPASS CTF 2026-27 Quals - [Reverse Engineering] tweaked

| Category | Points | Solved |
|---|---|---|
| Reverse Engineering | 200 | 2026-12-27 02:06 KST |

### Description

> A cracked licensing server left one binary behind. It validates keys with what the vendor swears is industry-standard crypto — symbols and all. One binary, one flag: recover the key it actually accepts. Don't trust everything you see.

<br>

### Analysis

The symbols were still there, so I checked the names first.

![Checking the symbols](img/01.png)

`verify_license` is a function that compares 44 bytes by XOR with `DKEY` and `DCT`.

But `main` calls this function only when the lowest bit of `n*n-n` is 1.

`n*n-n` is always even, so `verify_license` never runs.

The real comparison is done in the 50-byte loop below it.

![The comparison loop in main](img/02.png)

In short, it is `rol(SBOX[c] + K1[i], R[i]) ^ K2[i] == TGT[i]`.

The tables with an `e` in front, such as `eSBOX`, are decoded with XOR by `boot` before `main` runs.

If `ptrace` fails at this point, the key changes from `0x3c` to `0xc3`.

Running it with a debugger attached would probably break the tables.

<br>

### Rabbit Hole

Computing `DKEY ^ DCT` gave a string that looked like a flag.

I entered it, but `Incorrect.` was printed.

![Entering the decoy](img/03.png)

<br>

### Exploit

I decoded the tables with `0x3c` and computed the comparison backwards.

`SBOX` differed from standard AES in 10 cells.

The table in the file has to be used as it is, not the standard one.

In `.rodata` the virtual addresses equal the file offsets, so I put in the symbol addresses directly.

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

I did the same with only `KEY` changed to `0xc3`, and the values that came out were not letters.

I entered the value from `0x3c` into the original binary to check it.

![The run that printed the flag](img/04.png)

flag is

***BYPASS_CTF{tw34k3d_sb0x_n0t_4es_tr4c3_m3_1f_u_c4n}***
