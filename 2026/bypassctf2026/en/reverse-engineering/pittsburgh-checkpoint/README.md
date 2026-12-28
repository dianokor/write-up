# BYPASS CTF 2026-27 Quals - [Reverse Engineering] Pittsburgh Checkpoint

| Category | Points | Solved |
|---|---|---|
| Reverse Engineering | 150 | 2026-12-27 22:07 KST |

### Description

> Its memory contains unfamiliar instructions, diagnostic traces and several recorded program states. (omitted) Its final output may still be recoverable if the behavior of the machine can be reconstructed from the surviving records.

<br>

### Analysis

Opening the `.cvm` file showed JSON after `CVM9`, with the spec of a 16-bit VM written out inside.

Each of the 9 modules uses different opcodes, and each module comes with 64 calibration entries that capture the state before and after an instruction.

I tried all 16 operations against the calibration and kept only the ones whose before and after matched, and each opcode was settled to one operation.

Taking the SHA256 of the final states after running the 27 programs gives the token, and this opens the archive that follows.

The hash matched too.

![Opening the archive with the token](img/04.png)

<br>

### Rabbit Hole

Inside there was another VM, `CVM3`, with 80 bytes.

Comparing the `ASMB` examples showed that a physical instruction is in the order a, b, opcode, XORed with `0x84`, `0xf8` and `0xca` respectively.

5 of the 48 have one wrong byte.

I assigned opcodes 0~6 in the order given in the description, XOR, ADD, ROL.., and ran `TERM` backwards, but the CRC did not match. Hm?

Comparing with `TRCE`, the instruction I had taken for MUL was actually swapping two cells.

The numbers were not in the order of the description.

<br>

### Exploit

First, the export in `TRCE` has its cells shuffled and a constant XORed into each cell, so I undid it by majority vote over the cells that the instructions did not touch.

Then I tried the 5040 opcode permutations on 12 traces, and only one matched all of them.

It was `0 ROL, 1 XOR, 2 XORMIX, 3 MUL, 4 MIX, 5 SWAP, 6 ADD`, and with these numbers all 100 traces matched.

```python
# OPM: opcode number in the file -> number in description order (XOR 0, ADD 1, ROL 2, SWAP 3, MIX 4, MUL 5, XORMIX 6)
def dec(s): return [(OPM[s[i+2]^0xca], s[i]^0x84, s[i+1]^0xf8) for i in range(0, len(s), 3)]
# run(c, ins): function that runs the instructions from the front as described
# tr: 100 of (before, instructions, export), RAW: export after being undone
OPM = list(range(7)); sc = []
for pm in itertools.permutations(range(7)):
    OPM[:] = pm
    sc.append((sum(run(b, dec(i)) == r for (b, i, _), r in zip(tr[:12], RAW)), pm))
sc.sort(reverse=True); OPM[:] = sc[0][1]

def inv(c, ins):                      # from TERM back to the initial state
    c = list(c)
    for o, a, b in reversed(ins):
        if o in (4, 6): assert a != b
        if   o == 0: c[a] ^= b
        elif o == 1: c[a] = (c[a] - b) & 255
        elif o == 2: r = -b & 7; c[a] = ((c[a] << r) | (c[a] >> (8 - r))) & 255
        elif o == 3: c[a], c[b] = c[b], c[a]
        elif o == 4: c[a] = (c[a] - c[b]) & 255
        elif o == 5: c[a] = c[a] * pow(2 * b + 1, -1, 256) & 255
        elif o == 6: c[a] ^= c[b]
    return c
```

Running `TERM` backwards gave `DISPATCH-83A816B5...`, and the CRC matched too.

This value is the first key to the 17 records in `ARCV`.

The answer to one record becomes the key to the next.

```python
s = hashlib.shake_256(b'SE' + i.to_bytes(4, 'big') + prev).digest(len(ct))
x = zlib.decompress(bytes(a ^ b for a, b in zip(ct, s)))
```

Each record has 2 puzzles, and I solved the 32 of them in order with the solver functions I had collected while solving other challenges in the same contest.

A wrong answer means the zlib of the next record does not decompress, so it is checked right away.

![Opening the 17 records with the answers found](img/03.png)

flag is

***BYPASS_CTF{7h3_8r0k3n_9473_r3m3m83r5}***
