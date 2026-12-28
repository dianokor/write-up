# BYPASS CTF 2026-27 Quals - [Hardware] The Last Witness

| Category | Points | Solved |
|---|---|---|
| Hardware | 250 | 2026-12-27 02:10 KST |

### Description

> Twenty years after the outbreak, a recorder recovered from a sealed FEDRA research station still holds its final testimony. Its battered 8051 controller has outlasted its creators. Recover the last surviving record.
>
> **Flag format:** `BYPASS_CTF{sha256_digest}`

<br>

### Analysis

Unpacking it gave the ROM dump `reader.bin`, 2 logic captures, `continuity.csv` with the measured wiring of the ROM reader, and `code-probe.csv` with 10 measured code bytes.

`submission.txt` says to collect only the complete measurement groups of the last generation and take the SHA-256.

The address lines and data lines of the ROM are scrambled.

I filled the blanks in `continuity.csv` with permutations and compared against the 10 code bytes, which left 6 candidates that differ only in the order of A12~A14.

![Recovering the ROM wiring](img/01.png)

The remaining 6 differ only in the order of the 4KB banks, so I went ahead and disassembled it.

When recording, it cycles through 64 records of 16 bytes starting at `0x3000`, and encodes the difference between each ADC value and the previous one with an S-box.

When playing back, it scrambles the address with key matrix values read over I2C, XORs 3 bytes of memory together and sends the result over 9-bit UART.

In that case, collecting the frames from the captures and solving a GF(2) linear system should give the memory.

One frame gives 64 equations.

```python
# tab: coefficient table in the firmware (p is the read position), k: 8 key bytes read over I2C, n: capture number, idx: frame number, f: frame
for j in range(8):
    acc=[0]*8
    for t in range(3):
        c0,c1,c2,c3,c4,c5=tab[p:p+6];p+=6
        A=(((c0*idx+c1)&255)^k[c2])+rotl(k[c3],4)&0x7f
        acc=[x^y for x,y in zip(acc,rolm(rd(n,0x3000+A*8+c4),(c5+idx)&7))]
    for i in range(8): eq.append((acc[i]|(RHS if f[5+j]>>i&1 else 0),(n,idx,j,i)))
```

`rd` turns the byte at that address into 8 variables, `rotl` rotates a byte, and `rolm` rotates 8 variables.

`RHS` is the constant term bit.

<br>

### Rabbit Hole

Reading the UART with a fixed bit width gave only 52 and 57 good frames in the two captures.

It turned out that the bit width in the first capture stretches from 4.87us to 5.78us.

After refitting the width for every character, 94 frames passed CRC16 in both captures.

I set up the equations, and this time nearly 1,800 contradictions came out no matter which bank I used. Hm?

Each capture had 7 pairs of frames with the same number and different contents that still passed CRC16.

![Duplicate frames](img/03.png)

Solving without the duplicated numbers brought the contradictions to 0 in just one bank.

It also showed that in each duplicate pair the frame with `bad` 0 is the real one.

![0 contradictions](img/04.png)

After recovering the memory, the CRC8 of every record was wrong.

Looking at the code again, the CRC8 calculation (`LCALL 0480`) runs before the S-box encoding.

The check has to be done on the decoded values.

![Code where CRC8 runs first](img/02.png)

<br>

### Exploit

12 bytes cannot be found from the equations alone, because the firmware sends them two addresses at a time combined as `m[a] ^ rl(m[b])`.

Applying the CRC8 together with the `D2` frame, which holds the sum of these 12 bytes, left only one solution.

The generations go in the order `fe`, `ff`, `00`, so `00` is the last.

The 4 groups from serial `fff8` to `0017` are complete, and from `0018` there are only 3, so I left them out.

```python
# inv: inverse S-box table, ser: serial, e: 8 encoded bytes, prev: previous sample (0 for a keyframe)
def dec(ser, e, prev):
    out = []
    for ch in range(4):
        r4 = 0x11 * ch
        e0, e1 = e[2*ch:2*ch+2]
        t = (inv[e0] - r4) & 255
        cy = (t + r4) >> 8
        lo = (t - ser) & 255
        hi = ((inv[e1] - r4 - cy) & 255) ^ e0 ^ (ser >> 8)
        out.append((prev[ch] + (hi << 8 | lo)) & 0xffff)
    return out

# ... recover the memory, check CRC8 for each record
# rows: 32 rows of [serial, ADC0, ADC1, ADC2, ADC3, T1] from the complete groups
out = b''.join(struct.pack('<6H', *row) for row in rows)
print('BYPASS_CTF{%s}' % hashlib.sha256(out).hexdigest())
```

![The run that printed the flag](img/06.png)

flag is

***BYPASS_CTF{9a549df95f703b1ba88fcc1f1137edc48697ca629dc99dc12a2ce4c726b2729f}***
