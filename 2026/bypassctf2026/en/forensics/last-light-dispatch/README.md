# BYPASS CTF 2026-27 Quals - [Forensics] Last Light Dispatch

| Category | Points | Solved |
|---|---|---|
| Forensics | 200 | 2026-12-27 22:08 KST |

### Description

> The final exchange between two quarantine-zone relay stations was recovered from a damaged field recorder. Neither station answered again.

<br>

### Analysis

Opening the pcap showed 4104 packets, all IPv4 from `192.0.2.11` to `198.51.100.31`, and almost all of them split into two fragments.

Joining the fragments of each IP ID in offset order showed four kinds inside the UDP: `LDA3`, `LDP3`, `LDC3` and `FILL`.

There is only one `LDC3`, but the format is written out in it.

![The format written in LDC3](img/02.png)

55 records are XORed with `SHAKE256("LL" || number || previous answer)`, and a record only opens if the answer to the one before it is known.

<br>

### Rabbit Hole

Before reading the format I took the 4 bytes after the length as the CRC and checked them, and all 2008 were wrong.

![I looked at the wrong place for the CRC](img/01.png)

According to the format, the CRC is at the very end and is calculated over all the preceding bytes.

<br>

### Exploit

I threw away the `LDA3` copies with a wrong CRC.

A good copy of everything was left, so no piece was missing.

`LDP3` has two each of pieces 1 and 3, so I picked the combination whose joined value has a SHA256 equal to `anchor_sha256`.

![The first key and record 1](img/03.png)

Decompressing it with zlib gives the first key, `DISPATCH-D8CB...`, and record 1 opens.

```python
# parts: LDP3 piece candidates, anchor: anchor_sha256 from the format, A: LDA3 ciphertext assembled by number
for c in itertools.product(*[parts[k] for k in sorted(parts)]):
    z = b''.join(x[1] for x in c)
    if hashlib.sha256(z).hexdigest() == anchor:
        disp = zlib.decompress(z).decode()

def openrec(seq, prev):
    c = A[seq]
    ks = hashlib.shake_256(b'LL' + struct.pack('>I', seq) + prev.encode()).digest(len(c))
    return zlib.decompress((int.from_bytes(c, 'big') ^ int.from_bytes(ks, 'big')).to_bytes(len(c), 'big'))
```

Records 1 to 54 have two puzzles each.

Latent Channel is a minimum-cost path DP, Masked Parity Volume is XOR parity recovery, and so on.

I solved them in order with solver functions for each type that I had collected while solving other challenges in the same contest, and joined the two answers with LF as the next key.

I did not write any new functions.

A wrong answer breaks the zlib of the next record, so I could tell right away whether it was correct.

Record 55 was the flag.

![The run that opened all 55 records with the answers I found](img/04.png)

flag is

***BYPASS_CTF{last_light_dispatch_bc8fe783552f2afacf5b184c5fdb749d}***
