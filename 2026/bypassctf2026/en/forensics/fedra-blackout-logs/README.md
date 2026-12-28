# BYPASS CTF 2026-27 Quals - [Forensics] FEDRA Blackout Logs

| Category | Points | Solved |
|---|---|---|
| Forensics | 150 | 2026-12-27 14:13 KST |

### Description

> When Boston’s quarantine zone lost power, FEDRA personnel abandoned a storage device containing their final operational records. Parts of the device are unreadable, while other sections contain overlapping copies of the same information. A surviving record of the last completed operation may still exist among the damaged blocks. The challenge is to piece together what the personnel intended to preserve.

<br>

### Analysis

I opened the image, and `BLKCAP7` and a JSON specification are written in plain text at the very front.

After that come 1383 `BSEC` sectors in no order, and the sector number is a value whose bits were permuted and then XORed.

Looking at only 0 and the powers of 2 in the specification's `calibration` gave the wiring right away.

```python
c=dict(calibration)  # logical number -> physical number
X=c[0]; P=[c[1<<i]^X for i in range(16)]
def phys(l):
    r=X
    for i in range(16):
        if l>>i&1: r^=P[i]
    return r
```

I followed only the indexes whose SHA256 matched from the root, and 205 extents came out.

The missing data sectors, one in each extent, were recovered with XOR parity.

![The missing sectors were filled in and the overall SHA256 matched](img/01.png)

The unpacked file was yet another image, `BLKT2`.

There are 5 `HIX2` for each sequence number, so I followed them backwards from the last hash in the header.

For fragments A and B, I picked only the pairs whose SHA256 matched.

![The 3 D fragments joined and inflated](img/02.png)

<br>

### Rabbit Hole

`DISPATCH-...` came out, but it is not in the flag format. Hmm?

I looked at the remaining sectors again, and sector 1339 had one more specification, `PLV4`.

![DISPATCH was the key to the next layer](img/03.png)

17 records are tied in a chain, and the previous answer is the key to the next record.

I solved up to record 2 and then put in all the previous answers joined together, and record 3 did not open.

Only the answers of the record right before had to go in.

![Which answers go into the key](img/04.png)

<br>

### Exploit

`S` is the `PLX4` fragments with a valid CRC collected by record number, and `prev` is the string of the previous record's answers joined with newlines.

```python
def openrec(q,prev):
    n,ps=[(k[1],v) for k,v in S.items() if k[0]==q][0]
    c=b''.join(ps[i][0] for i in range(n))
    k=hashlib.shake_256(b'BA'+struct.pack('>I',q)+prev.encode()).digest(len(c))
    return zlib.decompress(bytes(a^b for a,b in zip(c,k)))
```

Records 1 to 16 hold two problems each.

They are things like job scheduling, inverting a BWT, fitting tiles, assembling circular DNA and recovering a polynomial over F257, and the solving rules are written in each record.

If zlib inflates, the previous answer was right, so I could check them one by one as I went on.

Record 8 gave as many as 19 trajectories with a point at every time step, so I picked by the starting point `anchored_position` written in the data.

Opening the last record with the answers of record 16 gave the flag.

![The run that printed the flag](img/05.png)

flag is

***BYPASS_CTF{7h3_c17y_n3v3r_w0k3}***
