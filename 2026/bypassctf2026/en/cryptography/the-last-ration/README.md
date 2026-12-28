# BYPASS CTF 2026-27 Quals - [Cryptography] The Last Ration

| Category | Points | Solved |
|---|---|---|
| Cryptography | 200 | 2026-12-27 14:10 KST |

### Description

> Salt Lake's quarantine zone has fallen silent. Three dispatchers left behind conflicting ration records, and the final shipment never arrived. Hidden among their discrepancies lies the last surviving transmission.
>
> **Flag format:** `BYPASS{...}`

<br>

### Analysis

There are two attachments, the generator `salt_lake.py` and its output `quarantine_receipts.json`.

Each ticket has a 2-byte secret, and the three ledgers read this value as little, big, and little with the second byte inverted.

```python
def interpret(word, index):
    if index == 0:
        return int.from_bytes(word, "little")
    if index == 1:
        return int.from_bytes(word, "big")
    return word[0] + 256 * (255 - word[1])
# ...
            coefficients = [rng.randrange(q) for _ in tickets]
            salt = rng.randrange(q)
            cut = rng.randrange(16, 21)
            reading = (salt + sum(a * b for a, b in zip(coefficients, balances))) % q
            receipts.append([cut, salt, coefficients, reading >> cut])
```

The receipts keep `cut`, `salt` and the coefficients as they are, and for the sum only the value with the low 16-20 bits dropped remains.

For one ledger, the 26 receipts give about 1118 bits of information, but the unknowns are 72 × 16 = 1152 bits, so one ledger alone does not determine the answer.

It looked like the three had to be tied together through the 64 shared tickets, but the ticket numbers are changed by a different `(ax+b)/(cx+d)` in each ledger.

<br>

### Exploit

A projective transformation preserves the cross-ratio.

I fixed three points of ledger 0 and compared them with every triple of points in the other ledgers, and exactly 64 shared tickets were linked in each.

![The same tickets in the three ledgers](img/02.png)

Now, with two bytes as variables for each shared ticket and one 16-bit value for each remaining ticket, it becomes a lattice with 152 variables and 78 equations.

At first I put the whole 230-dimensional basis into LLL, but it did not finish even after several minutes, so I stopped it.

When I added the equations one at a time and ran LLL each time, the large numbers stayed only in the one new column, and it finished within 2 minutes.

```python
# weight: bytes 4096, 16-bit values 16 / the error from the dropped bits is multiplied by 2^(20-cut) to match the scale
R = [[weight[i] if i == k else 0 for k in range(nv)] for i in range(nv)]
for j, (q, cut, row, c0, r) in enumerate(eqs):      # row: coefficient per variable
    sc = 1 << (20 - cut)
    B = [[0] * (nv + j) + [q * sc]]
    for v in R:
        t = sum(v[i] // weight[i] * row.get(i, 0) for i in range(nv)) % q
        B.append(v + [(t - q if t > q // 2 else t) * sc])
    R = [[int(x) for x in v] for v in fmpz_mat(B).lll(delta=0.99).tolist()]

# target: the constant left after shifting the variables and errors to their middle values. append one row and run LLL again
E = fmpz_mat([v + [0] for v in R] + [target + [1 << 18]]).lll(delta=0.99)
# dividing the row whose last entry is ±2^18 by weight and adding the middle values gives the bytes
```

Appending the bytes of the shared tickets to `b"SALT-LAKE/QUARANTINE\x00"` in ledger 0 alias order and taking the SHA256 gives the key.

I put the recovered values into the original equations, and all 78 receipts and the HMAC matched, and the message opened.

![The run that printed the flag](img/04.png)

flag is

***BYPASS{the_last_ration_off_western_avenue_8d168f7023313690cb5ae2066e48d87c}***
