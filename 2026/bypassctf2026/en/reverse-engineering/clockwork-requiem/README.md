# BYPASS CTF 2026-27 Quals - [Reverse Engineering] Clockwork Requiem

| Category | Points | Solved |
|---|---|---|
| Reverse Engineering | 250 | 2026-12-27 18:21 KST |

### Description

> A salvaged FEDRA terminal bears the remnants of a final evacuation order. Whatever happened afterward remains buried in history.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

I opened the file, and the VM description is written in plain text right after `CVM3`.

![VM description at the head of the file](img/01.png)

There are 7 sections, `HEAD ASMB TRCE PROG TERM ARCI ARCV`.

Comparing the 48 examples in ASMB showed that they decode as `op=p[1]^0x9e, a=p[0]^0x75, b=p[2]^3`, and 5 of them have one broken byte each.

The export in TRCE did not equal the result of execution.

The cell positions were shuffled and a fixed value was XORed into each position, so the table could be restored from the 100 traces.

<br>

### Rabbit Hole

I took the opcodes to be in the order given in the description (0=XOR, 1=ADD ...) and ran PROG backwards from TERM.

It should start with `CV`, but garbage came out and the CRC did not match either.

![Result with the numbers taken in order](img/02.png)

<br>

### Exploit

I tried all 5040 opcode mappings against the 100 traces, and only one fit all 100.

```python
# S = (cells before, instructions, cells after with the export undone), step = run one instruction
def ok(pm,t):
    c=bytearray(t[0])
    for op,a,b in t[1]:step(c,pm[op],a,b)
    return bytes(c)==t[2]
res=sorted(((sum(ok(pm,t) for t in S),pm) for pm in itertools.permutations(range(7))),reverse=True)[:4]
print('match/100, physical op -> operation',res);pm=res[0][1]
# ...
c=unexp(A['TERM'])                   # unexp = undo the export
for x in reversed(tri(A['PROG'])):   # tri = split into 3-byte pieces, dec = the op/a/b decoding above
    op,a,b=dec(x);step(c,pm[op],a,b,inv=True)
```

Running backwards with this mapping gave the dispatch, and the CRC matched too.

![The recovered dispatch](img/03.png)

ARCI describes how to open ARCV.

It is a chain where the answer to each record is the key to the next, and the first key is the dispatch.

```python
def opn(ct,seq,prev):   # seq starts at 1, the first prev is the dispatch
    k=hashlib.shake_256(b'CR'+struct.pack('>I',seq)+prev.encode()).digest(len(ct))
    return zlib.decompress(bytes(x^y for x,y in zip(ct,k)))
```

I opened the first record and found two small problems inside. Hm?

![The two problems in the first record](img/04.png)

There are 60 such records and 120 problems (79 different kinds).

Interaction Ghost is about recovering a formula when 14 of the 44 samples are false.

There are 8 unknowns, so I drew 8 samples at a time, solved the equations, and stopped when exactly 14 samples were wrong.

```python
# R = the 44 samples, rows = coefficient matrix for each of the 15 pairs of multiplied variables
# solve = linear system (None if a coefficient is out of range), D['corrupt_rows'] = 14
for t in range(4000):
    I=random.sample(range(len(R)),8)
    for p,X in rows.items():
        s=solve([X[i] for i in I],[y[i] for i in I])
        if s and (p,tuple(s)) not in seen:
            seen.add((p,tuple(s)))
            bad=[R[i]['id'] for i in range(len(R)) if sum(a*b for a,b in zip(X[i],s))!=y[i]]
            best.append((len(bad),p,s,bad));best.sort();
    if best and best[0][0]==D['corrupt_rows']:break
```

For Exponent Ledger I found the 8 exponents with a table of powers of 3 and turned the letters back with their inverses.

A wrong answer breaks the zlib of the next record, and that happened once, at number 38.

For Reversible Loom in number 37, I tried all 256 rules and 47 rotations, and only `(212, 13)` was left.

```python
def loom(d):   # W = 47, sh(x,r) = rotate by r cells, F(x,R) = rule R applied to one row
    # ...
    for R in range(256):
        rs=set(range(W))
        for c in d['calibration']:
            a,b=c['initial']
            for _ in range(c['steps']):a,b=b,a^F(b,R)
            rs={r for r in rs if [sh(a,r),sh(b,r)]==c['exported']}
            if not rs:break
        sol+=[(R,r) for r in rs]
    # ...
    return '%d,%d,%d,%d'%(R,(W-r)%W,a,b)  # the rotation is a left rotation of the integer (confirmed in number 37)
```

The cause was writing the rotation as 13. Changing it to `47-13=34`, the left rotation of the integer, opened the record.

From number 41 on, the earlier problems came back with only the values changed, so I looked up the earlier solver by title and ran it automatically.

I opened number 61 with the answer to number 60, and it held the flag instead of a problem.

![The run that printed the flag](img/05.png)

flag is

***BYPASS_CTF{clockwork_requiem_f38c7f1ac5e4b2e2c79f95b27d2120c6}***
