# BYPASS CTF 2026-27 Quals - [Cryptography] Ferrite Cathedral

| Category | Points | Solved |
|---|---|---|
| Cryptography | 250 | 2026-12-27 22:11 KST |

### Description

> Beneath an abandoned hospital lies the sealed transcript of a forgotten Firefly experiment. Its researchers never returned.

<br>

### Analysis

Opening the json showed the format of each value written out in words.

`bench` is `a,b,c,(ab+c) mod p`, `streams` is samples of degree-9 polynomials, and `archive` is 61 ciphertexts.

`archive.control` even has the exact formula for opening them.

The answer to one record is the key to the next, and the first key is said to be the `recovered dispatch`.

So the dispatch has to be recovered first from the values in the front part.

<br>

### Rabbit Hole

Subtracting the fourth value from `ab+c` should always give a multiple of p, so I took the gcd of the 18 rows.

It came out as 1. Hm?

![The gcd is 1](img/01.png)

I suspected that some deliberately broken rows were mixed in, so I took the gcd of the rows in pairs, and `65539` came up 105 times.

3 of the 18 rows were broken.

![Pairwise gcd and the archive spec](img/02.png)

<br>

### Exploit

A few calibration rows were broken too, so among the lines drawn through two points I picked the one that came up most often.

`tag` is a linear function of x, and `export` is a linear function of y.

samples holds the values of two polynomials only as their sum and product.

Solving the quadratic gives the two values, but there is no way to tell which one belongs to which polynomial.

So I repeated this: draw 10 rows, pick either root for each, fit a degree-9 polynomial, and see whether it also fits the remaining rows.

```python
# rows: (x, (root 1, root 2)), interp: Lagrange interpolation mod p, ev: polynomial value
for it in range(200000):
    c = interp([(x, rr[random.randrange(2)]) for x, rr in random.sample(rows, 10)])
    ok = sum(ev(c, x) in rr for x, rr in rows)
    if ok >= 20: F[tuple(c)] = ok
    if len(F) == 2: break
```

Two came out per stream, and each polynomial fits 37 of the 40 rows left after dropping the 4 rows out of 44 that have no roots.

The order of the four polynomials is not given, so I tried every order of joining the coefficients as u16be and picked the one with a matching CRC32.

![The first key](img/03.png)

```python
# E: list of ciphertexts in archive.entries, prev: answer to the previous record (dispatch at first)
def openrec(seq, prev):
    c = E[seq-1]
    ks = hashlib.shake_256(b'FC' + struct.pack('>I', seq) + prev.encode()).digest(len(c))
    return zlib.decompress(bytes(a ^ b for a, b in zip(c, ks)))
```

Records 1 to 60 hold two puzzles each.

I solved them in order with the solver functions I had collected by type while solving other challenges in the same contest, and joined the two answers with LF as the next key.

A wrong answer breaks the zlib of the next record, so I could tell right away whether it was right.

Record 61 was the flag.

![Opening all 61 records again with the saved answers](img/04.png)

flag is

***BYPASS_CTF{ferrite_cathedral_37dce52831380bc71f42511bdab8c12c}***
