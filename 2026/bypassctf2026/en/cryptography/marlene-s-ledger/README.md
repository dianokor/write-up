# BYPASS CTF 2026-27 Quals - [Cryptography] Marlene's Ledger

| Category | Points | Solved |
|---|---|---|
| Cryptography | 100 | 2026-12-27 06:10 KST |

### Description

> A Firefly researcher left Marlene a notebook filled with field measurements and partially damaged mathematical records. Some observations are consistent while others seem to have been deliberately obscured. The last note was protected by the results of the earlier experiments, leaving its contents hidden after the laboratory was abandoned.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

The attachment is a single file, `Marlenes_Ledger.json`.

Opening it, there are 4 `calibration` problems and 24 encrypted `pages`, and the rules for opening them are written out in `rule`.

For each page `SHA256(answer to the previous note + salt)` is the key, and for page 1, which has no previous answer, a token goes in, made by putting the 4 calibration answers in a JSON array and taking its SHA256.

The calibration problems are recovering a matrix over F257, a polynomial with 5 wrong values, CRT and subset moments.

I solved all four and made the token, and page 1 opened.

![The run that opened page 1 with the token](img/01.png)

Each page has the sha256 of its plaintext, so I could tell right away whether the previous answer was right.

<br>

### Exploit

The function that opens a page follows the rule as written.

```python
def openrec(n,prev,body,sha):
    key=hashlib.sha256(prev.encode()+bytes.fromhex(D['notebook']['salt'])).digest()
    b=base64.b64decode(body);ks=b''.join(hmac.new(key,n.to_bytes(2,'big')+i.to_bytes(4,'big'),'sha256').digest() for i in range(len(b)//32+1))
    pt=zlib.decompress(bytes(x^y for x,y in zip(b,ks)))
    assert hashlib.sha256(pt).hexdigest()==sha,'sha mismatch'
    return pt
```

Linear equations with some values deliberately written wrong come up several times.

Most of the problems state the number of wrong values, so I sampled only as many as needed, solved, and accepted only a solution whose number of wrong rows matched that number.

For note 1, I fixed the channel permutation by majority vote and then found the affine map mod 31 like this.

```python
# p = 31, c = the calibration data of note 1 (sample_faults = 9), un = function that undoes the permutation
# solve_mod = Gaussian elimination mod p, mv = matrix times vector
S=[(s['id'],s['stimulus'],un(s['exported'])) for s in c['samples']]
while 1:
    t=random.sample(S,7)
    try:
        X=[a[1]+[1] for a in t];R=[solve_mod(X,[a[2][j] for a in t],p) for j in range(6)]
    except ValueError: continue
    bad=[a[0] for a in S if mv(R,a[1]+[1],p)!=a[2]]
    if len(bad)==c['sample_faults']:break
```

I solved the rest according to the form of each one.

Note 5 is a majority vote over two-edge paths, note 6 is CRT after dropping the 5 wrong channels, and note 9 is meet in the middle, splitting it in half and matching the halves.

Note 17 gives only examples of 3 joined characters, with no dictionary.

I kept a set of candidates for each character and kept removing the candidates that contradicted each other between examples, and all 32 characters came down to one each.

```python
# E = examples, D = candidates left for each character. One code is 2~4 letters
ch=1
while ch:
    ch=0
    for x in E:
        g,t=x['gloss'],x['encoded'];ok=[set(),set(),set()]
        for a in(2,3,4):
            for b in(2,3,4):
                w=(t[:a],t[a:a+b],t[a+b:])
                if 2<=len(w[2])<=4 and all(D[s] is None or v in D[s] for s,v in zip(g,w)) and all(w[i]==w[j] for i in range(3) for j in range(i) if g[i]==g[j]):
                    for o,v in zip(ok,w):o.add(v)
        for s,o in zip(g,ok):
            n=o if D[s] is None else D[s]&o
            if n!=D[s]:D[s]=n;ch=1
```

For note 23, I set up a linear equation over GF(2) for each output bit and solved it, and with that answer the last page, 24, opened.

![The run that printed the flag](img/04.png)

flag is

***BYPASS_CTF{m3rcy_w45_n3v3r_4_num83r}***
