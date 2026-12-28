# BYPASS CTF 2026-27 Quals - [Steganography] The Ladder Tax

| Category | Points | Solved |
|---|---|---|
| Steganography | 150 | 2026-12-27 18:12 KST |

### Description

> Two exhausted survivors documented the least glamorous part of crossing a ruined city. A Firefly survey team kept the same image as a stack of faulty exposures, with a final route somewhere in the recording.

<br>

### Analysis

Listing the chunks showed that it is an APNG with `acTL`, and it has 129 frames.

After the 960x960 base frame come 8 exposures of 576x176 (delays `201~208`/100) and 120 strips of 72x264 (delays 1-44, 3 times each, with 17, 21, 32 and 37 missing).

I subtracted the base frame from the 8 exposures. R and B move exactly opposite to each other, G stays the same, and the value is the same within each 2x2 cell.

I collected the 8 values of each cell and there were exactly 256 patterns, so it looked like 8 planes had been mixed with orthogonal ±1 signs.

I found the 8 sign vectors whose dot product is always ±4 and separated the planes, and one of them is a notice.

![The hidden plane](img/03.png)

XORing the planes in groups of 4 as the notice says gave the `LDR0` and `LDR1` shards (SHA256 matched), and joining the two shards gives a JSON spec.

4 of the 44 finite Radon projections of a 43x43 matrix of 6-bit values are missing (the remaining 40 x 3 copies = 120 strips), and the anchors are the PNG scanline filter bytes read as base 5.

The ladder route on the restored matrix is the key to the first envelope.

<br>

### Rabbit Hole

It is not known which slopes labels 8-43 belong to, and the notice says `FIRST 3 MOMENTS FLAT`.

I tried matching them by moments 1-3, but every label passed for every slope, so it was not narrowed down to one. Hmm?

The values of moments 1-3 are `(0, 18, 15)` for every slope, so they could only be used for filtering.

<br>

### Exploit

The k-th moment `sum v^k * P_s[v] mod 43` is a polynomial of degree k in the slope s.

The leading coefficient is the k-th moment of the y projection, so interpolating with labels 1-7 (slopes 0-6) makes it possible to predict moments 4-7 as well.

Labels 8-43 have two bins each where all 3 copies differ, so I filtered the 9 candidates by the total and the moments, and the permutation came down to one.

For the missing slopes 9, 17, 25 and 36, I set 4x43 unknowns in the inverse Radon formula and solved it with the 250 anchors and the total condition.

```python
# 43*M[y,x] = K[y,x] + sum_{missing s} u_s[(x+s*y)%43]   (K is the term built from the known projections)
# P=43, R[44]: y projection, V: slope->projection, miss: missing slopes, anch: anchors {(y,x):value}, T: total
Y,X=np.mgrid[:P,:P]
K=np.array(R[44])[Y]-T
for s,r in V.items():K=K+np.array(r)[(X+s*Y)%P]
rows=[];rhs=[]
for (y,x),v in anch.items():          # one equation per anchor
    e=np.zeros(4*P)
    for i,s in enumerate(miss):e[i*P+(x+s*y)%P]=1
    rows.append(e);rhs.append(P*v-K[y,x])
for i in range(4):                     # missing projections also total T
    e=np.zeros(4*P);e[i*P:i*P+P]=1;rows.append(e);rhs.append(T)
u=np.linalg.lstsq(np.array(rows),np.array(rhs,float),rcond=None)[0]
```

For the route I ran a DP over the state (row, column, number of right ladders, number of down ladders, number of turns, direction, stamp sum mod 11), and a single optimal route came out.

I made an HMAC-SHA256 stream with the SHA256 of the route JSON as the key and XORed it, and the plaintext hash matched.

![From restoring the spec to the first envelope](img/04.png)

Inside there is a second puzzle.

Only 36 values of the top 24 bits of `sum t_ij*z_j mod p` remain for `p=2^61-1`, and 2 of them are fake.

It is a typical HNP, so I picked 22 samples, built a Kannan embedding lattice and reduced it with LLL.

```python
# T[i][j]=t_ij, obs[i]: the remaining top 24 bits, Q=2^37, S: the 22 chosen samples
n=len(S);W=1<<24;C=1<<60;dim=n+7;B=[]
for j in range(6):B.append([T[i][j]*W for i in S]+[int(k==j) for k in range(6)]+[0])
for a in range(n):B.append([p*W*int(a==b) for b in range(n)]+[0]*7)
B.append([-(obs[i]*Q+Q//2)*W for i in S]+[-C]*6+[C])
R=DomainMatrix([[ZZ(x) for x in r] for r in B],(dim,dim),ZZ).lll().to_list()
# from the row whose last coordinate is ±C, z_j = ±r[n+j]+C
```

The second try gave a z that matches 34 of the 36, and I turned this z into JSON and opened the second envelope the same way, and the flag came out.

![The run that printed the flag](img/05.png)

flag is

***BYPASS_CTF{gr4v17y_h45_n0_jur15d1c710n}***
