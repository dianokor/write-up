# BYPASS CTF 2026-27 Quals - [OSINT] Sable Waypoint

| Category | Points | Solved |
|---|---|---|
| OSINT | 200 | 2026-12-27 18:24 KST |

### Description

> A Firefly lookout vanished while mapping the ruins beyond Jackson. A salvaged survey is the only record of the route she took.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

The image shows a 96x96 atlas covered in characters and colors, PLATE A-F with numbers written on them, and a `SURVEY R2` table giving the squared distances between plates.

I checked the PNG chunks, and the rules are written out in tEXt as they are.

![The rules written in the PNG tEXt](img/01.png)

The 55 `aSTr` chunks form a chain where the answer of the previous record becomes the key to the next one, and the first key is the dispatch that has to be found in the image.

The plates are pieces cut from the atlas and then rotated or flipped, so I matched their positions by cell color.

But every plate has three places where 118 of the 121 cells match. Hmm?

I combined all the candidates and compared the squared distances between plates with the table.

```python
# C = 3 candidate positions per plate, R = the 15 [plate, plate, squared distance] rows of the table
o=[]
for c in itertools.product(*C):
    bad=[r for r in R if (c[r[0]][0]-c[r[1]][0])**2+(c[r[0]][1]-c[r[1]][1])**2!=r[2]]
    o.append((len(bad),c,bad))
o.sort(key=lambda t:t[0])
```

Just as the `1 BAD` in the table says, exactly one combination has a single mismatch, and the wrong entry is `AF 05233`.

![The run that fixed the plate positions](img/02.png)

<br>

### Rabbit Hole

I first looked for the numbered cells on the plates by their white background (brightness 245 or higher), and not a single one was picked up.

Switching from the background color to the count of black text pixels picked up all 92 cells.

<br>

### Exploit

Following the `DISPATCH B32 / A-F` written in the image, I joined the atlas characters in number order starting from plate A and decoded them as base32.

![The recovered dispatch](img/03.png)

I used this value as the first key and XORed the SHAKE256 keystream according to the rules in tEXt.

```python
def dec(c,seq,prev):   # decompress the result with zlib. the first prev is the dispatch
    k=hashlib.shake_256(b'SW'+struct.pack('>I',seq)+prev).digest(len(c))
    x=bytes(a^b for a,b in zip(c,k))
    return x
```

Opening the first record showed two small puzzles inside.

There are 54 records like this, with 108 puzzles (94 different kinds).

Cipher Cages in the first record is an 8x8 number puzzle, so I put the constraints into z3 as they are.

```python
# c = puzzle JSON. cages = groups of cells and their sums, givens = cells filled in beforehand
v=[Int(f'c{i}') for i in range(64)];s=Solver()
for x in v:s.add(x>=1,x<=8)
for i in range(8):
    s.add(Distinct(v[8*i:8*i+8]));s.add(Distinct(v[i::8]))
for g in c['cages']: s.add(Sum([v[i] for i in g['cells']])==g['sum'])
for i,d in c['givens']: s.add(v[i]==d)
```

Split Codeword is a degree 9 polynomial over F257, but 5 of the 27 samples are false.

I picked 9 samples at a time and interpolated, and stopped when 5 or fewer samples were wrong.

```python
while 1:   # p = 257, interp = Lagrange interpolation, ev = polynomial value
    P=[(x,(y-pow(x,9,p))%p) for x,y in random.sample(O,9)]
    f=interp(P)+[1]
    if sum(ev(f,x)==y for x,y in O)>=len(O)-5: break
```

Quiet Carrier in record 28 is a signal with two overlapping spread spectrum frames.

I varied the start position and the chip code and computed the correlation with sync, and the CRC32 matched at the largest one, `(18644.0, 160, 7)`.

![The frame found in the overlapping signal](img/04.png)

If an answer is wrong, the next record's zlib breaks, so I could tell right away whether it was right.

From record 48 on, earlier puzzles came up again with only the values changed, so I reused the earlier solvers.

Opening record 55 with the answers of record 54 showed the flag instead of puzzles.

![The run that printed the flag](img/05.png)

flag is

***BYPASS_CTF{sable_waypoint_8b7d50e9025cd3bed12be7d41c92d9e6}***
