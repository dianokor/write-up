# BYPASS CTF 2026-27 Quals - [Forensics] A Photograph for Sarah

| Category | Points | Solved |
|---|---|---|
| Forensics | 100 | 2026-12-27 06:15 KST |

### Description

> Among the belongings left behind in an abandoned house, Joel finds a contact sheet with paired photographs. Several of the exposures look distorted, while others have tiny differences that seem deliberate. Someone used the surviving image record to preserve a message that could not safely be written on paper.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

The BMP header says 312x19 and a size of 17838 bytes, but the actual file is 715774 bytes.

Opening what comes after that showed JSON attached, starting with `PHOT4`.

![JSON attached to the end of the BMP](img/01.png)

The JSON has instructions for reading 8 pairs of photos, and 21 encrypted notes.

It says that each note's key is made from the answer to the previous note and a salt, and that the plaintext of the last note is the flag.

<br>

### Exploit

Each pair of photos is an original and a negative.

The negative has an affine transform applied, mod 19 on the coordinates and mod 251 on the brightness.

I tried every coefficient of the two transforms against the calibration pixels, and each panel had exactly one solution.

After undoing the transform, a value 1 larger than the original is bit 1, and 1 smaller is bit 0.

```python
# px = BMP pixel value, bx = starting x coordinate of the panel
ref=lambda x,y:px(bx+x,y)
neg=lambda x,y:px(bx+20+x,y)
cal=p['calibration']
def solve(i):
    return [(a,b,c) for a,b,c in itertools.product(range(19),repeat=3) if all((a*q[0]+b*q[1]+c-q[i])%19==0 for q in cal)]
A,B=solve(2),solve(3); assert len(A)==len(B)==1,(A,B)
A,B=A[0],B[0]
ex=[(s,o) for s in range(1,251) for o in range(251) if all((s*ref(q[0],q[1])+o-neg(q[2],q[3]))%251==0 for q in cal)]
assert len(ex)==1,ex
s,o=ex[0]; inv=pow(s,-1,251); bits=''
for x,y in p['readout']:
    v=(neg((A[0]*x+A[1]*y+A[2])%19,(B[0]*x+B[1]*y+B[2])%19)-o)*inv%251
    d=(v-ref(x,y))%251; assert d in(1,250),d
    bits+='1' if d==1 else '0'
tok+=int(bits,2).to_bytes(len(bits)//8,'big')
```

![Recovering the token](img/02.png)

Note 1 opened with this token.

The code for opening a note is the same for all 21.

```python
# nb = notebook in the JSON, pg = nth note, prev = answer to the previous note
key=hashlib.sha256(prev.encode()+bytes.fromhex(nb['salt'])).digest()
b=base64.b64decode(pg['body']); ks=bytearray(); c=0
while len(ks)<len(b):
    ks+=hmac.new(key,n.to_bytes(2,'big')+c.to_bytes(4,'big'),hashlib.sha256).digest(); c+=1
p=zlib.decompress(bytes(x^y for x,y in zip(b,ks)))
assert hashlib.sha256(p).hexdigest()==pg['sha256'],'sha256'
```

Each note has one puzzle, and many of them have fake or damaged data mixed in.

The next note does not open if the answer is wrong, so I could check them one at a time as I went.

Note 1 has four pieces with a valid CRC, so the three real ones have to be picked using the overall CRC.

![Note 1](img/03.png)

The rest can also be solved by following the conditions written in the notes, such as constellation matching, inverting an affine map over GF(2), recovering a polynomial with errors mixed in and polyomino tiling.

For note 8, I used integer programming to find a grid with 7 changed measurements, but I could not confirm within the time that there was no other solution.

The SHA256 of note 9 matched with this answer, so I just moved on.

Entering the answer to note 20 opened the last note.

![The run that printed the flag](img/04.png)

flag is

***BYPASS_CTF{4_m3m0ry_7h3_w0rld_c4nn07_3r453}***
