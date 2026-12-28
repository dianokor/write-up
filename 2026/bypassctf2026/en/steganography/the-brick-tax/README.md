# BYPASS CTF 2026-27 Quals - [Steganography] The Brick Tax

| Category | Points | Solved |
|---|---|---|
| Steganography | 150 | 2026-12-27 02:15 KST |

### Description

> A battered Firefly meme survived two faulty print passes in an abandoned supply depot. Only two registration marks survived the transfer. The group insists a single brick can solve every problem, but this copy preserves a meticulous wall survey.
>
> **Flag format:** `BYPASS_CTF{...}`
>
> fyi, these images are ai generated, we ran out of memes xD

<br>

### Analysis

It looks like a black-and-white picture, but the R, G and B values of the pixels differ slightly.

I computed `(G-R)/2` and `(G-B)/2`, and both came out evenly spread from 0 to 3.

The value is the same across every 6x6 pixels, so in effect two 353x353 2-bit layers are hidden there.

Each layer has one block with the value `-1` and one with `-2`.

These are probably the `two faulty print passes` and `two registration marks` from the description.

I rotated and scaled the layers so that the two pairs of marks overlapped, but whether I subtracted, added or XORed them, I got only an even spread from 0 to 3.

This time I widened the search to affine transforms mod 353.

Matching the two pairs of marks leaves only two unknowns.

I tried all 2x353x353 cases, including the marks paired the other way round, and used chi-square to measure how well the two layers fit together.

Only one was `1884`, and the rest were below 58.

![Affine transform search](img/01.png)

I aligned the two layers with this transform and XORed them.

```python
r=(G-R)//2;b=(G-B)//2
r=r[::6,::6];b=b[::6,::6]
Y,X=np.mgrid[:P,:P]    # P=353
U=(238*(X-5)+19*(Y-68)+73)%P;V=(266*(X-5)+303*(Y-68)+301)%P
h=(r&3)^(b[V,U]&3)
```

![The two layers XORed](img/02.png)

The top is a specification, and the bottom is a wall of 24x24 tiles laid out 10x10.

According to the specification, each tile has its ink order and orientation shuffled, the dots on its border are seam numbers, and inside are a serial number, 4 costs and a 54-byte piece of the receipt.

<br>

### Rabbit Hole

I restored the ink and orientation from the corner dots and joined tiles with the same seam numbers, and got as many as 8 walls.

Joining the receipt pieces in wall order gave JSON.

It says to cover the 100 cells of the wall with dominoes.

24 of them must be vertical, and the cost must be the lowest possible while meeting two modular sum conditions (mod 11, mod 7).

But the minimum cost came out as 334623 or 335799, which did not match the 340037 written on the receipt. Hm?

It turned out that a wall with swapped pieces can still be read as JSON, and I had been using the wrong wall.

Only one of the 8 walls matches the `wall_sha256` on the receipt.

Even with the right wall, using the codebook value (3, 5, ..., 17) for `seam_id` gave 338319, and using the codebook index (1~8) gave 340037.

<br>

### Exploit

I solved the domino tiling with a DP that fills in one cell at a time.

`h` and `v` are the (cost, mod 11 value, mod 7 value) of placing a horizontal or vertical domino on that cell, and `INF` is an unreachable state.

Set `R` and `W` to 10 and `K` to 24, then read position `[24,7,3]` of the result.

```python
def dp(R,W,h,v,K):
    """Cell-by-cell broken-profile DP. State (covered-cell mask, vertical count, mod11, mod7) -> minimum cost, number of optimal solutions, choice"""
    D=np.full((1<<W,K+1,11,7),INF,np.int32);N=np.zeros(D.shape,np.int64);D[0,0,0,0]=0;N[0,0,0,0]=1;ch=[]
    m=np.arange(1<<W);A=m[m&1==1];Ah=m[(m&3)==0];Av=m[m&1==0]
    for p in range(R*W):
        rc=divmod(p,W);D2=np.full_like(D,INF);N2=np.zeros_like(N);X=np.zeros(D.shape,np.uint8)
        def relax(t,d,n,k):
            d=np.where(d>=INF,INF,d);o=D2[t];lt=d<o;eq=(d==o)&(d<INF)
            N2[t]=np.where(lt,n,N2[t]+np.where(eq,n,0));X[t]=np.where(lt,k,X[t]);D2[t]=np.where(lt,d,o)
        relax(A>>1,D[A],N[A],1)
        if rc in h:
            q,a,b=h[rc];f=lambda z:np.roll(z,(a,b),(2,3));relax((Ah>>1)|1,f(D[Ah])+q,f(N[Ah]),2)
        if rc in v:
            q,a,b=v[rc]
            def f(z,fill):
                z=np.roll(z,(a,b),(2,3));return np.concatenate([np.full_like(z[:,:1],fill),z[:,:-1]],1)
            relax((Av>>1)|(1<<(W-1)),f(D[Av],INF)+q,f(N[Av],0),3)
        D,N=D2,N2;ch.append(X)
    return D[0],N[0],ch
```

There was one optimal solution, and the key to the seal is the SHA256 of this tiling written as JSON without whitespace.

`mat` is that JSON, `box` is `sealed` from the receipt, and `sha` is a function that returns SHA256 in hex.

```python
def unseal(mat,box,name):
    key=hashlib.sha256(mat).digest();ct=bytes.fromhex(box['ciphertext'])
    ks=b''.join(hmac.new(key,struct.pack('>I',i),hashlib.sha256).digest() for i in range(len(ct)//32+1))
    pt=bytes(a^b for a,b in zip(ct,ks))
    ok=sha(pt)==box['sha256']
    print(name,'plaintext SHA256',sha(pt),'match' if ok else 'mismatch')
    assert ok
    return pt
```

Decompressing it with zlib revealed one more puzzle.

It asks for one bit for each of the 50 dominoes.

There must be 25 ones, `sum((i+1)*bit_i) mod 17` must be 7, and the total weight of the disagreements with 136 observations must be the lowest possible.

I solved this with a DP too and got a single answer with a minimum of 125, and opening the second seal with this bit array gave the flag.

![The run that printed the flag](img/03.png)

flag is

***BYPASS_CTF{0n3_p3bbl3_07h3r_w4y_70_v1c70ry}***
