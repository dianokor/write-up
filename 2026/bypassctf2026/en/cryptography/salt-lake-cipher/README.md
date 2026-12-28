# BYPASS CTF 2026-27 Quals - [Cryptography] Salt Lake Cipher

| Category | Points | Solved |
|---|---|---|
| Cryptography | 150 | 2026-12-26 22:32 KST |

### Description

> In the final days of the Firefly hospital, a researcher concealed a confidential report inside an unusual laboratory notebook. The surviving pages contain mathematical observations that appear unrelated, yet each experiment was part of a deliberate sequence. The researcher never wrote the report openly, and the only way to uncover its contents is to understand the experiments they left behind.

<br>

### Analysis

I opened the JSON, and the first experiment, A01, is the only one in plaintext. The other 44 pages only have `nonce, ciphertext, digest`.

The rules are written in `register`.

The answer to the previous experiment, turned into JSON without spaces and hashed with SHA256, is the key to the next page.

```python
def canon(x): return json.dumps(x,separators=(',',':'),ensure_ascii=True)
def stream(key,nonce,n):
    o=b'';c=0
    while len(o)<n: o+=hmac.new(key,nonce+c.to_bytes(4,'big'),hashlib.sha256).digest();c+=1
    return o[:n]
# ...
    pt=xor(ct,stream(hashlib.sha256(canon(ans).encode()).digest(),bytes.fromhex(e['nonce']),len(ct)))
    return pt if hashlib.sha256(pt).hexdigest()==e['digest'] else None
```

A01 says that only 5 of its 7 matrix pairs satisfy `B=S*A*S⁻¹`.

I took the pairs two at a time, solved the linear equation `B*S=S*A`, and kept only the S that fit exactly 5 pairs.

I opened page 2 with this answer, and the digest matched.

![The answer to A01 opened page 2](img/01.png)

<br>

### Rabbit Hole

Page 24 asks for the answer as `[k, eight A coefficients, eight B coefficients]`.

I put it in as one flat array, and the digest was wrong. Hm?

Wrapping A and B in an array each opened it.

Even with the right values, a different JSON shape gives a different key.

![Same values, different array shape](img/02.png)

<br>

### Exploit

Polynomial problems with wrong values mixed in came up several times, so I made Berlekamp-Welch into a function and used that.

`solve` is for simultaneous equations, and `pdivmod` is polynomial division.

```python
def rs_decode(pts,k,e,p):
    """degree<k, up to e errors (Berlekamp-Welch)"""
    M=[];b=[]
    for x,y in pts:
        M.append([pow(x,i,p) for i in range(k+e)]+[-y*pow(x,i,p)%p for i in range(e)]);b.append(y*pow(x,e,p)%p)
    s=solve(M,b,p)
    if s is None:return None
    q,r=pdivmod(s[:k+e],s[k+e:]+[1],p)
    return None if r else q
```

I solved up to page 44 and opened page 45, and it holds nothing but a token.

I decrypted `sealed_archive` with this token, and got not a flag but one more JSON.

Inside are measurements from a device called `FC9` and 19 ciphertexts, and the key to the first ciphertext is said to be the `recovered dispatch`.

I looked for the prime that divides `a*b+c-result` most often, and p was 65539. `tag` and `export` were x and y, each put through a linear function.

In each stream 7 of the 44 samples were wrong, so I filtered them out with `rs_decode` and recovered the sum S (degree 9) and the product T (degree 18) of the two polynomials.

`S²-4T` is a perfect square, so I could take its square root and split the two polynomials.

```python
def split(S,T):
    D_=padd(pmul(S,S,p),[-4*t%p for t in T],p)
    # D = E^2, square root from the highest degree down
    n=(len(D_)-1)//2;e=[0]*(n+1);e[n]=int(sqrt_mod(D_[-1],p));iv=pow(2*e[n],-1,p)
    for k in range(1,n+1):
        s=sum(e[n-i]*e[n-k+i] for i in range(1,k));e[n-k]=(D_[2*n-k]-s)*iv%p
    # ...
    h=pow(2,-1,p);f=lambda q:[x*h%p for x in q]
    A=f(padd(S,e,p));B=f(padd(S,[-x%p for x in e],p));assert pmul(A,B,p)==T
    return A,B
```

Joining the coefficients 2 bytes at a time gave a `DISPATCH-...` string with a matching CRC32.

![The dispatch with a matching CRC32](img/03.png)

From here on, the answers of the previous entry joined with newlines open the next entry.

`AR` is the 19 ciphertexts.

```python
def acopen(n,prev):
    ct=bytes.fromhex(AR[n-1]);k=hashlib.shake_256(b'AC'+n.to_bytes(4,'big')+prev.encode()).digest(len(ct))
    try:return zlib.decompress(xor(ct,k))
    except zlib.error:return None
```

I solved the entries, 2 problems each, up to number 18 and opened number 19, and the flag came out.

Below, both chains are opened again from the start with the answers I had found.

![The run that printed the flag](img/04.png)

flag is

***BYPASS_CTF{7h3_7ru7h_5urv1v35_7h3_f1r3}***
