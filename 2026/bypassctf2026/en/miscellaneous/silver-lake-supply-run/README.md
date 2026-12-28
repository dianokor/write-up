# BYPASS CTF 2026-27 Quals - [Miscellaneous] Silver Lake Supply Run

| Category | Points | Solved |
|---|---|---|
| Miscellaneous | 150 | 2026-12-27 18:16 KST |

### Description

> A supply convoy attempting to reach Silver Lake vanished during a brutal winter storm. Its surviving route register documents hazardous crossings, limited supplies, delayed departures and a series of difficult logistical decisions. The travelers updated their plans as conditions changed, leaving behind a record of their reasoning. Their final destination remains unknown, although the register may reveal where they intended to go.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

Opening the txt showed a one-line JSON, and how to read it is all written in `register`.

![The structure of the register](img/01.png)

W01 is the only puzzle visible in plaintext, and the other 43 pages are encrypted.

The SHA256 of the previous puzzle's answer is the key to the next page.

Every page has a `digest` of its plaintext, so I could tell right away if an answer was wrong.

<br>

### Exploit

The decryption code is the same for every page.

```python
def canon(r): return json.dumps(r,separators=(',',':'),ensure_ascii=True).encode()
def dec(rec,res):   # res = answer of the previous puzzle
    k=hashlib.sha256(canon(res)).digest();n=bytes.fromhex(rec['nonce']);c=bytes.fromhex(rec['ciphertext'])
    s=b''.join(hashlib.blake2s(n+i.to_bytes(4,'big'),key=k,digest_size=32).digest() for i in range(len(c)//32+1))
    p=bytes(a^b for a,b in zip(c,s))
    return p if hashlib.sha256(p).hexdigest()==rec['digest'] else None
```

The puzzles are 43 algorithm problems such as shortest path, knapsack and interval partition DP.

I solved W01 with a DP that moves the two people by the same number of steps.

```python
# cur[(a,b)] = (maximum reward, number of paths), a and b are the rows of the two people. R rows, C columns, T=R+C-2
for t in range(1,T+1):
    nx={}
    for (a,b),(v,c) in cur.items():
        for na in (a,a+1):
            for nb in (b,b+1):
                ca,cb=t-na,t-nb
                if na>=R or nb>=R or ca>=C or cb>=C: continue
                if g[na][ca] is None or g[nb][cb] is None or (na==nb and t<T): continue
                w=v+g[na][ca]+(g[nb][cb] if na!=nb else 0)
                o=nx.get((na,nb),(-1,0))
                if w>o[0]: nx[na,nb]=(w,c)
                elif w==o[0]: nx[na,nb]=(w,o[1]+c)
    cur=nx
```

After solving up to W43, the last page gives a token, and this token opens `sealed_archive`.

![The end of layer 1](img/02.png)

But what is inside is another register. Hmm?

![The second register](img/03.png)

This time there are 19 records, and it says the last record is the flag.

Solving the dispatch problem on the first line with DP and reading the character of each layer gives `DISPATCH-...`, and this is the first key.

```python
def dec(line,prev):   # prev = answers of the previous record joined by newlines
    n,c=line.split('|',1);c=base64.b85decode(c)
    s=hashlib.shake_256(b'WS'+int(n).to_bytes(4,'big')+prev.encode()).digest(len(c))
    return zlib.decompress(bytes(a^b for a,b in zip(c,s)))
```

Each record has two puzzles, and they are all of different kinds, such as decoding a made-up language, nonograms and reversing a VM.

Several puzzles had deliberately wrong observations mixed in, but check values such as the number of errors or a CRC were given, so I kept only the solutions that agreed with them.

For example, the recurrence in record 10 has one wrong value in every trace, so I picked 11 equations at random, solved them, and checked that exactly one value was off in every trace.

```python
# T = traces, n = 11, run(co,s,k) = compute the next k values from seed s with coefficients co
# solve_mod = Gaussian elimination mod p
eq=[t[:n][::-1]+[t[n]] for t in T]
for _ in range(2000):
    co=solve_mod(rnd.sample(eq,n),p)
    if co and all(sum(x!=y for x,y in zip(run(co,t[:n],len(t)-n),t[n:]))==1 for t in T): break
```

I solved up to record 18 and opened the last record, and the flag came out.

![The run that printed the flag](img/04.png)

flag is

***BYPASS_CTF{0n3_m0r3_m1l3_83f0r3_d4wn}***
