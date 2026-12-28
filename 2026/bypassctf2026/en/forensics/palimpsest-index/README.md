# BYPASS CTF 2026-27 Quals - [Forensics] Palimpsest Index

| Category | Points | Solved |
|---|---|---|
| Forensics | 250 | 2026-12-27 14:19 KST |

### Description

> A recovered FEDRA archive holds the last surviving account of a quarantine zone's mysterious collapse.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

Opening the first sector, `PALM2` and the record specification are written there in plaintext.

![The specification in the first sector](img/01.png)

`HIX2` is a hash chain, and `PLF2` is a 16-byte fragment split across two media.

Sector 1339 has a second specification, `PLV4`, and after it come 61 encrypted `PLX4` streams.

According to the specification, the answer to one stream becomes the key to the next, and the last one, 61, is the flag.

<br>

### Rabbit Hole

I opened the first stream and read the header and file list only once, and there was data left over at the end. Hmm?

I looked at the specification again, and it says `repeat`.

Each stream held two puzzles.

<br>

### Exploit

First I found the two `PLF2` fragments whose hash matched for each `HIX2`.

```python
# H = HIX2 (h[4] = prev, h[5] = sha256, h[6] = seq|tick|id|prev), P = PLF2 (a[3] = fragment)
# if raw = 1, try the fragments as they are, without XOR
base=hashlib.sha256(h[6]); prev=h[4]
for raw in (0,1):
    for a in P:
        fa=a[3] if raw else bytes(x^y for x,y in zip(a[3],prev))
        ba=base.copy(); ba.update(fa)
        for b in P:
            fb=b[3] if raw else bytes(x^y for x,y in zip(b[3],prev[16:]))
            c=ba.copy(); c.update(fb)
            if c.digest()==h[5]:
                pl=bytes(x^y for x,y in zip(a[3]+b[3],prev)); # ...
```

Each level has 5 records, so I followed `prev` backwards from the last hash written in the first sector.

24 levels were linked, and I collected the three fragments starting with `D` and inflated them with zlib.

![The dispatch string](img/02.png)

It is not the flag, and this value is the key to stream 1.

```python
# blob(q) = the fragments of stream q with a valid CRC, joined
# prev = the DISPATCH string for stream 1, and after that the two answers of the stream right before, joined with a newline
b=blob(q)
ks=hashlib.shake_256(b'PI'+q.to_bytes(4,'big')+prev.encode()).digest(len(b))
zlib.decompress(bytes(x^y for x,y in zip(b,ks)))
```

![The puzzles in stream 1](img/03.png)

There are 120 puzzles like these to solve.

If an answer is wrong the next zlib does not inflate, so I could check as I went.

For simultaneous equations with errors mixed in, I sampled only some of them to solve and compared the number of wrong ones with the number written in the problem, and I solved the path and placement problems with DP and backtracking.

From number 40 on, the types I had already seen came back with only the numbers changed, so I ran the solutions I had made again.

I solved up to number 60 and opened 61, and it had the flag inside.

![The run that printed the flag](img/04.png)

flag is

***BYPASS_CTF{palimpsest_index_3728eedc6adafdd0ff6359cb547e105e}***
