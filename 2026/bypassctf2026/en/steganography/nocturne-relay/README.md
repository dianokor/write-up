# BYPASS CTF 2026-27 Quals - [Steganography] Nocturne Relay

| Category | Points | Solved |
|---|---|---|
| Steganography | 250 | 2026-12-27 14:08 KST |

### Description

> An abandoned radio station breaks years of silence. Its final transmission carries a message from someone long presumed dead.

<br>

### Analysis

We get a single WAV.

I split it into chunks first, and there are three non-standard ones: `nrly`, `nIDX` and `nARC`.

![WAV chunk list](img/01.png)

`nrly` holds the DTMF demodulation spec, and `nIDX` holds the spec for decrypting the 61 ciphertexts inside `nARC`.

The structure is the same as Dead Air Hymn, which I had solved earlier, so I brought over the demodulator I made then.

Again all 16 pilots came out different on `L-R`, and I used them to build the table that maps tones to hex digits.

<br>

### Rabbit Hole

7 fragments passed the CRC, but number 2 is missing. Hm?

The symbol length alternates between 480 and 600, so I thought the order had been flipped.

![Tracking again with the order swapped](img/02.png)

When I checked, it decoded with the order left alone, just by moving the start point.

There are gaps of 360~465 samples between fragments, and they do not fit the symbol length, so the tracking had slipped at fragment 2.

<br>

### Exploit

I tracked the missing fragment again while moving the start point.

Numbers 1 and 4 each have two fragments with a valid CRC, so the overall `stream_crc` has to pick between them.

`track` follows the symbol boundaries, and `H` turns symbols into hex.

`packets` corrects the Hamming(7,4) code and returns only the fragments with a valid CRC.

`g` is the fragments collected so far, and `b` is the result of the first tracking.

`t` is the total number of fragments, and `crc` is the `stream_crc` value.

```python
if {x[0] for x in g}!=set(range(t)):
    g+=[x for st in range(-600,801,200) for x in packets(H(track(b[3][195][0]+st,b[2],100,b[4])[0]),lambda *a:None)]
c=[sorted({x[3] for x in g if x[0]==i}) for i in range(t)]
for p in itertools.product(*c):
    s=b''.join(p)
    if zlib.crc32(s)==crc: return zlib.decompress(s)
```

![Recovering the dispatch](img/03.png)

This `DISPATCH-...` is the first key.

Each decrypted ciphertext gives two puzzles, and the two answers joined with a newline become the next key.

```python
def dec(seq,prev):
    c=C[seq-1];k=hashlib.shake_256(b'NR'+struct.pack('>I',seq)+prev).digest(len(c))
    return zlib.decompress(bytes(a^b for a,b in zip(c,k)))
```

If an answer is wrong the next zlib does not inflate, so every stage can be verified.

Most of the puzzles were types I had already solved in other challenges of this contest, so I used those solver functions as they were.

I wrote new ones for the two I had not seen before.

For stage 10, find the multiplier and the addend from a table with wrong values mixed in, then run it backwards.

```python
@rec('Affine Transport')
def _(r):
    o=js(r);d=raw(r,'capture.bin')
    s,m,b=max((sum((m*x+b)%256==y for x,y in o['calibration']),m,b) for m in range(1,256,2) for b in range(256))
    iv=pow(m,-1,256);p=o['initial_feedback'];out=[]
    for y in d: out.append(iv*(y-b)%256^p);p=y
    out=bytes(out);assert hashlib.sha256(out).hexdigest()==o['archive_sha256'];return out[256:304].decode()
```

`js` and `raw` are functions that take the JSON and the files out of a puzzle.

After I solved up to stage 60, the 61st plaintext was the flag.

![The run that printed the flag](img/04.png)

flag is

***BYPASS_CTF{nocturne_relay_155faf4e66694bf62f8d6094d2c275e6}***
