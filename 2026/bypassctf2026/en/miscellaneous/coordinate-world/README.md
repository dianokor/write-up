# BYPASS CTF 2026-27 Quals - [Miscellaneous] Coordinate World

| Category | Points | Solved |
|---|---|---|
| Miscellaneous | 200 | 2026-12-27 18:41 KST |

### Description

> Twenty years after the outbreak, the last courier disappeared beyond the quarantine zone. All we recovered were two images from their pack: a photograph of the world before it fell, and the skin they wore on their final journey.
>
> Its trails are crowded with false markers. Somewhere among them, the courier left fifty waypoints, each guarding a fragment of the last transmission.
>
> Study both images before entering the world. The route matters.
>
> Recover the fragments in order. Whatever remains of the message belongs to you now.

<br>

### Analysis

Connecting opens a Minecraft world that you walk around in the browser.

Pulling the signs out of the terrain files showed 52 signs in 50 places.

In two places, two signs are stacked one above the other.

![Numbers 11 and 12 are in the same place](img/01.png)

The terrain files have no letters. The server only sends a letter if you visit in the set order and stay for 3 seconds.

The order was in the attached `skin.png`.

Joining the lowest bits of RGB gave base64 starting with `CTF1:`, and decoding it showed the rules written out in full.

```
ASCII HMAC key: 845c755020ccf251
World: RGB bit0 red/blue candidates. For each pixel: tag=((R>>1)&15)*256+((G>>1)&15)*16+((B>>1)&15).
Keep if tag equals first 3 hex digits of HMAC-SHA256(key, 'R:x:y' or 'B:x:y'), interpreted as hex.
Sort by pixel x, pair red x with next blue y as Minecraft X/Z.
Route: start at lowest X, repeatedly visit farthest unused point by squared XZ distance. Ties: lower X then Z.
```

Extracting coordinates from `world.png` with these rules matched all 50 sign locations.

```python
def pick(ch,n):     # W = world.png pixels, K = HMAC key
    o=[]
    for y,x in zip(*np.nonzero(W[:,:,ch]&1)):
        r,g,b=W[y,x]>>1&15; t=r*256+g*16+b
        if t==int(hmac.new(K,f'{n}:{x}:{y}'.encode(),hashlib.sha256).hexdigest()[:3],16): o.append((int(x),int(y)))
    return sorted(o)
def route(Q):       # keep moving to the farthest point
    Q=set(Q); c=min(Q); o=[c]; Q.discard(c)
    while Q: c=min(Q,key=lambda q:(-((q[0]-c[0])**2+(q[1]-c[1])**2),q)); Q.discard(c); o.append(c)
    return o
```

I walked for about 40 minutes through the movement API and collected 52 characters.

```
p2AT2Pq!#){dX&mqU\\:^$Qzptv-kAj<,%j[p|%BzP|EfP}\~}b7
```

<br>

### Rabbit Hole

I put this into `BYPASS_CTF{}` as it was and submitted it, but it was wrong.

Treating `\\` and `\~` as escapes and undoing them gives 50 characters, the same as the number of places. I wrapped that and submitted it too, but it was wrong.

I also saw that running ROT47 on the 52 characters turns all of them into Ascii85 characters, but the decoded result was not readable, so I dismissed it as a coincidence.

I wondered whether the mapping between numbers and letters was a trick, so I walked all 50 places again in the browser, but all 52 signs showed the same pictures as before.

Then I got the answer `only the ones at a checkpoint` from the organizers.

I took numbers 7 and 12, the ones stacked on top, as fakes and removed them. That also gave 50 characters, but it was wrong again.

<br>

### Exploit

A teammate solved the final decoding, and I ran the same steps again with a script to confirm them.

The right ciphertext was the 50 characters with only the markdown escapes undone, which I had thrown away when I removed the two signs.

Running ROT47 and decoding as Ascii85 was right too, but I had missed the direction for reading the groups.

Reading each five-character group of the Ascii85 backwards gives 40 bytes.

Splitting it into 6-bit pieces shows 53 repeated 9 times at the end. That is the padding character.

Applying the alphabet from the back and running ROT13 shows the flag.

```python
s = re.sub(r'\\([*_`~\\])', r'\1', s)                      # undo the markdown escapes
d = [(ord(c) + 14) % 94 for c in s]                         # Ascii85 digits after ROT47 (0~84)
n = [sum(x * 85**j for j, x in enumerate(d[i:i+5])) for i in range(0, 50, 5)]   # read each group backwards
bits = ''.join(format(x, '032b') for x in n)
v = [int(bits[i:i+6], 2) for i in range(0, 318, 6)]
A = string.ascii_uppercase + string.ascii_lowercase + string.digits + '{}'
t = codecs.encode(''.join(A[63 - x] for x in v), 'rot13')
print(t.rstrip('X').replace('Z', '_'))
```

![The flag from decoding the 52 characters](img/03.png)

flag is

***BYPASS_CTF{w3_p30pl3_47_15df_l0v3_m1n3cr4f7}***

