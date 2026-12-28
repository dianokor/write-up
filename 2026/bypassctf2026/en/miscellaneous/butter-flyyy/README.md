# BYPASS CTF 2026-27 Quals - [Miscellaneous] Butter+Flyyy

| Category | Points | Solved |
|---|---|---|
| Miscellaneous | 150 | 2026-12-26 22:25 KST |

### Description

> The cities went quiet long ago, but the birds never left.
>
> Some say that wire once carried five voices, and each voice owned a single word. None of them ever spoke alone, and a thing said in the wrong order is only noise. Let them speak the way a man speaks when he vouches for himself, and the sky behind them will remember where each one stood.
>
> But what sat on that wire was never only what the eye can see.

<br>

### Analysis

I unpacked it and got five png files named `a, am, boy, good, i`.

Each one is a single word, and it is said to be how a man vouches for himself, so the order is probably `i am a good boy`.

![Sizes of the five attachments](img/01.png)

The heights are all 756, and the widths add up to 1344.

They look like pieces of one 16:9 picture cut vertically.

Joined side by side in that order, the wire and the sky continued without a break.

![The joined picture](img/02.png)

<br>

### Rabbit Hole

I checked the png chunks and any data after IEND, but there was nothing.

I pulled the bit planes out of each piece, and `CTF{` turned up in the LSB of `am.png`.

But the front part was cut off.

<br>

### Exploit

I read the LSB of the joined picture horizontally, in RGB order.

`d` is the folder with the unpacked files.

```python
O=['i','am','a','good','boy']
A={n:np.array(Image.open(f'{d}/{n}.png').convert('RGB')) for n in O}
L={n:A[n]&1 for n in O}
def bits(order): return np.concatenate([L[n] for n in order],1).ravel()
b=bits(O); W=sum(A[n].shape[1] for n in O); s=np.packbits(b).tobytes()
# ...
for m in re.finditer(rb'BYPASS_CTF\{[ -~]*?\}',s):
    p=m.start()*8//3; e=(m.end()*8-1)//3
    # ...
    print('FLAG:',m.group().decode()); flag=m.group()
```

![The run that printed the flag](img/05.png)

The flag sits on row y=300, from x=272 to 335, and the seam between `i` and `am` is at x=281.

So it was split, with the first 27 bits in `i.png` and everything from `SS_CTF{` on in `am.png`.

The empty list on the last line means that no single picture contains the whole string.

It came out so easily that I suspected it was a decoy.

There are 15 birds on the upper wire and 4 on the lower one.

There is a [Birds on a Wire cipher](https://www.dcode.fr/birds-on-a-wire-cipher) that writes letters as bird poses, so I matched the birds against its letter table one by one.

![Bird poses against the letter table](img/06.png)

The upper wire reads `BYPASSCTFYOUGOT` and the lower one reads `FLAG`.

The letters are the same as the string from the LSB.

The upper and lower case, underscores and braces cannot be known from the birds and are only in the LSB.

flag is

***BYPASS_CTF{YOu_GOt_FlaG}***
