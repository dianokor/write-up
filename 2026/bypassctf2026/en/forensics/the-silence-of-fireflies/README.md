# BYPASS CTF 2026-27 Quals - [Forensics] The Silence of Fireflies

| Category | Points | Solved |
|---|---|---|
| Forensics | 150 | 2026-12-26 22:28 KST |

### Description

> A FEDRA patrol recovered a damaged radio receiver from an abandoned Firefly safehouse. Inside its memory were three fragments of a transmission intercepted hours before the entire outpost went silent.
>
> The operator assigned to decipher the transmission reported success. Six hours later, his entire squad was found dead.
>
> Among his belongings was a bloodstained page torn from his journal.
>
> “They knew we were listening.”

<br>

### Analysis

Unzipping the ZIP gives 3 WAV files of exactly the same length.

A 700Hz tone was being cut into short and long pieces, so I tried decoding it as Morse code.

![Morse decoding of the three files](img/01.png)

Putting together the tone cut off at the end of 02 and the tone at the very start of 03 makes `-.--`, that is, `Y`.

One transmission had been cut into three.

Joined together, it is `BYPASS_CTF{D0NT_TRUST_Y0UR_34RS}`. Hmm?

The text says "don't trust your ears" and the journal also says they knew someone was listening, so it is probably bait leaked to whoever was listening.

If it is not for the ears, it has to be seen with the eyes.

I joined the three files and drew a spectrogram.

`win` is numpy's `sliding_window_view`, and `FS` is 24000.

```python
x = np.concatenate([np.frombuffer(open(f"{d}/Transmission_0{i}.wav", "rb").read()[44:], "<i2").astype(float) for i in (1, 2, 3)])
# ...
n, h = 1024, 128
S = np.array([abs(np.fft.rfft(x[i:i + n] * np.hanning(n))) for i in range(0, len(x) - n, h)]).T
L = win(np.pad(20 * np.log10(S + 1), ((2, 2), (5, 5)), "edge"), (5, 11)).mean((2, 3))
k = n / FS
r = L[int(1500 * k):int(9000 * k)]
```

Two lines of letters are drawn at 2.3~8.1kHz.

![Spectrogram of the joined files](img/02.png)

<br>

### Rabbit Hole

I did not know the font, so I grouped identical shapes under numbers and tried `BYPASSCTF` for the first 9 letters.

Reading the rest by shape gives `YOU CAN TRUST SPECTRO`.

F and R have the same shape, so I told them apart from the words.

![The first answer from glyph substitution (wrong)](img/03.png)

There were no underscores in the picture, so I joined it just as it looked and submitted `BYPASS_CTF{YOUCANTRUSTSPECTRO}`, and it was wrong.

<br>

### Exploit

I started by looking up the font, and it was the [Hylian script](https://www.dcode.fr/hylian-language-breath-of-the-wild) from The Legend of Zelda "Breath of the Wild".

I got pictures of the 26 standard letters, overlaid them on the 27 cells of the spectrogram and picked the most similar letter.

`T` is the standard letters, and `crop` is a function that trims the margins and fits them to the same size.

```python
def iou(a,b): return max((a&s).sum()/(a|s).sum() for dy in range(-3,4) for dx in range(-3,4) for s in [np.roll(b,(dy,dx),(0,1))])
# ...
        g=B[int(a/hz):int(b/hz),int(xs[0]+c*P+6):int(xs[0]+(c+1)*P-6)][::-1]
        sc=sorted(((float(iou(crop(g,6),t)),l) for l,t in T.items()),reverse=True)
```

![Standard letters against the 27 cells](img/04.png)

The font just has pairs with the same shape, such as `F=R`, `J=T` and `O=Z`, and I had not misread any letters.

But the underscore in `BYPASS_CTF`, which has to be there in the flag format, is not in the picture either.

It was probably left out because this font has no underscore.

The Morse code in the same recording separates words with underscores, as in `D0NT_TRUST_Y0UR_34RS`.

Then the underscores inside must have been left out too, so I put underscores between the words and submitted again, and it was correct.

flag is

***BYPASS_CTF{YOU_CAN_TRUST_SPECTRO}***
