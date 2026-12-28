# BYPASS CTF 2026-27 Quals - [Steganography] The Breath we lost

| Category | Points | Solved |
|---|---|---|
| Steganography | 100 | 2026-12-27 02:07 KST |

### Description

> The quarantine ward was abandoned before its final patients could be evacuated. Four radiographs remained in the archive, alongside an unfamiliar transmission.
>
> The last researcher left behind a note:
>
> *"The vocabulary is not on any single plate. Ignore what the eye can see. Even the smallest traces can cancel one another out."*
>
> The surviving transmission reads:
>
> **bat yak pin ape sun sun rut cup tin fin den elm net dew urn rag elm rut ash net dew rut sap urn rag vet ivy vet elm lid**
>
> Recover the missing vocabulary and decipher the transmission.

<br>

### Analysis

Unpacking the archive gave 4 chest X-ray PNGs.

All 4 are 1024x1024 RGB, and there were no text chunks.

The description has the phrases `smallest traces` and `cancel one another out`.

The smallest traces are probably the LSB, and canceling one another out is probably XOR.

I XORed all 4 images and checked the ratio of 1s for each bit. Only bit 0 was `0.0348`, and bits 1~4 were near 0.5.

I grouped the first part of the XORed bit 0 into bytes, but they were all `00`.

This time I saved it as a black and white image, and a word table came out.

![The LSBs of the four images XORed together](img/03.png)

One word is one character, and the underscore and braces are in the table too.

Using only one image, or XORing only two or three, gave ratios all near 0.5.

The text only shows when all 4 are combined.

Below is bit 0 at the red box position of the X-rays, XORed cumulatively one image at a time.

![Bit 0 with one more image XORed each time](img/05.png)

<br>

### Exploit

I copied out the table and substituted the message.

```python
import numpy as np
from PIL import Image

L = [np.array(Image.open(f'Patient_0{i}.png'))[..., 0] & 1 for i in range(1, 5)]
x = L[0] ^ L[1] ^ L[2] ^ L[3]
Image.fromarray((x * 255).astype('uint8')).save('lexicon.png')

# table copied out by looking at lexicon.png
T = '''ash=a bog=b cap=c dew=d elm=e fog=f gap=g hex=h ivy=i jar=j kit=k log=l mud=m
net=n oak=o pod=p qat=q rag=r sap=s tar=t urn=u vet=v web=w axe=x yam=y zip=z
ape=A bat=B cup=C fin=F pin=P sun=S tin=T yak=Y rut=_ den={ lid=}'''
M = dict(t.split('=') for t in T.split())
msg = 'bat yak pin ape sun sun rut cup tin fin den elm net dew urn rag elm rut ash net dew rut sap urn rag vet ivy vet elm lid'
print(''.join(M[w] for w in msg.split()))
```

![The run that printed the flag](img/04.png)

flag is

***BYPASS_CTF{endure_and_survive}***
