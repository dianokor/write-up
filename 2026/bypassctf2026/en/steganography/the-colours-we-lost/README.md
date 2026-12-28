# BYPASS CTF 2026-27 Quals - [Steganography] The Colours We Lost

| Category | Points | Solved |
|---|---|---|
| Steganography | 150 | 2026-12-26 18:13 KST |

### Description

> Twenty years after the outbreak, a photograph was recovered from an abandoned survivor hideout.
>
> Something about it feels wrong. The world may have lost its colours, but not everything has faded.
>
> On the back of the photograph, someone had written:
>
> *“Three words. Three colours. One destination. Remember the order: RGB.”*
>
> Recover the words and discover the location they point to.
>
> Submit the latitude and longitude, rounded to exactly three decimal places.
>
> **Flag format:** `BYPASS_CTF{latitude,longitude}`

<br>

### Analysis

It is a black and white photo, but the PNG is stored as RGB.

In a black and white image all three channel values should be the same, so I marked only the pixels with differing values in white.

![Pixels whose channel values differ](img/06.png)

There is a spot on the left where letters overlap.

<br>

### Rabbit Hole

At first I checked the PNG chunks and the low bits of each channel, but there was no appended data and no readable string.

<br>

### Exploit

Looking at the pixels where the letters are, the channel values differ by 1.

It looked like subtracting the minimum of the three channels from each pixel would leave only the letters in each channel.

```python
# Each channel is +1 only where its letters are. Subtracting the pixel's minimum leaves the letters of each channel.
# Spots where all three channels are equal (none/all overlapping) cannot be told apart, so they stay grey.
import numpy as np
from PIL import Image
a=np.array(Image.open('files/The_Colours_We_Lost.png')).astype(int)[485:580,285:750]
d=a-a.min(2,keepdims=True); amb=(d.sum(2)==0)
out=[]
for i in range(3):
    m=np.where(d[...,i]>0,255,0); m[amb]=70
    out+= [m,np.full((8,m.shape[1]),160)]
im=Image.fromarray(np.vstack(out).astype('uint8')); im.resize((im.width*3,im.height*3),0).save('work/out/words.png')
```

![R, G, B from the top](img/02.png)

Read in RGB order, they are `IRONIC`, `PARTIES`, `SOGGY`.

I took it for a what3words address, which gives a location with three words, and requested `ironic.parties.soggy`, but curl was blocked with a 403.

I opened it again in a browser.

![The what3words map](img/04.png)

It shows one square on top of the Army Institute of Technology building.

The coordinates in the map link are `18.606929, 73.8751`, and rounded to three decimal places they became `18.607, 73.875`.

flag is

***BYPASS_CTF{18.607,73.875}***
