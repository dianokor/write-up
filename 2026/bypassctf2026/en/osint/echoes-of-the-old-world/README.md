# BYPASS CTF 2026-27 Quals - [OSINT] Echoes of the Old World

| Category | Points | Solved |
|---|---|---|
| OSINT | 250 | 2026-12-27 02:13 KST |

### Description

> *Some places survive the end of the world. Their names rarely do.*
>
> Buried beneath the debris of an abandoned quarantine zone, a weathered photograph was recovered from a survivor's journal. On its reverse, a few words remained legible.
>
> > “I remember the evenings before the sirens, the warmth of those windows, and the quiet familiarity of that street.
> >
> > We never shared a wall, though we shared a neighbour.
> >
> > When they ordered us to evacuate, I left the keys beneath the counter. I thought I'd be back by morning.
> >
> > Years later, someone passing through told me the old sign was gone. A different name now hangs where mine once stood.
> >
> > I never learned what it was.”
>
> The journal ends there. The street, however, still has a story to tell.
>
> **Discover the name that replaced the one left behind.**
>
> **Flag Format:** `BYPASS_CTF{...}`

<br>

### Analysis

The attachment is a single image, `somewhere.png`. A sheet of paper on a utility pole has a QR code, and the part above it is covered with a mosaic. Behind it is a shop with a `JUBILER` sign. That is Polish for jeweller.

OpenCV could not read the QR directly. The paper is wrapped around the pole and curved, so I fitted a quadratic to the coordinates of the three corner squares and the small square, flattened it and read it again.

```python
import cv2, numpy as np
from PIL import Image

im = Image.open('somewhere.png').convert('L')
g = np.array(im.crop((180,345,300,467)).resize((1200,1220), Image.LANCZOS))

# (QR module coordinates, pixel in the enlarged image)
C = [((0,0),(80,97)),((7,0),(290,107)),((0,7),(90,314)),((7,7),(292,318)),
     ((26,0),(893,93)),((33,0),(1090,73)),((26,7),(900,303)),((33,7),(1092,284)),
     ((0,26),(103,900)),((7,26),(303,915)),((0,33),(112,1112)),((7,33),(305,1125)),
     ((26.5,26.5),(917,908)),((3.5,3.5),(187,208)),((29.5,3.5),(995,190)),((3.5,29.5),(204,1012))]

def B(u, v):
    u, v = np.asarray(u,float)/33, np.asarray(v,float)/33
    return np.stack([np.ones_like(u), u, v, u*v, u*u, v*v], -1)

P, Q = np.array([c[0] for c in C]), np.array([c[1] for c in C])
M = np.linalg.lstsq(B(P[:,0], P[:,1]), Q, rcond=None)[0]

t = np.arange(33) + .5
m = (B(*np.meshgrid(t, t)) @ M).astype(np.float32)
s = cv2.remap(cv2.blur(g, (15,15)), m[...,0], m[...,1], cv2.INTER_LINEAR)
q = np.kron(np.pad(s >= 120, 4, constant_values=True), np.ones((10,10))).astype(np.uint8) * 255
print(cv2.QRCodeDetector().detectAndDecode(q)[0])
```

```text
http://845145127.com/316744223127.jpg
```

This is an address used in the 2012 Cicada 3301 puzzle. A [public wiki](https://github.com/bibanon/bibanon/wiki/Cicada-3301-wiki) links this file as `Warsaw`, and it also gives the poster coordinates `52.216802, 21.018334` and the address `Oleandrów 6`.

I searched for photos of the Warsaw poster and found the original without the mosaic in [an article about Cicada 3301](https://mfadt.parsons.edu/darkdata/2023/pages/articles/joseph.html). The covered part is a drawing of a cicada.

![The attached photo](img/w_01_photo.jpg)

I opened Oleandrów in Google Street View and set the date back to July 2011, and the same jeweller is at number 5, across from number 6.

![Oleandrów 5 in July 2011](img/w_02_2011.jpg)

Then I read the note again. It says they never shared a wall but had the same neighbour. It seems to mean the shop two doors down from the jeweller.

To the left of the jeweller is not a shop but the building's entrance door. To the right is a shop offering free hearing tests, and next to that is the last unit of the building, with a navy blue frame.

I checked the last unit year by year, and in 2020 and 2022 it was `COASTAL`.

![The last unit in July 2022](img/w_03_2022.jpg)

In July 2026 the window frame had changed to mustard yellow. Zooming in, there is a different name on the glass.

![The last unit in July 2026](img/w_04_2026.jpg)

![The name on the glass](img/w_05_zoom.jpg)

The address on [the shop's site](https://johnandmary.pl/butiki/) is also `ul. Oleandrów 5`. The name hanging there now is indeed `JOHN & MARY`.

<br>

### Rabbit Hole

I also considered the jeweller's unit as a candidate. The `JUBILER` sign is gone and it is now `Rojewscy`. But in 2020 both names were on the glass together, so it looks like the same shop, and it does not fit the part about the wall and the neighbour either, so I ruled it out.

The challenge gives no rule for how to write the name. The sign, the site and Google Maps all use capitals, so I only changed the spaces to underscores and submitted it, and it was wrong. Hmm?

```text
BYPASS_CTF{JOHN_&_MARY}
```

<br>

### Exploit

The name was certain, so I thought the letter case was probably the problem. I submitted again with only the first letters capitalized and it was correct.

I cropped the Street View screens to the parts needed and drew the red boxes separately. I cropped the poster photo to its upper part so that the phone numbers on the flyer do not show.

flag is

***BYPASS_CTF{John\_&\_Mary}***
